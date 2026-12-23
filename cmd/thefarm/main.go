// Command thefarm runs the dependency farm: a pull-through caching proxy,
// inventory, and policy gate for everything a cluster pulls in.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/ambientself/thefarm/internal/adapters/crates"
	"github.com/ambientself/thefarm/internal/adapters/generic"
	"github.com/ambientself/thefarm/internal/adapters/gomod"
	"github.com/ambientself/thefarm/internal/adapters/helmrepo"
	"github.com/ambientself/thefarm/internal/adapters/npm"
	"github.com/ambientself/thefarm/internal/adapters/oci"
	"github.com/ambientself/thefarm/internal/adapters/pypi"
	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/bundle"
	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/gc"
	"github.com/ambientself/thefarm/internal/core/inventory"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/core/policy"
	"github.com/ambientself/thefarm/internal/core/upstream"
	"github.com/ambientself/thefarm/internal/core/vuln"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/metrics"
	"github.com/ambientself/thefarm/internal/server"
)

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && (args[0] == "serve" || args[0] == "export" || args[0] == "import") {
		cmd = args[0]
		args = args[1:]
		// Tolerate the subcommand arriving twice (image ENTRYPOINT already
		// says "serve" and deployment args may repeat it).
		for cmd == "serve" && len(args) > 0 && args[0] == "serve" {
			args = args[1:]
		}
	}

	switch cmd {
	case "serve":
		fs := flag.NewFlagSet("thefarm serve", flag.ExitOnError)
		configPath := fs.String("config", defaultConfigPath(), "path to thefarm.yaml")
		listen := fs.String("listen", "", "listen address (overrides config)")
		policyPath := fs.String("policy", "", "path to policy.yaml (overrides config)")
		logLevel := fs.String("log-level", "info", "debug|info|warn|error")
		fs.Parse(args)
		log := newLogger(*logLevel)
		if err := run(log, *configPath, *listen, *policyPath); err != nil {
			log.Error("fatal", "err", err)
			os.Exit(1)
		}
	case "export":
		fs := flag.NewFlagSet("thefarm export", flag.ExitOnError)
		configPath := fs.String("config", defaultConfigPath(), "path to thefarm.yaml")
		out := fs.String("o", "", "output file (default thefarm-export-<timestamp>.tar.zst, - for stdout)")
		logLevel := fs.String("log-level", "info", "debug|info|warn|error")
		fs.Parse(args)
		log := newLogger(*logLevel)
		if err := runExport(log, *configPath, *out); err != nil {
			log.Error("export failed", "err", err)
			os.Exit(1)
		}
	case "import":
		fs := flag.NewFlagSet("thefarm import", flag.ExitOnError)
		configPath := fs.String("config", defaultConfigPath(), "path to thefarm.yaml")
		logLevel := fs.String("log-level", "info", "debug|info|warn|error")
		fs.Parse(args)
		log := newLogger(*logLevel)
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: thefarm import [flags] <bundle.tar.zst | ->")
			os.Exit(2)
		}
		if err := runImport(log, *configPath, fs.Arg(0)); err != nil {
			log.Error("import failed", "err", err)
			os.Exit(1)
		}
	}
}

// openFarm loads config and opens the metadata DB and CAS — the shared
// prelude of every subcommand.
func openFarm(ctx context.Context, configPath string) (*config.Config, *meta.DB, *cas.S3Store, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, nil, nil, err
	}
	db, err := meta.Open(cfg.DBPath)
	if err != nil {
		return nil, nil, nil, err
	}
	store, err := cas.New(ctx, cfg.S3)
	if err != nil {
		db.Close()
		return nil, nil, nil, fmt.Errorf("s3 store: %w", err)
	}
	return cfg, db, store, nil
}

func runExport(log *slog.Logger, configPath, out string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	_, db, store, err := openFarm(ctx, configPath)
	if err != nil {
		return err
	}
	defer db.Close()

	var w io.Writer
	switch out {
	case "-":
		w = os.Stdout
	case "":
		out = "thefarm-export-" + time.Now().Format("20060102-150405") + ".tar.zst"
		fallthrough
	default:
		f, err := os.Create(out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	start := time.Now()
	st, err := bundle.Export(ctx, db, store, w, log)
	if err != nil {
		return err
	}
	log.Info("export done", "file", out, "versions", st.Versions, "blobs", st.Blobs,
		"blob_bytes", st.BlobBytes, "blobs_missing", st.BlobsMissing, "pointers", st.Pointers,
		"vulns", st.Vulns, "images", st.Images, "took", time.Since(start).Round(time.Millisecond))
	return nil
}

func runImport(log *slog.Logger, configPath, in string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	_, db, store, err := openFarm(ctx, configPath)
	if err != nil {
		return err
	}
	defer db.Close()

	var r io.Reader = os.Stdin
	if in != "-" {
		f, err := os.Open(in)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	start := time.Now()
	st, err := bundle.Import(ctx, db, store, r, log)
	if err != nil {
		return err
	}
	log.Info("import done", "versions", st.Versions, "blobs", st.Blobs, "blobs_skipped", st.BlobsSkipped,
		"blob_bytes", st.BlobBytes, "pointers", st.Pointers, "vulns", st.Vulns, "images", st.Images,
		"took", time.Since(start).Round(time.Millisecond))
	return nil
}

func defaultConfigPath() string {
	if _, err := os.Stat("thefarm.yaml"); err == nil {
		return "thefarm.yaml"
	}
	return ""
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func run(log *slog.Logger, configPath, listenOverride, policyOverride string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if listenOverride != "" {
		cfg.Listen = listenOverride
	}
	if policyOverride != "" {
		cfg.PolicyPath = policyOverride
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := meta.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	store, err := cas.New(ctx, cfg.S3)
	if err != nil {
		return fmt.Errorf("s3 store: %w", err)
	}

	engine, err := policy.New(cfg.PolicyPath, log)
	if err != nil {
		return err
	}

	recorder := inventory.New(db, log)
	defer recorder.Close()

	metrics.RegisterStoreGauges(db)
	if cfg.GC.MaxBytes > 0 {
		go gc.New(store, db, log, int64(cfg.GC.MaxBytes), cfg.GC.Interval, cfg.GC.MinAge).Run(ctx)
	}
	// Offline (air-gapped) farms never dial OSV; imported findings still gate.
	if cfg.VulnScan.On() && !cfg.Offline {
		scanner := vuln.New(db, store, log, cfg.VulnScan)
		db.SetVersionHook(scanner.Kick) // new versions get scanned within seconds
		go scanner.Run(ctx)
	}
	engine.SetVulnLookup(db) // lets vulns: policy rules consult findings

	resolver := upstream.NewResolver(cfg.Upstreams, log)
	if cfg.Production {
		resolver.BlockPrivate()
		log.Info("production mode: token required on every endpoint but /healthz; upstream dials limited to public addresses")
	}
	if cfg.Offline {
		resolver.SetOffline()
		log.Info("offline mode: serving from cache only; upstreams will not be dialed")
	}
	services := &core.Services{
		Store:     store,
		Meta:      db,
		Policy:    engine,
		Inventory: recorder,
		Upstreams: resolver,
		Flight:    &singleflight.Group{},
		Log:       log,
		Config:    cfg,
	}
	adapters := []core.ProtocolAdapter{
		oci.New(), npm.New(), helmrepo.New(), pypi.New(), gomod.New(), crates.New(), generic.New(),
	}
	handler := server.New(services, adapters, kubeid.New(ctx, log), cfg.Auth.Token)
	if cfg.Auth.Token != "" {
		log.Info("bearer-token auth enabled for /api/v1 and /mcp")
	}

	// SIGHUP reloads policy; a bad file keeps the previous rules.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := engine.Reload(); err != nil {
				log.Error("policy reload failed; keeping previous policy", "err", err)
				continue
			}
			services.Gate.Forget() // cached content allows answer to the old rules
		}
	}()

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("thefarm listening", "addr", cfg.Listen, "bucket", cfg.S3.Bucket,
			"policy", cfg.PolicyPath, "tls", cfg.TLS.Enabled())
		if cfg.TLS.Enabled() {
			errCh <- srv.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Info("shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

// Command thefarm runs the dependency farm: a pull-through caching proxy,
// inventory, and policy gate for everything a cluster pulls in.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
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
	// Tolerate the subcommand arriving twice (image ENTRYPOINT already says
	// "serve" and deployment args may repeat it).
	for len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("thefarm", flag.ExitOnError)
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
	if cfg.VulnScan.On() {
		scanner := vuln.New(db, store, log, cfg.VulnScan)
		db.SetVersionHook(scanner.Kick) // new versions get scanned within seconds
		go scanner.Run(ctx)
	}
	engine.SetVulnLookup(db) // lets vulns: policy rules consult findings

	services := &core.Services{
		Store:     store,
		Meta:      db,
		Policy:    engine,
		Inventory: recorder,
		Upstreams: upstream.NewResolver(cfg.Upstreams, log),
		Flight:    &singleflight.Group{},
		Log:       log,
		Config:    cfg,
	}
	adapters := []core.ProtocolAdapter{
		oci.New(), npm.New(), helmrepo.New(), pypi.New(), gomod.New(), crates.New(), generic.New(),
	}
	handler := server.New(services, adapters, kubeid.New(ctx, log))

	// SIGHUP reloads policy; a bad file keeps the previous rules.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := engine.Reload(); err != nil {
				log.Error("policy reload failed; keeping previous policy", "err", err)
			}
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

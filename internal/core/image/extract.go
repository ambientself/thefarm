package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/ambientself/thefarm/internal/core"
)

// Package is one installed package found inside an image.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// Limits bounds what Extract is willing to read. Zero values take defaults.
type Limits struct {
	MaxFileBytes     int64         // per tracked file (default 16 MiB; rpm databases get at least rpmDBMaxBytes)
	MaxLayerBytes    int64         // decompressed bytes per layer (default 2 GiB)
	MaxGoBinaryBytes int64         // per Go-binary candidate (default 128 MiB)
	MaxTotalBytes    int64         // tracked-file bytes held at once per platform (default 512 MiB)
	Timeout          time.Duration // wall clock per platform, walk and parse (default 5m)
}

func (l Limits) totalCap() int64 {
	if l.MaxTotalBytes > 0 {
		return l.MaxTotalBytes
	}
	return 512 << 20
}

func (l Limits) timeout() time.Duration {
	if l.Timeout > 0 {
		return l.Timeout
	}
	return 5 * time.Minute
}

func (l Limits) fileCap() int64 {
	if l.MaxFileBytes > 0 {
		return l.MaxFileBytes
	}
	return 16 << 20
}

// rpmDBMaxBytes raises the per-file cap for the tracked rpm database paths:
// unlike apk/dpkg's text files, a real rpm database routinely exceeds 16 MiB
// (UBI's rpmdb.sqlite is tens of MB), and skipping it would silently blind
// the scan for the whole distro.
const rpmDBMaxBytes = 128 << 20

func (l Limits) goBinaryCap() int64 {
	if l.MaxGoBinaryBytes > 0 {
		return l.MaxGoBinaryBytes
	}
	return 128 << 20
}

func (l Limits) layerCap() int64 {
	if l.MaxLayerBytes > 0 {
		return l.MaxLayerBytes
	}
	return 2 << 30
}

// Result is what Extract found across every platform it could fully read.
type Result struct {
	Packages  []Package
	Extracted int      // platforms fully extracted
	Skipped   int      // platforms skipped (missing layers, over limits, bad layers)
	Notes     []string // human-readable reasons for skips and oddities
}

// Extract walks the given platforms' layers in order, applying overlay
// semantics (later layers override, whiteouts delete) to a small set of
// tracked files, and parses the package inventories out of them. A platform
// is skipped whole when any of its layers is absent from the CAS or breaks a
// limit; packages are the deduplicated union across extracted platforms.
func Extract(ctx context.Context, store core.Store, platforms []Platform, lim Limits) Result {
	var res Result
	seen := map[Package]bool{}
	for _, p := range platforms {
		pkgs, err := extractPlatform(ctx, store, p, lim)
		if err != nil {
			res.Skipped++
			res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", shortDigest(p.ManifestDigest.String()), err))
			continue
		}
		res.Extracted++
		for _, pkg := range pkgs {
			if !seen[pkg] {
				seen[pkg] = true
				res.Packages = append(res.Packages, pkg)
			}
		}
	}
	sort.Slice(res.Packages, func(i, j int) bool {
		a, b := res.Packages[i], res.Packages[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return res
}

func extractPlatform(ctx context.Context, store core.Store, p Platform, lim Limits) (pkgs []Package, err error) {
	// The layers are attacker-chosen bytes parsed in the background scanner,
	// where a panic would take down the whole farm: a parser bug must cost
	// one platform's scan, never the process.
	defer func() {
		if r := recover(); r != nil {
			pkgs, err = nil, fmt.Errorf("parser panic: %v", r)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, lim.timeout())
	defer cancel()
	// Every layer must be cached: a partial overlay would misreport what is
	// installed (e.g. miss the upgrade that fixed a package).
	for _, l := range p.Layers {
		ok, err := store.Has(ctx, l.Digest)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("layer %s not cached", shortDigest(l.Digest.String()))
		}
	}
	files := map[string][]byte{}
	gobins := map[string][]Package{}
	for _, l := range p.Layers {
		if err := walkLayer(ctx, store, l, lim, files, gobins); err != nil {
			return nil, fmt.Errorf("layer %s: %w", shortDigest(l.Digest.String()), err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("extraction exceeded %s: %w", lim.timeout(), err)
	}
	return parseFiles(files, gobins), nil
}

// trackedBytes is what the overlay currently holds across tracked files.
func trackedBytes(files map[string][]byte) int64 {
	var n int64
	for _, b := range files {
		n += int64(len(b))
	}
	return n
}

// walkLayer streams one layer tar, updating files (tracked package databases)
// and gobins (per-path Go build info, parsed eagerly so the binary bytes are
// never kept) with overlay semantics.
func walkLayer(ctx context.Context, store core.Store, l Layer, lim Limits, files map[string][]byte, gobins map[string][]Package) error {
	rc, _, err := store.Get(ctx, l.Digest)
	if err != nil {
		return err
	}
	defer rc.Close()
	dec, err := decompress(rc)
	if err != nil {
		return err
	}
	defer dec.Close()
	cr := &cappedReader{r: dec, left: lim.layerCap()}
	tr := tar.NewReader(cr)
	layerBins := 0
	held := trackedBytes(files) // kept current below, so the total-cap check stays O(1) per entry
	drop := func(k string) {
		held -= int64(len(files[k]))
		delete(files, k)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			if cr.left <= 0 {
				return fmt.Errorf("exceeds %d decompressed bytes", lim.layerCap())
			}
			return err
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "/"))
		if name == "." || name == ".." || strings.HasPrefix(name, "../") {
			continue
		}
		dir, base := path.Split(name)
		switch {
		case base == ".wh..wh..opq":
			// Opaque dir: everything under dir from lower layers is hidden.
			for k := range files {
				if strings.HasPrefix(k, dir) {
					drop(k)
				}
			}
			for k := range gobins {
				if strings.HasPrefix(k, dir) {
					delete(gobins, k)
				}
			}
		case strings.HasPrefix(base, ".wh."):
			target := dir + strings.TrimPrefix(base, ".wh.")
			drop(target)
			delete(gobins, target)
			for k := range files {
				if strings.HasPrefix(k, target+"/") {
					drop(k)
				}
			}
			for k := range gobins {
				if strings.HasPrefix(k, target+"/") {
					delete(gobins, k)
				}
			}
		case hdr.Typeflag == tar.TypeReg:
			// Whatever this entry turns out to be, it replaces any Go
			// binary a lower layer had at the same path.
			delete(gobins, name)
			switch {
			case tracked(name):
				fc := lim.fileCap()
				if rpmDBPath(name) {
					fc = max(fc, rpmDBMaxBytes)
				}
				if hdr.Size > fc {
					continue // a tracked file this large is not a package DB
				}
				// Thousands of small tracked files (node_modules package.json,
				// status.d entries) each pass the per-file cap; the total
				// cap stops a layer from holding gigabytes of them at once.
				if held-int64(len(files[name]))+hdr.Size > lim.totalCap() {
					return fmt.Errorf("tracked files exceed %d bytes", lim.totalCap())
				}
				b, err := io.ReadAll(io.LimitReader(tr, fc))
				if err != nil {
					return err
				}
				held += int64(len(b)) - int64(len(files[name]))
				files[name] = b
			case goBinaryCandidate(hdr.Mode, hdr.Size, lim) && layerBins < maxGoBinariesPerLayer:
				var magic [4]byte
				if _, err := io.ReadFull(tr, magic[:]); err != nil {
					continue // truncated entry; the next tar header will error if the stream is broken
				}
				if !executableMagic(magic[:]) {
					continue
				}
				layerBins++
				rest, err := io.ReadAll(io.LimitReader(tr, hdr.Size))
				if err != nil {
					return err
				}
				if pkgs := goBinaryPackages(append(magic[:], rest...)); len(pkgs) > 0 {
					gobins[name] = pkgs
				}
			}
		}
	}
}

// rpmDBPaths lists the rpm database files the walker tracks, in the order
// parseFiles prefers them (modern formats first) — an image migrated between
// rpm backends can carry a stale leftover of the old format, so the first
// database that yields packages wins.
var rpmDBPaths = []string{
	"usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite",
	"usr/lib/sysimage/rpm/Packages.db", "var/lib/rpm/Packages.db",
	"usr/lib/sysimage/rpm/Packages", "var/lib/rpm/Packages",
}

func rpmDBPath(name string) bool {
	for _, p := range rpmDBPaths {
		if name == p {
			return true
		}
	}
	return false
}

// tracked reports whether a tar entry path is one the parsers care about.
func tracked(name string) bool {
	switch name {
	case "etc/os-release", "usr/lib/os-release",
		"lib/apk/db/installed", "usr/lib/apk/db/installed",
		"var/lib/dpkg/status":
		return true
	}
	if rpmDBPath(name) {
		return true
	}
	if strings.HasPrefix(name, "var/lib/dpkg/status.d/") &&
		!strings.Contains(strings.TrimPrefix(name, "var/lib/dpkg/status.d/"), "/") {
		// Direct children only; skip dpkg's .md5sums companions.
		return !strings.HasSuffix(name, ".md5sums")
	}
	if strings.HasSuffix(name, ".dist-info/METADATA") || strings.HasSuffix(name, ".egg-info/PKG-INFO") {
		return strings.Contains(name, "site-packages/") || strings.Contains(name, "dist-packages/")
	}
	if strings.HasSuffix(name, "/package.json") {
		if i := strings.LastIndex(name, "node_modules/"); i >= 0 {
			rel := name[i+len("node_modules/") : len(name)-len("/package.json")]
			// Direct child of node_modules: "lodash" or "@scope/pkg".
			segs := strings.Count(rel, "/")
			return segs == 0 || (segs == 1 && strings.HasPrefix(rel, "@"))
		}
	}
	return false
}

// decompress sniffs the layer's compression from its magic bytes; the media
// type is advisory at best in the wild.
func decompress(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReaderSize(r, 32<<10)
	magic, err := br.Peek(4)
	if err != nil && err != io.EOF {
		return nil, err
	}
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		return zr, nil
	case len(magic) >= 4 && bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		// A frame header can ask for a window of up to 2 GiB, allocated up
		// front; real layers use 8 MiB (128 MiB in long mode).
		zr, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(128<<20))
		if err != nil {
			return nil, err
		}
		return zr.IOReadCloser(), nil
	default:
		// Assume an uncompressed tar; a non-tar layer (wasm, helm chart
		// config, ...) fails at the first tar header and skips the platform.
		return io.NopCloser(br), nil
	}
}

type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, fmt.Errorf("decompressed size limit exceeded")
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

func shortDigest(d string) string {
	if i := strings.Index(d, ":"); i >= 0 && len(d) > i+13 {
		return d[:i+13]
	}
	return d
}

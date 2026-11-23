package image

import (
	"archive/tar"
	"bytes"
	"context"
	"debug/buildinfo"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/ambientself/thefarm/internal/core/cas"
)

// testGoBinary returns a real Go binary with embedded build info: the test
// executable itself.
func testGoBinary(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(b)) < goBinaryMinBytes {
		t.Fatalf("test binary unexpectedly small: %d bytes", len(b))
	}
	return b
}

type modeEntry struct {
	name string
	data string
	mode int64
}

func tarBytesModes(t *testing.T, entries []modeEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGoBinaryPackages(t *testing.T) {
	// The test binary is a real Go binary; its build info parses out of the
	// raw bytes. Test binaries embed no dependency list, so this covers
	// detection plus the stdlib package; module conversion is covered by
	// TestBuildInfoPackages.
	pkgs := goBinaryPackages(testGoBinary(t))
	wantStdlib := strings.TrimPrefix(runtime.Version(), "go")
	var haveStdlib bool
	for _, p := range pkgs {
		if p.Ecosystem != "Go" {
			t.Fatalf("non-Go package from a binary: %+v", p)
		}
		if p.Name == "stdlib" && p.Version == wantStdlib {
			haveStdlib = true
		}
	}
	if !haveStdlib {
		t.Fatalf("no stdlib@%s in %+v", wantStdlib, pkgs)
	}
}

func TestBuildInfoPackages(t *testing.T) {
	bi := &buildinfo.BuildInfo{
		GoVersion: "go1.22.4",
		Main:      debug.Module{Path: "example.com/app", Version: "(devel)"},
		Deps: []*debug.Module{
			{Path: "golang.org/x/text", Version: "v0.3.7"},
			{Path: "example.com/pseudo", Version: "v0.0.0-20230101000000-0123456789ab"},
			{Path: "example.com/local", Version: "(devel)"}, // workspace dep, unscannable
			{Path: "example.com/orig", Version: "v1.0.0",
				Replace: &debug.Module{Path: "example.com/fork", Version: "v1.2.3"}},
		},
	}
	want := []Package{
		{"Go", "stdlib", "1.22.4"},
		{"Go", "golang.org/x/text", "0.3.7"},
		{"Go", "example.com/pseudo", "0.0.0-20230101000000-0123456789ab"},
		{"Go", "example.com/fork", "1.2.3"}, // the replacement is what was built in
	}
	got := buildInfoPackages(bi)
	if len(got) != len(want) {
		t.Fatalf("packages = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("package %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	// A tagged main module is scannable and kept; a devel toolchain is not.
	bi2 := &buildinfo.BuildInfo{
		GoVersion: "devel go1.23-0123456789ab",
		Main:      debug.Module{Path: "example.com/app", Version: "v1.5.0"},
	}
	got2 := buildInfoPackages(bi2)
	if len(got2) != 1 || got2[0] != (Package{"Go", "example.com/app", "1.5.0"}) {
		t.Fatalf("packages = %+v", got2)
	}
}

func TestGoBinaryNotGo(t *testing.T) {
	junk := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{0xcc}, 64)...)
	if pkgs := goBinaryPackages(junk); pkgs != nil {
		t.Fatalf("packages from junk: %+v", pkgs)
	}
}

func TestGoBinaryCandidateBounds(t *testing.T) {
	lim := Limits{}
	if !goBinaryCandidate(0o755, 2<<20, lim) {
		t.Fatal("plain executable rejected")
	}
	if goBinaryCandidate(0o644, 2<<20, lim) {
		t.Fatal("non-executable accepted")
	}
	if goBinaryCandidate(0o755, goBinaryMinBytes-1, lim) {
		t.Fatal("below the size floor accepted")
	}
	if goBinaryCandidate(0o755, (128<<20)+1, lim) {
		t.Fatal("above the default cap accepted")
	}
	if goBinaryCandidate(0o755, 3<<20, Limits{MaxGoBinaryBytes: 2 << 20}) {
		t.Fatal("above a configured cap accepted")
	}
}

func TestExtractGoBinary(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	bin := string(testGoBinary(t))
	junkELF := string(append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{0xcc}, 1<<20)...))
	junkPlain := strings.Repeat("x", 1<<20)
	l1 := put(t, store, tarBytesModes(t, []modeEntry{
		{"app/server", bin, 0o755},
		{"app/copy-no-exec", bin, 0o644},      // not a candidate: no exec bit
		{"app/native", junkELF, 0o755},        // candidate, but no build info
		{"app/script-blob", junkPlain, 0o755}, // exec but wrong magic: skipped unread
	}))
	md := manifestFor(t, store, l1)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	res := Extract(ctx, store, platforms, Limits{})
	if res.Extracted != 1 || res.Skipped != 0 {
		t.Fatalf("extracted=%d skipped=%d notes=%v", res.Extracted, res.Skipped, res.Notes)
	}
	var haveStdlib bool
	for _, p := range res.Packages {
		if p.Ecosystem != "Go" {
			t.Fatalf("unexpected package %+v", p)
		}
		if p.Name == "stdlib" {
			haveStdlib = true
		}
	}
	if !haveStdlib {
		t.Fatalf("packages = %+v", res.Packages)
	}

	// A later layer deleting (whiteout) or replacing the binary removes its
	// packages, like any overlay change.
	l2 := put(t, store, tarBytesModes(t, []modeEntry{
		{"app/.wh.server", "", 0o644},
	}))
	md2 := manifestFor(t, store, l1, l2)
	platforms2, _, err := Resolve(ctx, store, md2)
	if err != nil {
		t.Fatal(err)
	}
	if res := Extract(ctx, store, platforms2, Limits{}); len(res.Packages) != 0 {
		t.Fatalf("packages after whiteout: %+v", res.Packages)
	}
	l3 := put(t, store, tarBytesModes(t, []modeEntry{
		{"app/server", "#!/bin/sh\necho replaced\n", 0o755},
	}))
	md3 := manifestFor(t, store, l1, l3)
	platforms3, _, err := Resolve(ctx, store, md3)
	if err != nil {
		t.Fatal(err)
	}
	if res := Extract(ctx, store, platforms3, Limits{}); len(res.Packages) != 0 {
		t.Fatalf("packages after replacement: %+v", res.Packages)
	}
}

func TestExtractGoBinarySizeCap(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	bin := string(testGoBinary(t))
	l1 := put(t, store, tarBytesModes(t, []modeEntry{{"app/server", bin, 0o755}}))
	md := manifestFor(t, store, l1)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	// With the cap below the binary's size it is never buffered or parsed.
	res := Extract(ctx, store, platforms, Limits{MaxGoBinaryBytes: goBinaryMinBytes})
	if len(res.Packages) != 0 {
		t.Fatalf("packages despite size cap: %+v", res.Packages)
	}
}

func TestExtractGoBinaryCountCap(t *testing.T) {
	old := maxGoBinariesPerLayer
	maxGoBinariesPerLayer = 1
	defer func() { maxGoBinariesPerLayer = old }()

	ctx := context.Background()
	store := cas.NewMem()
	junkELF := string(append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{0xcc}, 1<<20)...))
	bin := string(testGoBinary(t))
	// The junk candidate comes first in the tar and consumes the layer's
	// whole parse budget; the real binary after it is skipped.
	l1 := put(t, store, tarBytesModes(t, []modeEntry{
		{"a/native", junkELF, 0o755},
		{"b/server", bin, 0o755},
	}))
	md := manifestFor(t, store, l1)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	if res := Extract(ctx, store, platforms, Limits{}); len(res.Packages) != 0 {
		t.Fatalf("packages despite per-layer count cap: %+v", res.Packages)
	}
}

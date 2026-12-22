package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/cas"
)

type entry struct {
	name string
	data string
}

func tarBytes(t testing.TB, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.data)), Typeflag: tar.TypeReg}); err != nil {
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

func gzLayer(t testing.TB, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(tarBytes(t, entries)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zstdLayer(t testing.TB, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(tarBytes(t, entries)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func put(t testing.TB, store core.Store, b []byte) digest.Digest {
	t.Helper()
	d, _, err := store.Put(context.Background(), bytes.NewReader(b), "")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func manifestFor(t testing.TB, store core.Store, layers ...digest.Digest) digest.Digest {
	t.Helper()
	type ref struct {
		Digest    string `json:"digest"`
		MediaType string `json:"mediaType"`
	}
	m := map[string]any{"schemaVersion": 2}
	var ls []ref
	for _, l := range layers {
		ls = append(ls, ref{Digest: l.String(), MediaType: "application/vnd.oci.image.layer.v1.tar+gzip"})
	}
	m["layers"] = ls
	b, _ := json.Marshal(m)
	return put(t, store, b)
}

const osReleaseAlpine = "ID=alpine\nVERSION_ID=3.20.3\n"

const apkInstalled = `P:busybox
V:1.36.1-r29
o:busybox

P:busybox-binsh
V:1.36.1-r29
o:busybox

P:zlib
V:1.3.1-r1
`

func TestExtractAlpineWithLanguagePackages(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	l1 := put(t, store, gzLayer(t, []entry{
		{"etc/os-release", osReleaseAlpine},
		{"lib/apk/db/installed", apkInstalled},
		{"usr/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n\nbody"},
		{"app/node_modules/lodash/package.json", `{"name":"lodash","version":"4.17.20"}`},
		{"app/node_modules/@babel/core/package.json", `{"name":"@babel/core","version":"7.24.0"}`},
		{"app/node_modules/lodash/dist/package.json", `{"name":"not-a-package","version":"1.0.0"}`}, // not a direct child
	}))
	md := manifestFor(t, store, l1)
	platforms, missing, err := Resolve(ctx, store, md)
	if err != nil || missing != 0 || len(platforms) != 1 {
		t.Fatalf("resolve: platforms=%d missing=%d err=%v", len(platforms), missing, err)
	}
	res := Extract(ctx, store, platforms, Limits{})
	if res.Extracted != 1 || res.Skipped != 0 {
		t.Fatalf("extracted=%d skipped=%d notes=%v", res.Extracted, res.Skipped, res.Notes)
	}
	want := []Package{
		{"Alpine:v3.20", "busybox", "1.36.1-r29"}, // subpackage collapsed onto origin
		{"Alpine:v3.20", "zlib", "1.3.1-r1"},
		{"PyPI", "requests", "2.31.0"},
		{"npm", "@babel/core", "7.24.0"},
		{"npm", "lodash", "4.17.20"},
	}
	if len(res.Packages) != len(want) {
		t.Fatalf("packages: %+v", res.Packages)
	}
	for i, w := range want {
		if res.Packages[i] != w {
			t.Fatalf("package %d = %+v, want %+v", i, res.Packages[i], w)
		}
	}
}

func TestOverlayUpgradeAndWhiteout(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	l1 := put(t, store, gzLayer(t, []entry{
		{"etc/os-release", osReleaseAlpine},
		{"lib/apk/db/installed", "P:zlib\nV:1.3.0-r0\n"},
		{"usr/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA", "Name: requests\nVersion: 2.31.0\n"},
	}))
	l2 := put(t, store, zstdLayer(t, []entry{
		{"lib/apk/db/installed", "P:zlib\nV:1.3.1-r1\n"}, // upgraded in a later layer
		{"usr/lib/python3.12/site-packages/.wh.requests-2.31.0.dist-info", ""},
	}))
	md := manifestFor(t, store, l1, l2)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	res := Extract(ctx, store, platforms, Limits{})
	want := []Package{{"Alpine:v3.20", "zlib", "1.3.1-r1"}}
	if len(res.Packages) != 1 || res.Packages[0] != want[0] {
		t.Fatalf("packages = %+v, want %+v", res.Packages, want)
	}
}

func TestDistrolessStatusD(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	l1 := put(t, store, tarBytes(t, []entry{ // uncompressed tar layer
		{"etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n"},
		{"var/lib/dpkg/status.d/libssl3", "Package: libssl3\nSource: openssl (3.0.11-1~deb12u2)\nVersion: 3.0.11-1~deb12u2\n"},
		{"var/lib/dpkg/status.d/libssl3.md5sums", "ignored"},
	}))
	md := manifestFor(t, store, l1)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	res := Extract(ctx, store, platforms, Limits{})
	want := Package{"Debian:12", "openssl", "3.0.11-1~deb12u2"}
	if len(res.Packages) != 1 || res.Packages[0] != want {
		t.Fatalf("packages = %+v, want %+v", res.Packages, want)
	}
}

func TestDpkgStatusSkipsRemoved(t *testing.T) {
	status := "Package: kept\nStatus: install ok installed\nVersion: 1.0\n\n" +
		"Package: gone\nStatus: deinstall ok config-files\nVersion: 2.0\n"
	pkgs := parseDpkgStanzas([]byte(status), "Debian:12", true)
	if len(pkgs) != 1 || pkgs[0].Name != "kept" {
		t.Fatalf("pkgs = %+v", pkgs)
	}
}

func TestUbuntuLTSEcosystem(t *testing.T) {
	eco := osEcosystem(map[string][]byte{
		"etc/os-release": []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\n"),
	})
	if eco != "Ubuntu:24.04:LTS" {
		t.Fatalf("eco = %q", eco)
	}
}

func TestIndexResolveMissingPlatform(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	l1 := put(t, store, gzLayer(t, []entry{{"etc/os-release", osReleaseAlpine}}))
	m1 := manifestFor(t, store, l1)
	idx, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []map[string]any{
			{"digest": m1.String(), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
			{"digest": "sha256:" + strings.Repeat("ab", 32), "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
			{"digest": "sha256:" + strings.Repeat("cd", 32), "platform": map[string]string{"os": "unknown", "architecture": "unknown"}},
			{"digest": "sha256:" + strings.Repeat("ef", 32), "annotations": map[string]string{"vnd.docker.reference.type": "attestation-manifest"}},
		},
	})
	id := put(t, store, idx)
	platforms, missing, err := Resolve(ctx, store, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(platforms) != 1 || missing != 1 {
		t.Fatalf("platforms=%d missing=%d", len(platforms), missing)
	}
	if platforms[0].ManifestDigest != m1 {
		t.Fatalf("manifest = %s", platforms[0].ManifestDigest)
	}
}

func TestLayerLimitSkipsPlatform(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	big := strings.Repeat("x", 8192)
	l1 := put(t, store, gzLayer(t, []entry{{"filler", big}, {"etc/os-release", osReleaseAlpine}}))
	md := manifestFor(t, store, l1)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	res := Extract(ctx, store, platforms, Limits{MaxLayerBytes: 4096})
	if res.Extracted != 0 || res.Skipped != 1 || len(res.Notes) != 1 {
		t.Fatalf("extracted=%d skipped=%d notes=%v", res.Extracted, res.Skipped, res.Notes)
	}
}

func TestMissingLayerSkipsPlatform(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	l1 := put(t, store, gzLayer(t, []entry{{"etc/os-release", osReleaseAlpine}}))
	// Manifest references a second layer that is not cached.
	type ref struct {
		Digest string `json:"digest"`
	}
	b, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"layers":        []ref{{l1.String()}, {"sha256:" + strings.Repeat("12", 32)}},
	})
	md := put(t, store, b)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	res := Extract(ctx, store, platforms, Limits{})
	if res.Extracted != 0 || res.Skipped != 1 {
		t.Fatalf("extracted=%d skipped=%d notes=%v", res.Extracted, res.Skipped, res.Notes)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "not cached") {
		t.Fatalf("notes = %v", res.Notes)
	}
}

func TestNonTarLayerSkipsPlatform(t *testing.T) {
	ctx := context.Background()
	store := cas.NewMem()
	l1 := put(t, store, []byte("this is not a tar archive at all, just some bytes"))
	md := manifestFor(t, store, l1)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	res := Extract(ctx, store, platforms, Limits{})
	if res.Extracted != 0 || res.Skipped != 1 {
		t.Fatalf("extracted=%d skipped=%d notes=%v", res.Extracted, res.Skipped, res.Notes)
	}
}

func TestResolveRepeatedChild(t *testing.T) {
	// A crafted index naming one child thousands of times must resolve it
	// once, not once per entry (per nesting level, multiplied).
	ctx := context.Background()
	store := cas.NewMem()
	child := manifestFor(t, store, put(t, store, gzLayer(t, []entry{{"etc/os-release", osReleaseAlpine}})))
	refs := make([]map[string]string, 5000)
	for i := range refs {
		refs[i] = map[string]string{"digest": child.String()}
	}
	b, _ := json.Marshal(map[string]any{"manifests": refs})
	platforms, _, err := Resolve(ctx, store, put(t, store, b))
	if err != nil || len(platforms) != 1 {
		t.Fatalf("got %d platforms, err %v; want 1", len(platforms), err)
	}
}

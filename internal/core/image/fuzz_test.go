package image

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/ambientself/thefarm/internal/core/cas"
)

// Image layers come from whatever registry a client pulled through the farm,
// so every parser here reads attacker-controlled bytes in the background
// scanner. These targets check that no input panics, hangs, or produces an
// output larger than its input could justify.

func rpmSeeds(f *testing.F) {
	blobs := [][]byte{
		rpmHeader(f, "openssl-libs", "3.0.7", "27.el9", "openssl-3.0.7-27.el9.src.rpm", 1, 0),
		rpmHeader(f, "bash", "5.1.8", "9.el9", "bash-5.1.8-9.el9.src.rpm", -1, 600),
	}
	f.Add(sqliteRpmDB(f, blobs))
	f.Add(bdbRpmDB(f, blobs))
	f.Add(ndbRpmDB(f, blobs))
	f.Add(blobs[0])
}

func FuzzParseRpmDB(f *testing.F) {
	rpmSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		pkgs := parseRpmDB(b, "Red Hat")
		// Each package needs a header of at least name, version, and
		// release strings; more packages than bytes means a reader looped.
		if len(pkgs) > len(b) {
			t.Fatalf("%d packages from %d bytes", len(pkgs), len(b))
		}
	})
}

func FuzzRpmHeaderNEVR(f *testing.F) {
	f.Add(rpmHeader(f, "zlib", "1.2.11", "40.el9", "zlib-1.2.11-40.el9.src.rpm", 0, 0))
	f.Add([]byte{0, 0, 0, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		rpmHeaderNEVR(b)
	})
}

func FuzzParseApkInstalled(f *testing.F) {
	f.Add([]byte(apkInstalled))
	f.Add([]byte("P:\nV:\n\n:\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseApkInstalled(b, "Alpine:v3.20")
	})
}

func FuzzParseDpkgStanzas(f *testing.F) {
	f.Add([]byte("Package: openssl\nStatus: install ok installed\nSource: openssl (3.0.11-1)\nVersion: 3.0.11-1~deb12u2\n\n"))
	f.Add([]byte("Package: a\nVersion: 1\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseDpkgStanzas(b, "Debian:12", true)
		parseDpkgStanzas(b, "Debian:12", false)
		parseKVHeaders(b, "Name", "Version")
	})
}

func FuzzGoBinaryPackages(f *testing.F) {
	// A real binary is tens of MB, too large to mutate usefully; these seeds
	// carry the magic numbers and the build-info marker the reader looks for.
	f.Add([]byte("\x7fELF\x02\x01\x01\x00" + string(make([]byte, 56)) + "\xff Go buildinf:\x08\x02"))
	f.Add([]byte("\xcf\xfa\xed\xfe" + string(make([]byte, 28))))
	f.Fuzz(func(t *testing.T, b []byte) {
		goBinaryPackages(b)
	})
}

// FuzzExtractLayer feeds one layer blob (gzip, zstd, or plain tar) through
// the full walk with small limits, so the decompressed-size cap, the
// retained-bytes cap, and the time limit are what stop a bomb.
func FuzzExtractLayer(f *testing.F) {
	alpine := []entry{
		{"etc/os-release", osReleaseAlpine},
		{"lib/apk/db/installed", apkInstalled},
		{"usr/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA", "Name: requests\nVersion: 2.31.0\n"},
		{"app/node_modules/lodash/package.json", `{"name":"lodash","version":"4.17.21"}`},
		{"var/lib/.wh.dpkg", ""},
		{"usr/.wh..wh..opq", ""},
	}
	f.Add(gzLayer(f, alpine))
	f.Add(zstdLayer(f, alpine))
	f.Add(tarBytes(f, alpine))
	f.Add(gzLayer(f, []entry{
		{"etc/os-release", "ID=rhel\nVERSION_ID=9.4\n"},
		{"var/lib/rpm/rpmdb.sqlite", string(sqliteRpmDB(f, [][]byte{rpmHeader(f, "bash", "5.1.8", "9.el9", "", -1, 0)}))},
	}))
	lim := Limits{MaxFileBytes: 64 << 10, MaxLayerBytes: 4 << 20, MaxGoBinaryBytes: 2 << 20, MaxTotalBytes: 1 << 20, Timeout: 5 * time.Second}
	f.Fuzz(func(t *testing.T, layer []byte) {
		ctx := context.Background()
		store := cas.NewMem()
		d, _, err := store.Put(ctx, bytes.NewReader(layer), "")
		if err != nil {
			t.Fatal(err)
		}
		res := Extract(ctx, store, []Platform{{ManifestDigest: d, Layers: []Layer{{Digest: d}}}}, lim)
		if res.Extracted+res.Skipped != 1 {
			t.Fatalf("extracted=%d skipped=%d", res.Extracted, res.Skipped)
		}
	})
}

// FuzzResolve covers manifest and index parsing.
func FuzzResolve(f *testing.F) {
	f.Add([]byte(`{"schemaVersion":2,"layers":[{"digest":"sha256:` + string(bytes.Repeat([]byte("a"), 64)) + `"}]}`))
	f.Add([]byte(`{"manifests":[{"digest":"sha256:` + string(bytes.Repeat([]byte("b"), 64)) + `","platform":{"os":"linux","architecture":"amd64"}}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		ctx := context.Background()
		store := cas.NewMem()
		d, _, err := store.Put(ctx, bytes.NewReader(b), "")
		if err != nil {
			t.Fatal(err)
		}
		Resolve(ctx, store, d)
	})
}

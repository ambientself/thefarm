package image

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/ambientself/thefarm/internal/core/cas"
)

// rpmHeader builds a minimal rpm header blob (index entries + data section,
// all big-endian). epoch < 0 omits the epoch tag; pad appends a dummy BIN
// entry of that many bytes to inflate the blob past container-format
// overflow thresholds.
func rpmHeader(t *testing.T, name, version, release, sourcerpm string, epoch, pad int) []byte {
	t.Helper()
	type ent struct{ Tag, Typ, Off, Cnt uint32 }
	var ents []ent
	var data []byte
	if epoch >= 0 {
		ents = append(ents, ent{rpmTagEpoch, rpmTypeInt32, uint32(len(data)), 1})
		data = binary.BigEndian.AppendUint32(data, uint32(epoch))
	}
	addStr := func(tag uint32, s string) {
		if s == "" {
			return
		}
		ents = append(ents, ent{tag, rpmTypeString, uint32(len(data)), 1})
		data = append(data, s...)
		data = append(data, 0)
	}
	addStr(rpmTagName, name)
	addStr(rpmTagVersion, version)
	addStr(rpmTagRelease, release)
	addStr(rpmTagSourceRPM, sourcerpm)
	if pad > 0 {
		ents = append(ents, ent{5000, 7, uint32(len(data)), uint32(pad)}) // unknown BIN tag
		data = append(data, make([]byte, pad)...)
	}
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, uint32(len(ents)))
	binary.Write(&buf, binary.BigEndian, uint32(len(data)))
	for _, e := range ents {
		binary.Write(&buf, binary.BigEndian, e)
	}
	buf.Write(data)
	return buf.Bytes()
}

// sqliteRpmDB builds a real rpmdb.sqlite with the given header blobs, via
// the sqlite driver the module already carries.
func sqliteRpmDB(t *testing.T, blobs [][]byte) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rpmdb.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i, b := range blobs {
		if _, err := db.Exec(`INSERT INTO Packages(hnum, blob) VALUES(?, ?)`, i+1, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// bdbRpmDB builds a little-endian BerkeleyDB hash file (512-byte pages) with
// one hash page whose values reference overflow-page chains, the way rpm
// stores header blobs.
func bdbRpmDB(t *testing.T, blobs [][]byte) []byte {
	t.Helper()
	const ps = 512
	le := binary.LittleEndian
	hash := make([]byte, ps)
	hash[25] = 13 // sorted hash page
	le.PutUint16(hash[20:22], uint16(2*len(blobs)))
	pos := 26 + 4*len(blobs) // after the index array (2 u16s per pair)
	var ovf [][]byte
	nextPg := uint32(2) // 0 = metadata, 1 = hash page
	for i, blob := range blobs {
		keyOff := pos
		hash[keyOff] = 1 // H_KEYDATA
		le.PutUint32(hash[keyOff+1:], uint32(i+1))
		pos += 5
		valOff := pos
		hash[valOff] = 3 // HOFFPAGE
		le.PutUint32(hash[valOff+4:], nextPg)
		le.PutUint32(hash[valOff+8:], uint32(len(blob)))
		pos += 12
		le.PutUint16(hash[26+4*i:], uint16(keyOff))
		le.PutUint16(hash[26+4*i+2:], uint16(valOff))
		for o := 0; o < len(blob); o += ps - 26 {
			end := min(o+ps-26, len(blob))
			pg := make([]byte, ps)
			pg[25] = 7 // overflow page
			copy(pg[26:], blob[o:end])
			if end < len(blob) {
				le.PutUint32(pg[16:20], nextPg+1)
			} else {
				le.PutUint16(pg[22:24], uint16(end-o))
			}
			ovf = append(ovf, pg)
			nextPg++
		}
	}
	meta := make([]byte, ps)
	le.PutUint32(meta[12:16], bdbHashMagic)
	le.PutUint32(meta[20:24], ps)
	meta[25] = 8 // hash metadata page
	le.PutUint32(meta[32:36], uint32(1+len(ovf)))
	out := append(meta, hash...)
	for _, pg := range ovf {
		out = append(out, pg...)
	}
	return out
}

// ndbRpmDB builds an rpm ndb (Packages.db) with one slot page.
func ndbRpmDB(t *testing.T, blobs [][]byte) []byte {
	t.Helper()
	le := binary.LittleEndian
	buf := make([]byte, 4096) // header + 254 slots fill one slot page exactly
	le.PutUint32(buf[0:], ndbHeaderMagic)
	le.PutUint32(buf[12:], 1) // one slot page
	for off := 32; off+16 <= 4096; off += 16 {
		le.PutUint32(buf[off:], ndbSlotMagic)
	}
	for i, blob := range blobs {
		blk := len(buf) / 16
		slot := 32 + i*16
		le.PutUint32(buf[slot+4:], uint32(i+1))
		le.PutUint32(buf[slot+8:], uint32(blk))
		le.PutUint32(buf[slot+12:], uint32((16+len(blob)+15)/16))
		hdr := make([]byte, 16)
		le.PutUint32(hdr[0:], ndbBlobMagic)
		le.PutUint32(hdr[4:], uint32(i+1))
		le.PutUint32(hdr[12:], uint32(len(blob)))
		buf = append(buf, hdr...)
		buf = append(buf, blob...)
		if pad := (16 - len(buf)%16) % 16; pad > 0 {
			buf = append(buf, make([]byte, pad)...)
		}
	}
	return buf
}

func extractOne(t *testing.T, entries []entry) Result {
	t.Helper()
	ctx := context.Background()
	store := cas.NewMem()
	l1 := put(t, store, gzLayer(t, entries))
	md := manifestFor(t, store, l1)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	res := Extract(ctx, store, platforms, Limits{})
	if res.Extracted != 1 || res.Skipped != 0 {
		t.Fatalf("extracted=%d skipped=%d notes=%v", res.Extracted, res.Skipped, res.Notes)
	}
	return res
}

func TestExtractRpmSqlite(t *testing.T) {
	db := sqliteRpmDB(t, [][]byte{
		// Padded past one 4 KiB page so the row spills into overflow pages;
		// epoch 1 must surface in the EVR; the subpackage also emits its
		// source package (openssl).
		rpmHeader(t, "openssl-libs", "3.0.7", "1.el9", "openssl-3.0.7-1.el9.src.rpm", 1, 9000),
		rpmHeader(t, "bash", "5.1.8", "6.el9", "bash-5.1.8-6.el9.src.rpm", -1, 0),
		rpmHeader(t, "gpg-pubkey", "fd431d51", "4ae0493b", "", -1, 0), // pseudo-package, skipped
	})
	res := extractOne(t, []entry{
		{"etc/os-release", "ID=\"rhel\"\nVERSION_ID=\"9.4\"\n"},
		{"usr/lib/sysimage/rpm/rpmdb.sqlite", string(db)},
	})
	want := []Package{
		{"Red Hat", "bash", "5.1.8-6.el9"},
		{"Red Hat", "openssl", "1:3.0.7-1.el9"},
		{"Red Hat", "openssl-libs", "1:3.0.7-1.el9"},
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

func TestExtractRpmBdb(t *testing.T) {
	db := bdbRpmDB(t, [][]byte{
		// 600-byte pad: the blob spans two 512-byte overflow pages.
		rpmHeader(t, "openssl-libs", "1.1.1k", "7.el8", "openssl-1.1.1k-7.el8.src.rpm", 1, 600),
	})
	res := extractOne(t, []entry{
		{"etc/os-release", "ID=\"rocky\"\nVERSION_ID=\"8.9\"\n"},
		{"var/lib/rpm/Packages", string(db)},
	})
	want := []Package{
		{"Rocky Linux:8", "openssl", "1:1.1.1k-7.el8"},
		{"Rocky Linux:8", "openssl-libs", "1:1.1.1k-7.el8"},
	}
	if len(res.Packages) != 2 || res.Packages[0] != want[0] || res.Packages[1] != want[1] {
		t.Fatalf("packages = %+v, want %+v", res.Packages, want)
	}
}

func TestExtractRpmNdb(t *testing.T) {
	db := ndbRpmDB(t, [][]byte{
		rpmHeader(t, "libopenssl1_1", "1.1.1l", "1.1", "openssl-1_1-1.1.1l-1.1.src.rpm", -1, 0),
	})
	res := extractOne(t, []entry{
		{"etc/os-release", "ID=\"sles\"\nVERSION_ID=\"15.5\"\n"},
		{"var/lib/rpm/Packages.db", string(db)},
	})
	want := []Package{
		{"SUSE", "libopenssl1_1", "1.1.1l-1.1"},
		{"SUSE", "openssl-1_1", "1.1.1l-1.1"},
	}
	if len(res.Packages) != 2 || res.Packages[0] != want[0] || res.Packages[1] != want[1] {
		t.Fatalf("packages = %+v, want %+v", res.Packages, want)
	}
}

func TestRpmDBPriority(t *testing.T) {
	// An image migrated from ndb to sqlite keeps the stale Packages.db
	// around; the modern format must win.
	files := map[string][]byte{
		"etc/os-release":           []byte("ID=rhel\nVERSION_ID=9.4\n"),
		"var/lib/rpm/rpmdb.sqlite": sqliteRpmDB(t, [][]byte{rpmHeader(t, "new-pkg", "2.0", "1", "", -1, 0)}),
		"var/lib/rpm/Packages.db":  ndbRpmDB(t, [][]byte{rpmHeader(t, "old-pkg", "1.0", "1", "", -1, 0)}),
	}
	pkgs := parseFiles(files, nil)
	if len(pkgs) != 1 || pkgs[0].Name != "new-pkg" {
		t.Fatalf("packages = %+v", pkgs)
	}
}

func TestRpmOversizedDBStillRead(t *testing.T) {
	// An rpm DB larger than the general tracked-file cap must still be read:
	// rpmDBMaxBytes applies to these paths. Checked at the walkLayer level
	// with a tiny general cap instead of a >16MiB fixture.
	ctx := context.Background()
	store := cas.NewMem()
	db := ndbRpmDB(t, [][]byte{rpmHeader(t, "zlib", "1.2.11", "1", "", -1, 0)})
	l1 := put(t, store, gzLayer(t, []entry{
		{"etc/os-release", "ID=sles\nVERSION_ID=15.5\n"},
		{"var/lib/rpm/Packages.db", string(db)},
	}))
	md := manifestFor(t, store, l1)
	platforms, _, err := Resolve(ctx, store, md)
	if err != nil {
		t.Fatal(err)
	}
	res := Extract(ctx, store, platforms, Limits{MaxFileBytes: 8}) // smaller than both files
	// os-release (non-rpm path) is over the cap and dropped, so no ecosystem
	// and no packages — but the rpm DB itself was not the limiting factor.
	if len(res.Packages) != 0 {
		t.Fatalf("packages = %+v", res.Packages)
	}
	res = Extract(ctx, store, platforms, Limits{MaxFileBytes: 4096}) // os-release fits, DB is 4KiB+
	if len(res.Packages) != 1 || res.Packages[0].Name != "zlib" {
		t.Fatalf("packages = %+v", res.Packages)
	}
}

func TestSourceRPMName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"openssl-3.0.7-1.el9.src.rpm", "openssl"},
		{"openssl-1_1-1.1.1l-1.1.src.rpm", "openssl-1_1"},
		{"bash-5.1.8-6.el9.src.rpm", "bash"},
		{"kernel-default-5.14.21-150500.55.83.1.nosrc.rpm", "kernel-default"},
		{"not-a-sourcerpm", ""},
		{"", ""},
	} {
		if got := sourceRPMName(c.in); got != c.want {
			t.Errorf("sourceRPMName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRpmEcosystems(t *testing.T) {
	for _, c := range []struct{ osrel, want string }{
		{"ID=\"rhel\"\nVERSION_ID=\"9.4\"\n", "Red Hat"},
		{"ID=almalinux\nVERSION_ID=\"9.3\"\n", "AlmaLinux:9"},
		{"ID=\"rocky\"\nVERSION_ID=\"8.9\"\n", "Rocky Linux:8"},
		{"ID=mariner\nVERSION_ID=\"2.0\"\n", "Azure Linux:2"},
		{"ID=azurelinux\nVERSION_ID=\"3.0\"\n", "Azure Linux:3"},
		{"ID=sles\nVERSION_ID=\"15.5\"\n", "SUSE"},
		{"ID=opensuse-tumbleweed\nVERSION_ID=\"20240301\"\n", "openSUSE:Tumbleweed"},
		{"ID=opensuse-leap\nVERSION_ID=\"15.5\"\n", "openSUSE"},
		// No OSV ecosystem exists for these; they must map to nothing rather
		// than poison the query batch.
		{"ID=fedora\nVERSION_ID=41\n", ""},
		{"ID=amzn\nVERSION_ID=\"2023\"\n", ""},
	} {
		got := osEcosystem(map[string][]byte{"etc/os-release": []byte(c.osrel)})
		if got != c.want {
			t.Errorf("osEcosystem(%q) = %q, want %q", c.osrel, got, c.want)
		}
	}
}

func TestRpmGarbageDBs(t *testing.T) {
	// Garbage under any rpm DB path must yield nothing, not break extraction.
	for _, name := range rpmDBPaths {
		res := extractOne(t, []entry{
			{"etc/os-release", "ID=rhel\nVERSION_ID=9.4\n"},
			{name, "not a database at all, just bytes that are long enough to matter"},
		})
		if len(res.Packages) != 0 {
			t.Fatalf("%s: packages = %+v", name, res.Packages)
		}
	}
}

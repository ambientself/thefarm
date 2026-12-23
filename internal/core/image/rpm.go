package image

// rpm database parsing: the three container formats rpm has used — BerkeleyDB
// hash (var/lib/rpm/Packages, the RHEL<=8 era), ndb (Packages.db, SUSE), and
// sqlite (rpmdb.sqlite, Fedora/RHEL9+) — each read directly from bytes pulled
// out of layer tars. github.com/knqyf263/go-rpmdb was considered and passed
// over: every one of its backends only opens paths on disk, which would break
// this package's never-touches-disk guarantee (and its sqlite backend drags
// in a second sqlite driver). All the scan needs from a database is the
// installed packages' header blobs, so these readers do only that, skipping
// anything malformed rather than failing the extraction.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// parseRpmDB reads one rpm database file (any of the three container
// formats, sniffed by magic) into packages under the given OSV ecosystem.
//
// Naming: OSV's rpm-distro records are inconsistent about whether advisories
// key on the binary or the source package (AlmaLinux lists binary rpms, Rocky
// Linux mostly sources, Red Hat both), so each installed rpm is emitted under
// its own name and, when different, its source package's name too — the
// findings table is per (version, advisory), so an advisory matching both
// still counts once. Versions are rpm EVR strings ("1:3.0.7-1.el9"), with the
// epoch prefix only when the header carries one; OSV's rpm comparator treats
// a missing epoch as 0.
func parseRpmDB(b []byte, eco string) []Package {
	var blobs [][]byte
	switch {
	case bytes.HasPrefix(b, []byte("SQLite format 3\x00")):
		blobs = sqliteHeaderBlobs(b)
	case len(b) >= 512 && (binary.LittleEndian.Uint32(b[12:16]) == bdbHashMagic ||
		binary.BigEndian.Uint32(b[12:16]) == bdbHashMagic):
		blobs = bdbHeaderBlobs(b)
	case len(b) >= 32 && binary.LittleEndian.Uint32(b[0:4]) == ndbHeaderMagic:
		blobs = ndbHeaderBlobs(b)
	default:
		return nil
	}
	var out []Package
	seen := map[Package]bool{}
	add := func(p Package) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, blob := range blobs {
		name, evr, src, ok := rpmHeaderNEVR(blob)
		if !ok || name == "gpg-pubkey" { // imported signing keys, not packages
			continue
		}
		add(Package{Ecosystem: eco, Name: name, Version: evr})
		if src != "" && src != name {
			add(Package{Ecosystem: eco, Name: src, Version: evr})
		}
	}
	return out
}

// --- rpm header blobs ---

// An rpm header blob (the value stored per package in every database format)
// is: index length (il), data length (dl), both big-endian u32; il index
// entries of (tag, type, offset, count), all big-endian; then dl bytes of
// data the offsets point into. Region/dribble bookkeeping (tags 61-63) needs
// no special handling here: the plain entries carry correct absolute offsets
// either way, and unknown tags are skipped.
const (
	rpmTagName      = 1000
	rpmTagVersion   = 1001
	rpmTagRelease   = 1002
	rpmTagEpoch     = 1003
	rpmTagSourceRPM = 1044

	rpmTypeInt32  = 4
	rpmTypeString = 6
)

func rpmHeaderNEVR(blob []byte) (name, evr, source string, ok bool) {
	if len(blob) < 8 {
		return "", "", "", false
	}
	il := int64(binary.BigEndian.Uint32(blob[0:4]))
	dl := int64(binary.BigEndian.Uint32(blob[4:8]))
	dataStart := 8 + il*16
	dataEnd := dataStart + dl
	if il < 1 || il > 1<<16 || dl < 0 || dataEnd > int64(len(blob)) {
		return "", "", "", false
	}
	readStr := func(off int64) string {
		if off < 0 || dataStart+off >= dataEnd {
			return ""
		}
		s := blob[dataStart+off : dataEnd]
		i := bytes.IndexByte(s, 0)
		if i < 0 {
			return ""
		}
		return string(s[:i])
	}
	var version, release string
	var epoch uint32
	hasEpoch := false
	for i := int64(0); i < il; i++ {
		e := blob[8+i*16 : 8+i*16+16]
		tag := int32(binary.BigEndian.Uint32(e[0:4]))
		typ := binary.BigEndian.Uint32(e[4:8])
		off := int64(int32(binary.BigEndian.Uint32(e[8:12])))
		switch {
		case tag == rpmTagName && typ == rpmTypeString:
			name = readStr(off)
		case tag == rpmTagVersion && typ == rpmTypeString:
			version = readStr(off)
		case tag == rpmTagRelease && typ == rpmTypeString:
			release = readStr(off)
		case tag == rpmTagSourceRPM && typ == rpmTypeString:
			source = sourceRPMName(readStr(off))
		case tag == rpmTagEpoch && typ == rpmTypeInt32:
			if off >= 0 && dataStart+off+4 <= dataEnd {
				epoch = binary.BigEndian.Uint32(blob[dataStart+off:])
				hasEpoch = true
			}
		}
	}
	if name == "" || version == "" || release == "" {
		return "", "", "", false
	}
	evr = version + "-" + release
	if hasEpoch {
		evr = fmt.Sprintf("%d:%s", epoch, evr)
	}
	return name, evr, source, true
}

// sourceRPMName extracts the source package name from a SOURCERPM value like
// "openssl-3.0.7-1.el9.src.rpm" by stripping the extension and the last two
// dash-separated fields (version, release). Anything not shaped like a
// source rpm filename yields nothing.
func sourceRPMName(s string) string {
	base, ok := strings.CutSuffix(s, ".src.rpm")
	if !ok {
		base, ok = strings.CutSuffix(s, ".nosrc.rpm")
	}
	if !ok {
		return ""
	}
	s = base
	i := strings.LastIndexByte(s, '-')
	if i <= 0 {
		return ""
	}
	j := strings.LastIndexByte(s[:i], '-')
	if j <= 0 {
		return ""
	}
	return s[:j]
}

// --- BerkeleyDB hash (var/lib/rpm/Packages) ---

const bdbHashMagic = 0x00061561

// bdbHeaderBlobs walks a BerkeleyDB hash file: a 512-byte metadata page
// (magic at offset 12, page size at 20, last page number at 32, either byte
// order), then fixed-size pages. Hash pages (types 2 and 13) hold an array
// of u16 offsets to key/value entries in alternation; rpm's header blobs are
// large, so the values are HOFFPAGE (type 3) references into chains of
// overflow pages (type 7).
func bdbHeaderBlobs(b []byte) [][]byte {
	var ord binary.ByteOrder = binary.LittleEndian
	if binary.BigEndian.Uint32(b[12:16]) == bdbHashMagic {
		ord = binary.BigEndian
	}
	if b[25] != 8 || b[24] != 0 { // hash metadata page type, no encryption
		return nil
	}
	ps := int64(ord.Uint32(b[20:24]))
	if ps < 512 || ps > 65536 || ps&(ps-1) != 0 {
		return nil
	}
	npages := int64(len(b)) / ps
	last := min(int64(ord.Uint32(b[32:36])), npages-1)
	page := func(n int64) []byte {
		if n < 1 || n >= npages {
			return nil
		}
		return b[n*ps : (n+1)*ps]
	}
	var blobs [][]byte
	budget := 2 * int64(len(b)) // total blob bytes; a sane DB stays under len(b)
	for pg := int64(1); pg <= last; pg++ {
		p := page(pg)
		if t := p[25]; t != 2 && t != 13 { // unsorted / sorted hash page
			continue
		}
		n := int(ord.Uint16(p[20:22]))
		if n%2 != 0 || 26+2*n > len(p) {
			continue
		}
		for i := 1; i < n; i += 2 { // odd indexes are the values
			off := int(ord.Uint16(p[26+2*i : 26+2*i+2]))
			if off+12 > len(p) || p[off] != 3 { // HOFFPAGE entries only
				continue
			}
			opg := int64(ord.Uint32(p[off+4 : off+8]))
			olen := int64(ord.Uint32(p[off+8 : off+12]))
			if olen <= 0 || olen > int64(len(b)) || olen > budget {
				continue
			}
			budget -= olen
			blob := make([]byte, 0, olen)
			for hops := int64(0); opg != 0 && hops <= npages && int64(len(blob)) < olen; hops++ {
				op := page(opg)
				if op == nil || op[25] != 7 { // overflow page
					blob = nil
					break
				}
				data := op[26:]
				if next := int64(ord.Uint32(op[16:20])); next == 0 {
					data = data[:min(int(ord.Uint16(op[22:24])), len(data))]
					opg = 0
				} else {
					opg = next
				}
				blob = append(blob, data...)
			}
			if int64(len(blob)) >= olen {
				blobs = append(blobs, blob[:olen])
			}
		}
	}
	return blobs
}

// --- ndb (var/lib/rpm/Packages.db, SUSE) ---

const (
	ndbHeaderMagic = 'R' | 'p'<<8 | 'm'<<16 | 'P'<<24
	ndbSlotMagic   = 'S' | 'l'<<8 | 'o'<<16 | 't'<<24
	ndbBlobMagic   = 'B' | 'l'<<8 | 'b'<<16 | 'S'<<24
)

// ndbHeaderBlobs walks rpm's "new" database: a 32-byte header (slot page
// count at offset 12), 4 KiB slot pages of 16-byte slots (the header
// occupies the first two), each used slot pointing at a 16-byte-aligned
// block holding a blob header and the package's header blob. Little-endian
// throughout.
func ndbHeaderBlobs(b []byte) [][]byte {
	le := binary.LittleEndian
	if le.Uint32(b[4:8]) != 0 { // NDB version
		return nil
	}
	npages := int64(le.Uint32(b[12:16]))
	if npages == 0 || npages > 2048 {
		return nil
	}
	var blobs [][]byte
	// Slots may all point at one large block; the budget keeps the header
	// parsing that follows proportional to the file, as a real DB is.
	budget := 2 * int64(len(b))
	for i := int64(0); i < npages*256-2; i++ {
		off := 32 + i*16
		if off+16 > int64(len(b)) {
			break
		}
		if le.Uint32(b[off:]) != ndbSlotMagic {
			continue
		}
		pkg := le.Uint32(b[off+4:])
		if pkg == 0 { // free slot
			continue
		}
		blk := int64(le.Uint32(b[off+8:])) * 16
		if blk < 0 || blk+16 > int64(len(b)) {
			continue
		}
		if le.Uint32(b[blk:]) != ndbBlobMagic || le.Uint32(b[blk+4:]) != pkg {
			continue
		}
		bl := int64(le.Uint32(b[blk+12:]))
		if bl <= 0 || blk+16+bl > int64(len(b)) || bl > budget {
			continue
		}
		budget -= bl
		blobs = append(blobs, b[blk+16:blk+16+bl])
	}
	return blobs
}

// --- sqlite (var/lib/rpm/rpmdb.sqlite) ---

// sqliteHeaderBlobs reads the blob column of every row in the Packages table
// of an sqlite database, via a minimal reader for the sqlite file format
// (table b-trees, records, overflow chains) — the stored driver is for the
// farm's own metadata DB on disk, not for parsing in-memory bytes.
func sqliteHeaderBlobs(b []byte) [][]byte {
	f := openSqlite(b)
	if f == nil {
		return nil
	}
	root := f.tableRoot("Packages")
	if root == 0 {
		return nil
	}
	var blobs [][]byte
	f.walk(root, func(payload []byte) bool {
		// Schema: (hnum INTEGER PRIMARY KEY, blob BLOB); the key column is
		// serialized as NULL (it lives in the rowid), the blob is column 2.
		vals, ok := recordValues(payload, 2)
		if ok && len(vals) == 2 && vals[1].serial >= 12 && vals[1].serial%2 == 0 {
			blobs = append(blobs, vals[1].data)
		}
		return true
	})
	return blobs
}

type sqliteFile struct {
	b      []byte
	ps     int64 // page size
	usable int64 // page size minus reserved bytes
	// budget bounds the payload bytes all cells may assemble: cells can
	// share one overflow chain, so without it a crafted file costs
	// cells x chain length copies.
	budget int64
}

func openSqlite(b []byte) *sqliteFile {
	if len(b) < 512 {
		return nil
	}
	ps := int64(binary.BigEndian.Uint16(b[16:18]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps > 65536 || ps&(ps-1) != 0 {
		return nil
	}
	usable := ps - int64(b[20])
	if usable < 480 {
		return nil
	}
	return &sqliteFile{b: b, ps: ps, usable: usable, budget: 2 * int64(len(b))}
}

func (f *sqliteFile) page(n int64) []byte { // pages are numbered from 1
	// n comes from the file (an 8-byte rootpage or child pointer): compare
	// by division, since n*f.ps can overflow to a negative offset.
	if n < 1 || n > int64(len(f.b))/f.ps {
		return nil
	}
	return f.b[(n-1)*f.ps : n*f.ps]
}

// tableRoot finds the root page of the named table in sqlite_master
// (columns: type, name, tbl_name, rootpage, sql), whose b-tree is rooted at
// page 1.
func (f *sqliteFile) tableRoot(name string) int64 {
	var root int64
	f.walk(1, func(payload []byte) bool {
		vals, ok := recordValues(payload, 4)
		if !ok || len(vals) < 4 {
			return true
		}
		if string(vals[0].data) == "table" && strings.EqualFold(string(vals[1].data), name) {
			root = intValue(vals[3])
			return false
		}
		return true
	})
	return root
}

// walk visits every row payload in the table b-tree rooted at page n,
// stopping early when fn returns false, with a visit budget so a corrupt
// (cyclic) tree cannot loop: a well-formed tree touches each page once.
func (f *sqliteFile) walk(n int64, fn func(payload []byte) bool) bool {
	budget := int64(len(f.b))/f.ps + 1
	return f.walkTable(n, 0, &budget, fn)
}

func (f *sqliteFile) walkTable(n int64, depth int, budget *int64, fn func(payload []byte) bool) bool {
	if depth > 32 || *budget <= 0 {
		return false
	}
	*budget--
	p := f.page(n)
	if p == nil {
		return false
	}
	hdr := int64(0)
	if n == 1 {
		hdr = 100 // the database header shares page 1
	}
	if hdr+12 > int64(len(p)) {
		return false
	}
	ncell := int64(binary.BigEndian.Uint16(p[hdr+3 : hdr+5]))
	switch p[hdr] {
	case 5: // interior table page: cells are (child page, rowid key)
		if hdr+12+2*ncell > int64(len(p)) {
			return false
		}
		for i := int64(0); i < ncell; i++ {
			off := int64(binary.BigEndian.Uint16(p[hdr+12+2*i:]))
			if off+4 > int64(len(p)) {
				return false
			}
			if !f.walkTable(int64(binary.BigEndian.Uint32(p[off:])), depth+1, budget, fn) {
				return false
			}
		}
		return f.walkTable(int64(binary.BigEndian.Uint32(p[hdr+8:hdr+12])), depth+1, budget, fn)
	case 13: // leaf table page: cells are (payload length, rowid, payload)
		if hdr+8+2*ncell > int64(len(p)) {
			return false
		}
		for i := int64(0); i < ncell; i++ {
			off := int64(binary.BigEndian.Uint16(p[hdr+8+2*i:]))
			payload, ok := f.leafCell(p, off)
			if !ok {
				return false
			}
			if !fn(payload) {
				return false
			}
		}
		return true
	}
	return false
}

// leafCell reads one table-leaf cell's full payload, following the overflow
// chain when the payload spills past the page-local threshold.
func (f *sqliteFile) leafCell(p []byte, off int64) ([]byte, bool) {
	plen, n1, ok := sqliteVarint(p, off)
	if !ok || plen < 0 || plen > int64(len(f.b)) || plen > f.budget {
		return nil, false
	}
	f.budget -= plen
	_, n2, ok := sqliteVarint(p, off+n1) // rowid, unused
	if !ok {
		return nil, false
	}
	start := off + n1 + n2
	u, x := f.usable, f.usable-35
	if plen <= x {
		if start+plen > int64(len(p)) {
			return nil, false
		}
		return p[start : start+plen], true
	}
	m := (u-12)*32/255 - 23
	local := m + (plen-m)%(u-4)
	if local > x {
		local = m
	}
	if start+local+4 > int64(len(p)) {
		return nil, false
	}
	out := make([]byte, 0, plen)
	out = append(out, p[start:start+local]...)
	next := int64(binary.BigEndian.Uint32(p[start+local:]))
	for hops := int64(0); next != 0 && int64(len(out)) < plen; hops++ {
		if hops > int64(len(f.b))/f.ps {
			return nil, false
		}
		op := f.page(next)
		if op == nil {
			return nil, false
		}
		next = int64(binary.BigEndian.Uint32(op[0:4]))
		out = append(out, op[4:u]...)
	}
	if int64(len(out)) < plen {
		return nil, false
	}
	return out[:plen], true
}

// recordValues decodes up to max leading columns of an sqlite record
// (header of serial types, then the values back to back).
type recordValue struct {
	serial int64
	data   []byte
}

func recordValues(payload []byte, max int) ([]recordValue, bool) {
	hlen, n, ok := sqliteVarint(payload, 0)
	if !ok || hlen < n || hlen > int64(len(payload)) {
		return nil, false
	}
	var vals []recordValue
	body := hlen
	for off := n; off < hlen && len(vals) < max; {
		st, sn, ok := sqliteVarint(payload, off)
		if !ok {
			return nil, false
		}
		off += sn
		sz := serialSize(st)
		if sz < 0 || body+sz > int64(len(payload)) {
			return nil, false
		}
		vals = append(vals, recordValue{st, payload[body : body+sz]})
		body += sz
	}
	return vals, true
}

func serialSize(st int64) int64 {
	switch st {
	case 0, 8, 9: // NULL, literal 0, literal 1
		return 0
	case 1, 2, 3, 4:
		return st
	case 5:
		return 6
	case 6, 7:
		return 8
	}
	if st >= 12 { // blob (even) or text (odd)
		return (st - 12) / 2
	}
	return -1
}

func intValue(v recordValue) int64 {
	switch v.serial {
	case 8:
		return 0
	case 9:
		return 1
	}
	var out int64
	for _, c := range v.data {
		out = out<<8 | int64(c)
	}
	return out
}

// sqliteVarint reads sqlite's big-endian 7-bit varint (at most 9 bytes, the
// ninth using all 8 bits).
func sqliteVarint(b []byte, off int64) (v, n int64, ok bool) {
	for i := int64(0); i < 9; i++ {
		if off+i >= int64(len(b)) {
			return 0, 0, false
		}
		c := b[off+i]
		if i == 8 {
			return v<<8 | int64(c), 9, true
		}
		v = v<<7 | int64(c&0x7f)
		if c&0x80 == 0 {
			return v, i + 1, true
		}
	}
	return 0, 0, false
}

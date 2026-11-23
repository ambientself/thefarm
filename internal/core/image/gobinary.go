package image

import (
	"bytes"
	"debug/buildinfo"
	"encoding/binary"
	"strings"
)

// Go binaries carry their module list (path@version per dependency) embedded
// by the toolchain; OSV publishes Go advisories against exactly those module
// paths, so a binary in a layer is as scannable as a package database. The
// walk stays streaming and bounded: a candidate must have executable mode
// bits and a plausible size, its first bytes must be an ELF or Mach-O magic,
// and only then is it buffered (one at a time, capped) for
// debug/buildinfo.Read; per layer at most maxGoBinariesPerLayer candidates
// are parsed.

// goBinaryMinBytes filters out the long tail of small system executables: no
// Go binary with build info is anywhere near this small.
const goBinaryMinBytes = 1 << 20

// maxGoBinariesPerLayer caps how many magic-matching candidates one layer
// may ask to parse (a variable only so tests can lower it).
var maxGoBinariesPerLayer = 64

func goBinaryCandidate(mode, size int64, lim Limits) bool {
	return mode&0o111 != 0 && size >= goBinaryMinBytes && size <= lim.goBinaryCap()
}

func executableMagic(m []byte) bool {
	if len(m) < 4 {
		return false
	}
	if m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F' {
		return true
	}
	switch binary.BigEndian.Uint32(m) {
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe: // Mach-O, both widths and byte orders
		return true
	}
	return false
}

// goBinaryPackages reads a binary's embedded build info into Go-ecosystem
// packages, nil when it is not a Go binary. Version handling, matching what
// osv-scanner sends: the module "v" prefix is stripped (OSV Go advisories
// use bare semver), pseudo-versions go as-is (OSV's semver comparison
// evaluates them), and "(devel)" or empty versions are dropped — that is
// usually the main module itself, which OSV could not say anything about
// without a real version. The toolchain becomes a package too ("stdlib" at
// the Go version, the name OSV publishes standard-library advisories
// against). Replace directives win over the original module: the replacement
// is the code that was built in.
func goBinaryPackages(b []byte) []Package {
	bi, err := buildinfo.Read(bytes.NewReader(b))
	if err != nil || bi == nil {
		return nil
	}
	return buildInfoPackages(bi)
}

func buildInfoPackages(bi *buildinfo.BuildInfo) []Package {
	var out []Package
	add := func(path, ver string) {
		if path == "" || ver == "" || ver == "(devel)" {
			return
		}
		out = append(out, Package{Ecosystem: "Go", Name: path, Version: strings.TrimPrefix(ver, "v")})
	}
	if gv, _, _ := strings.Cut(bi.GoVersion, " "); strings.HasPrefix(gv, "go1") {
		add("stdlib", strings.TrimPrefix(gv, "go"))
	}
	add(bi.Main.Path, bi.Main.Version)
	for _, d := range bi.Deps {
		m := d
		if m.Replace != nil {
			m = m.Replace
		}
		add(m.Path, m.Version)
	}
	return out
}

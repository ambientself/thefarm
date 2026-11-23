package image

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
)

// parseFiles turns the collected tracked files and Go-binary build info into
// a package list.
func parseFiles(files map[string][]byte, gobins map[string][]Package) []Package {
	var out []Package
	eco := osEcosystem(files)
	if eco != "" {
		for _, p := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
			if b, ok := files[p]; ok {
				out = append(out, parseApkInstalled(b, eco)...)
				break
			}
		}
		if b, ok := files["var/lib/dpkg/status"]; ok {
			out = append(out, parseDpkgStanzas(b, eco, true)...)
		}
		for p, b := range files {
			if strings.HasPrefix(p, "var/lib/dpkg/status.d/") {
				out = append(out, parseDpkgStanzas(b, eco, false)...)
			}
		}
		for _, p := range rpmDBPaths {
			if b, ok := files[p]; ok {
				if pkgs := parseRpmDB(b, eco); len(pkgs) > 0 {
					out = append(out, pkgs...)
					break
				}
			}
		}
	}
	for _, pkgs := range gobins {
		out = append(out, pkgs...)
	}
	for p, b := range files {
		switch {
		case strings.HasSuffix(p, ".dist-info/METADATA"), strings.HasSuffix(p, ".egg-info/PKG-INFO"):
			if name, ver := parseKVHeaders(b, "Name", "Version"); name != "" && ver != "" {
				out = append(out, Package{Ecosystem: "PyPI", Name: name, Version: ver})
			}
		case strings.HasSuffix(p, "/package.json"):
			var pj struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			if json.Unmarshal(b, &pj) == nil && pj.Name != "" && pj.Version != "" {
				out = append(out, Package{Ecosystem: "npm", Name: pj.Name, Version: pj.Version})
			}
		}
	}
	return out
}

// osEcosystem derives the OSV ecosystem string for the image's OS packages
// from os-release. Empty means unknown: OS packages are then skipped (OSV has
// no data to match them against).
func osEcosystem(files map[string][]byte) string {
	var b []byte
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		if v, ok := files[p]; ok {
			b = v
			break
		}
	}
	if b == nil {
		return ""
	}
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[k] = strings.Trim(v, `"'`)
	}
	id, verID := kv["ID"], kv["VERSION_ID"]
	majMin := func(s string) string {
		parts := strings.SplitN(s, ".", 3)
		if len(parts) >= 2 {
			return parts[0] + "." + parts[1]
		}
		return s
	}
	switch id {
	case "alpine":
		if verID == "" {
			return ""
		}
		return "Alpine:v" + majMin(verID) // OSV requires the v prefix
	case "debian":
		if major, _, _ := strings.Cut(verID, "."); major != "" {
			return "Debian:" + major
		}
		return ""
	case "ubuntu":
		if verID == "" {
			return ""
		}
		eco := "Ubuntu:" + verID
		if strings.Contains(kv["VERSION"], "LTS") {
			eco += ":LTS"
		}
		return eco
	case "wolfi":
		return "Wolfi"
	case "chainguard":
		return "Chainguard"
	case "rhel":
		// Red Hat records carry CPE-style suffixes (Red Hat:enterprise_linux:9);
		// the bare ecosystem matches across them, and os-release has no clean
		// mapping onto those suffixes anyway.
		return "Red Hat"
	case "almalinux":
		if major, _, _ := strings.Cut(verID, "."); major != "" {
			return "AlmaLinux:" + major
		}
		return ""
	case "rocky":
		if major, _, _ := strings.Cut(verID, "."); major != "" {
			return "Rocky Linux:" + major
		}
		return ""
	case "mariner", "azurelinux":
		// CBL-Mariner and its successor both publish under Azure Linux.
		if major, _, _ := strings.Cut(verID, "."); major != "" {
			return "Azure Linux:" + major
		}
		return ""
	case "sles", "sle-micro":
		return "SUSE"
	case "opensuse-tumbleweed":
		return "openSUSE:Tumbleweed"
	case "opensuse-leap", "opensuse":
		return "openSUSE"
	}
	// Deliberately unmapped rpm distros: Fedora and Amazon Linux have no
	// OSV.dev ecosystem (the API rejects unknown ecosystems, which would fail
	// the whole query batch), so their packages are skipped like any unknown
	// distro's.
	return ""
}

// parseApkInstalled reads apk's installed DB: stanzas of single-letter
// fields. OSV keys Alpine advisories by source package, which is apk's
// origin (o:) field; subpackages collapse onto it.
func parseApkInstalled(b []byte, eco string) []Package {
	var out []Package
	seen := map[Package]bool{}
	name, origin, version := "", "", ""
	flush := func() {
		n := origin
		if n == "" {
			n = name
		}
		if n != "" && version != "" {
			p := Package{Ecosystem: eco, Name: n, Version: version}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		name, origin, version = "", "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		switch line[0] {
		case 'P':
			name = line[2:]
		case 'o':
			origin = line[2:]
		case 'V':
			version = line[2:]
		}
	}
	flush()
	return out
}

// parseDpkgStanzas reads dpkg control stanzas (the status file, or one
// status.d file per package in distroless images). OSV keys Debian/Ubuntu
// advisories by source package, so Source: wins over Package: when present.
// requireInstalled skips stanzas whose Status says the package is gone;
// status.d files carry no Status line and are taken as installed.
func parseDpkgStanzas(b []byte, eco string, requireInstalled bool) []Package {
	var out []Package
	seen := map[Package]bool{}
	pkg, src, version, status := "", "", "", ""
	flush := func() {
		if requireInstalled && status != "" && !strings.Contains(status, "installed") {
			pkg, src, version, status = "", "", "", ""
			return
		}
		n := src
		if n == "" {
			n = pkg
		}
		if n != "" && version != "" {
			p := Package{Ecosystem: eco, Name: n, Version: version}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		pkg, src, version, status = "", "", "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			pkg = v
		case "Source":
			// "Source: openssl (3.0.11-1)" names the source version too.
			if i := strings.IndexByte(v, ' '); i >= 0 {
				v = v[:i]
			}
			src = v
		case "Version":
			version = v
		case "Status":
			status = v
		}
	}
	flush()
	return out
}

// parseKVHeaders reads RFC-822-style headers (Python METADATA / PKG-INFO)
// until the first blank line, returning the two named fields.
func parseKVHeaders(b []byte, key1, key2 string) (string, string) {
	var v1, v2 string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch k {
		case key1:
			v1 = strings.TrimSpace(v)
		case key2:
			v2 = strings.TrimSpace(v)
		}
	}
	return v1, v2
}

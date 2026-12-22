package crates

import (
	"strings"
	"testing"
)

func FuzzCksumFor(f *testing.F) {
	f.Add([]byte(`{"name":"serde","vers":"1.0.0","deps":[],"cksum":"`+strings.Repeat("ab", 32)+`","features":{},"yanked":false}`+"\n"), "1.0.0")
	f.Add([]byte("{\"vers\":\"1\",\"cksum\":\"zz\"}\n"), "1")
	f.Fuzz(func(t *testing.T, raw []byte, version string) {
		if c := cksumFor(raw, version); c != "" && len(c) != 64 {
			t.Fatalf("cksum %q is not sha256 hex", c)
		}
		indexPathFor(version)
		substituteDL(string(raw), version, version, "c")
	})
}

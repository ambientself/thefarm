package npm

import "testing"

func FuzzRewritePackument(f *testing.F) {
	f.Add([]byte(`{"name":"left-pad","versions":{"1.3.0":{"dist":{"tarball":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","integrity":"sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQEBApbSA1fwmplvBXfuk8IbRHrMIrcdovwIqvHx6Yy3WmXdw=="}}}}`))
	f.Add([]byte(`{"versions":{"x":null,"y":{"dist":{"tarball":""}}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		rewritePackument(b, "http://farm", "registry.npmjs.org", "left-pad")
		distFor(b, "left-pad-1.3.0.tgz")
	})
}

func FuzzIntegrity(f *testing.F) {
	f.Add("sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQEBApbSA1fwmplvBXfuk8IbRHrMIrcdovwIqvHx6Yy3WmXdw== sha1-abc")
	f.Add("sha256-")
	f.Fuzz(func(t *testing.T, s string) {
		if d := digestFromIntegrity(s); d != "" && d.Validate() != nil {
			t.Fatalf("digestFromIntegrity(%q) = %q, which the CAS would reject", s, d)
		}
		versionFromFile("@scope/pkg", s)
	})
}

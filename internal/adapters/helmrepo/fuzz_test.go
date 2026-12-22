package helmrepo

import "testing"

func FuzzRewriteIndex(f *testing.F) {
	f.Add([]byte("apiVersion: v1\nentries:\n  redis:\n    - name: redis\n      version: 1.0.0\n      urls:\n        - https://charts.example.com/stable/redis-1.0.0.tgz\n        - redis-0.9.0.tgz\n"))
	f.Add([]byte("a: &a [*a]\n"))
	f.Add([]byte("entries: {x: [{urls: [1, null, '']}]}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		rewriteIndex(b, "http://farm", "charts.example.com", "stable")
		chartFromFile(string(b))
	})
}

package pypi

import "testing"

// Simple indexes are upstream-controlled documents rewritten on every serve.

func FuzzRewriteJSONIndex(f *testing.F) {
	f.Add([]byte(`{"meta":{"api-version":"1.1"},"name":"requests","files":[{"filename":"requests-2.31.0.tar.gz","url":"https://files.pythonhosted.org/packages/ab/requests-2.31.0.tar.gz","hashes":{"sha256":"942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1"}}]}`))
	f.Add([]byte(`{"files":[{"url":1},{"url":"//x"},null]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		rewriteJSONIndex(b, "http://farm")
	})
}

func FuzzRewriteHTMLIndex(f *testing.F) {
	f.Add([]byte(`<html><body><a href="https://files.pythonhosted.org/packages/ab/left_pad-1.3.0-py3-none-any.whl#sha256=abc" data-requires-python="&gt;=3.8">left_pad-1.3.0-py3-none-any.whl</a></body></html>`))
	f.Add([]byte(`<a href="../../x#">`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := rewriteHTMLIndex(b, "http://farm"); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzProjectFromFilename(f *testing.F) {
	for _, s := range []string{"left_pad-1.3.0-py3-none-any.whl", "Django-5.0.tar.gz", "x.whl.metadata", "-1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		projectFromFilename(s)
		if c := Canonicalize(s); Canonicalize(c) != c {
			t.Fatalf("Canonicalize not idempotent: %q -> %q", s, c)
		}
	})
}

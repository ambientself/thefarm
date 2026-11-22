package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

func TestVulnsEndpoint(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	artID, _ := db.UpsertArtifact(ctx, "npm", "registry.npmjs.org", "lodash")
	verID, _ := db.UpsertVersion(ctx, artID, "4.17.20", "sha256:x", 100)
	if err := db.UpsertVuln(ctx, meta.VulnRecord{
		ID: "GHSA-TEST", Aliases: "CVE-2021-23337", Summary: "injection",
		Severity: "high", CVSSScore: 7.2, Modified: "m1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetVersionVulns(ctx, verID, []meta.VersionVuln{{VulnID: "GHSA-TEST", FixedVersion: "4.17.21"}}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(Routes(&core.Services{Meta: db}))
	defer srv.Close()

	for path, want := range map[string]int{
		"/vulns":                   1,
		"/vulns?severity=high":     1,
		"/vulns?severity=critical": 0,
		"/vulns?type=npm&q=CVE":    1,
		"/vulns?type=pypi":         0,
	} {
		res, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Items []meta.VulnFinding `json:"items"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		res.Body.Close()
		if len(body.Items) != want {
			t.Fatalf("%s: got %d items, want %d", path, len(body.Items), want)
		}
		if want == 1 {
			f := body.Items[0]
			if f.VulnID != "GHSA-TEST" || f.FixedVersion != "4.17.21" || f.Name != "lodash" {
				t.Fatalf("%s: %+v", path, f)
			}
		}
	}
}

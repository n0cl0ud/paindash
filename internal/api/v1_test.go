package api

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/scan"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/store/storetest"
)

var update = flag.Bool("update", false, "rewrite the answers of testdata/v1")

// The answers of /api/v1, as documented. A field that goes or changes breaks
// the scripts that read it: only lines added may show in the diff of these
// files (go test ./internal/api -update).
func TestV1Contract(t *testing.T) {
	s := demoServer(t)
	s.Store = storetest.Open(t) // only meta and the packages read it
	contains(t, s, "catalog", model.InstalledPackage{Name: "log4j-core", Version: "2.14.1", Type: "java-archive", Locations: []string{"/app/lib/log4j-core-2.14.1.jar"}})
	if err := s.Store.SetState(t.Context(), store.StateInventorySync, ""); err != nil { // the time of the test
		t.Fatal(err)
	}
	s.cachedAt = s.Store.Version()
	h := s.Handler()
	id := v1List(t, h, "env=prod&repo=acme/catalog")[0].ID
	for name, path := range map[string]string{
		"meta":      "/api/v1/meta",
		"summary":   "/api/v1/summary?env=prod",
		"findings":  "/api/v1/findings?env=prod&q=CVE-2099-0007&limit=1",
		"workload":  "/api/v1/workloads/prod-1/analytics/CronJob/nightly-export",
		"fix-tasks": "/api/v1/fix-tasks?env=prod&kind=pin&repo=acme/gitops&urgent=1",
		"fix-task":  "/api/v1/fix-tasks/" + id,
		"repo":      "/api/v1/repos/acme/edge-api",
		"packages":  "/api/v1/packages?q=log4j",
		"package":   "/api/v1/packages?name=log4j-core&env=prod",
		"error":     "/api/v1/fix-tasks/fx_0000000000000000",
	} {
		code, body := get(h, path)
		if want := map[bool]int{true: http.StatusNotFound, false: http.StatusOK}[name == "error"]; code != want {
			t.Errorf("%s: %d %s", path, code, body)
			continue
		}
		var got bytes.Buffer
		if err := json.Indent(&got, []byte(strings.TrimSpace(body)), "", "  "); err != nil {
			t.Fatal(err)
		}
		got.WriteByte('\n')
		file := filepath.Join("testdata", "v1", name+".json")
		if *update {
			if err := os.WriteFile(file, got.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got.String() != strings.ReplaceAll(string(want), "\r\n", "\n") {
			t.Errorf("the answer of %s changed: go test ./internal/api -update, then read the diff of %s", path, file)
		}
	}
}

// contains records what the images of a workload of the demo have, in the store
// of the test.
func contains(t *testing.T, s *Server, workload string, pkgs ...model.InstalledPackage) {
	t.Helper()
	for _, c := range s.all().Containers {
		if c.Name != workload {
			continue
		}
		if err := s.Store.ApplyInventory(t.Context(), store.InventoryChange{Added: []model.Container{c}}); err != nil {
			t.Fatal(err)
		}
		if err := s.Store.SetPackages(t.Context(), c.Digest, scan.PackagesVersion, pkgs, false); err != nil {
			t.Fatal(err)
		}
	}
}

type v1Answer struct {
	ID, Kind, Repo, Image, URL, Prompt string
	Priority                           struct {
		KEV                bool
		Severity, Exposure string
	}
	Changes []struct{ Container string }
}

func v1List(t *testing.T, h http.Handler, query string) []v1Answer {
	t.Helper()
	code, body := get(h, "/api/v1/fix-tasks?"+query)
	var list struct{ Items []v1Answer }
	if err := json.Unmarshal([]byte(body), &list); err != nil || code != http.StatusOK || list.Items == nil {
		t.Fatalf("%s: %d %s", query, code, body)
	}
	return list.Items
}

func TestV1Tasks(t *testing.T) {
	s := demoServer(t)
	h := s.Handler()
	all := v1List(t, h, "env=prod")
	if len(all) < 8 || !all[0].Priority.KEV {
		t.Fatalf("%+v", all)
	}
	kinds := map[string]int{}
	for _, x := range all {
		kinds[x.Kind]++
		if x.Prompt != "" || x.URL == "" {
			t.Errorf("%s: prompt %q, page %q", x.ID, x.Prompt, x.URL)
		}
	}
	for kind, n := range kinds {
		if got := v1List(t, h, "env=prod&kind="+kind); len(got) != n {
			t.Errorf("%s: %d tasks, want %d", kind, len(got), n)
		}
	}
	for _, x := range v1List(t, h, "env=prod&urgent=1") {
		if !x.Priority.KEV && (x.Priority.Severity != "Critical" || x.Priority.Exposure != "internet") {
			t.Errorf("not urgent: %+v", x)
		}
	}
	if got := v1List(t, h, "env=prod&repo=ACME/Catalog"); len(got) != 1 || got[0].Repo != "acme/catalog" {
		t.Errorf("by repository: %+v", got)
	}

	// One task, with its prompt and its page.
	several := v1List(t, h, "env=prod&scope=fixable&repo=acme/checkout")[0]
	if len(several.Changes) != 2 || !strings.HasSuffix(several.URL, "/?env=prod&wl=checkout/checkout-api,checkout/checkout-worker") {
		t.Errorf("%+v", several)
	}
	code, body := get(h, "/api/v1/fix-tasks/"+several.ID)
	var one v1Answer
	if err := json.Unmarshal([]byte(body), &one); err != nil || code != http.StatusOK || one.ID != several.ID || !strings.Contains(one.Prompt, "One pull request on `acme/checkout`.") || !strings.Contains(one.Prompt, several.URL+"\n") {
		t.Errorf("%d %s", code, body)
	}

	// Once the images changed, the task is not found anymore.
	ds := *s.all()
	ds.Containers = slices.Clone(ds.Containers)
	for i, c := range ds.Containers {
		if c.Env == "prod" && c.Name == "checkout-api" {
			ds.Containers[i].Digest = "sha256:new"
		}
	}
	s.use(&ds)
	if code, _ := get(h, "/api/v1/fix-tasks/"+several.ID); code != http.StatusNotFound {
		t.Errorf("stale task: %d", code)
	}

	for _, bad := range []string{"fix-tasks?env=nope", "fix-tasks?scope=all", "fix-tasks?kind=fork", "findings?severity=huge", "findings?include=all", "findings?exp=moon", "repos/acme/catalog?scope=all", "summary?env=nope"} {
		if code, body := get(h, "/api/v1/"+bad); code != http.StatusBadRequest || !strings.Contains(body, `"error":`) {
			t.Errorf("%s: %d %s", bad, code, body)
		}
	}
	for _, missing := range []string{"fix-tasks/nope", "repos/acme/nothing", "workloads/prod-1/shop/Deployment/gone", "unknown"} {
		if code, body := get(h, "/api/v1/"+missing); code != http.StatusNotFound || !strings.Contains(body, `"error":`) {
			t.Errorf("%s: %d %s", missing, code, body)
		}
	}
	// The GitOps repository, with nothing to fix: not an unknown one.
	quiet := testServer(testDataset())
	quiet.GitOpsRepo = "acme/gitops"
	if code, body := get(quiet.Handler(), "/api/v1/repos/acme/gitops"); code != http.StatusOK || !strings.Contains(body, `"tasks":[]`) {
		t.Errorf("GitOps repository: %d %s", code, body)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/fix-tasks", nil))
	if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Errorf("POST: %d", rec.Code)
	}
}

// What people write stays out of what agents read.
func TestV1LeavesTextsOut(t *testing.T) {
	s := demoServer(t)
	s.all().Exceptions = []model.Exception{{VulnID: "CVE-2099-0007", Package: "golang.org/x/net", Statement: "SECRET-STATEMENT", Author: "alice@example.com", ExpiresAt: time.Now().Add(time.Hour)}}
	_, body := get(s.Handler(), "/api/v1/findings?env=prod&include=excepted,suspect&limit=5000")
	if !strings.Contains(body, `"exceptedUntil":"20`) {
		t.Error("the exception does not show")
	}
	for _, text := range []string{"SECRET-STATEMENT", "alice@example.com", "[Demo]"} {
		if strings.Contains(body, text) {
			t.Errorf("%s in the answer", text)
		}
	}
}

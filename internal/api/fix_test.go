package api

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/demo"
	"github.com/n0cl0ud/paindash/internal/view"
)

// demoServer serves the demo from memory.
func demoServer(t *testing.T) *Server {
	t.Helper()
	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	ds, err := demo.Dataset(at)
	if err != nil {
		t.Fatal(err)
	}
	s := testServer(ds)
	s.now = func() time.Time { return at }
	s.Envs, s.Promotion, s.GitOpsRepo = []string{"prod", "test", "dev", "ops"}, []string{"dev", "test", "prod"}, "acme/gitops"
	s.FirstParty = view.FirstParty{Owners: []string{"acme"}, Registries: []string{demo.Registry}}
	return s
}

type promptAnswer struct {
	Prompt string
	Repos  []string
	Error  string
}

func ask(t *testing.T, h http.Handler, path string, status int) (a promptAnswer) {
	t.Helper()
	code, body := get(h, path)
	if err := json.Unmarshal([]byte(body), &a); err != nil || code != status {
		t.Fatalf("%s: %d %s", path, code, body)
	}
	return a
}

func TestWorkloadPrompt(t *testing.T) {
	h := demoServer(t).Handler()
	const path = "/api/workloads/prod-1/analytics/CronJob/nightly-export/prompt"
	a := ask(t, h, path+"?scope=fixable", http.StatusOK)
	if !slices.Equal(a.Repos, []string{"acme/analytics"}) || !strings.HasPrefix(a.Prompt, "# Fix the vulnerabilities of analytics/nightly-export (prod)\n") ||
		!strings.Contains(a.Prompt, ": http://example.com/workloads/prod-1/analytics/CronJob/nightly-export?env=prod\n") {
		t.Errorf("%v\n%s", a.Repos, a.Prompt)
	}
	// Without a scope: the "To fix" list, here empty.
	if a := ask(t, h, path, http.StatusOK); a.Repos == nil || len(a.Repos) != 0 || !strings.Contains(a.Prompt, "0 vulnerabilities to fix in 0 containers") {
		t.Errorf("to fix: %v\n%s", a.Repos, a.Prompt)
	}
	ask(t, h, path+"?scope=all", http.StatusBadRequest)
	ask(t, h, "/api/workloads/prod-1/analytics/CronJob/gone/prompt", http.StatusNotFound)
}

func TestVulnPrompt(t *testing.T) {
	h := demoServer(t).Handler()
	const path = "/api/prompt?env=prod&vuln=CVE-2099-0037&pkg=openssl&type=deb"
	all := ask(t, h, path, http.StatusOK)
	if want := []string{"acme/analytics", "acme/catalog", "acme/checkout", "acme/edge-api", "acme/gitops"}; !slices.Equal(all.Repos, want) {
		t.Errorf("repos %v, want %v", all.Repos, want)
	}
	// The scope of the page: its images only, and its link.
	one := ask(t, h, path+"&wl=catalog/catalog", http.StatusOK)
	if !slices.Equal(one.Repos, []string{"acme/catalog"}) || !strings.Contains(one.Prompt, "/vulns?env=prod&q=CVE-2099-0037&wl=catalog/catalog\n") {
		t.Errorf("%v\n%s", one.Repos, one.Prompt)
	}
	for _, missing := range []string{"&wl=ingress/traefik", "&ns=nowhere"} {
		ask(t, h, path+missing, http.StatusNotFound)
	}
	ask(t, h, "/api/prompt?env=prod&vuln=CVE-2099-0037&pkg=openssl&type=rpm", http.StatusNotFound)
	ask(t, h, "/api/prompt?env=nope&vuln=CVE-2099-0037&pkg=openssl&type=deb", http.StatusBadRequest)
}

// The links in the prompts are the ones browsers use.
func TestPageURL(t *testing.T) {
	s := testServer(nil)
	req := func(proto string, https bool) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://pod:8080/x", nil)
		r.Header.Set("X-Forwarded-Proto", proto)
		if https {
			r.TLS = &tls.ConnectionState{}
		}
		return r
	}
	for _, tc := range []struct {
		public string
		r      *http.Request
		want   string
	}{
		{"https://paindash.example/", req("", false), "https://paindash.example/p?"},
		{"", req("", false), "http://pod:8080/p?"},
		{"", req("https", false), "https://pod:8080/p?"},
		{"", req("", true), "https://pod:8080/p?"},
	} {
		s.PublicURL = tc.public
		if got := s.page(tc.r, "/p", nil); got != tc.want {
			t.Errorf("%q: %s, want %s", tc.public, got, tc.want)
		}
	}
}

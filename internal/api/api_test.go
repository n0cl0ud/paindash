package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/view"
)

// testServer serves a dataset from memory: no request may reach the store.
func testServer(ds *model.Dataset) *Server {
	return &Server{Store: &store.Store{}, cached: rootOf(ds), Hub: live.NewHub(), Envs: []string{"prod", "dev"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		fixClaims: func(context.Context) ([]model.FixClaim, error) { return nil, nil }}
}

func rootOf(ds *model.Dataset) *access.Root {
	if ds == nil {
		return nil
	}
	return access.NewRoot(ds)
}

// all is everything that the server serves, and use replaces it.
func (s *Server) all() *model.Dataset { return s.cached.Unrestricted() }

func (s *Server) use(ds *model.Dataset) { s.cached, s.views = access.NewRoot(ds), nil }

func testDataset() *model.Dataset {
	ds := &model.Dataset{Findings: map[string][]model.FindingRow{}, Vulns: map[string]model.Vuln{}, ImageStatus: map[string]string{}}
	for _, c := range []struct{ env, ns, name string }{{"prod", "shop", "api"}, {"prod", "shop", "web"}, {"prod", "tools", "ci"}, {"lab", "shop", "api"}} {
		d := "sha256:" + c.env + c.name
		ds.Containers = append(ds.Containers, model.Container{Env: c.env, Container: "app", Image: c.name + ":1", Digest: d,
			WorkloadRef: model.WorkloadRef{Cluster: c.env + "-1", Namespace: c.ns, Kind: "Deployment", Name: c.name}})
		ds.ImageStatus[d] = "scanned"
	}
	return ds
}

func get(h http.Handler, target string) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec.Code, rec.Body.String()
}

// Whatever the query strings, the views kept in memory are bounded, and the
// ones in use stay.
func TestViewsBounded(t *testing.T) {
	s := testServer(testDataset())
	h := s.Handler()
	summary := func(query string) (sum model.Summary) {
		t.Helper()
		code, body := get(h, "/api/summary?"+query)
		if err := json.Unmarshal([]byte(body), &sum); code != http.StatusOK || err != nil {
			t.Fatalf("%s: %d %v", query, code, err)
		}
		return sum
	}
	if n := summary("env=prod&ns=shop,tools").WorkloadsTotal; n != 3 {
		t.Errorf("two namespaces: %d workloads", n)
	}
	for _, same := range []string{"ns=tools,shop", "ns=+shop+,tools,,shop&env=prod", "env=&ns=shop,tools"} {
		summary(same)
	}
	if len(s.views) != 1 {
		t.Errorf("%d views for one scope", len(s.views))
	}

	prod := s.envView(s.all(), "prod", scope{})
	for i := range 10_000 {
		summary(fmt.Sprintf("env=prod&ns=n%d", i))
		if i%100 == 0 && s.envView(s.all(), "prod", scope{}) != prod {
			t.Fatalf("the view in use was dropped after %d scopes", i)
		}
	}
	if len(s.views) > maxViews {
		t.Errorf("%d views kept, want %d at most", len(s.views), maxViews)
	}
}

func TestUnknownEnvAndExposure(t *testing.T) {
	h := testServer(testDataset()).Handler()
	for _, path := range []string{"summary", "findings", "workloads", "images", "events", "stream"} {
		for _, query := range []string{"env=nope", "env=prod&exp=public"} {
			if code, body := get(h, "/api/"+path+"?"+query); code != http.StatusBadRequest || !strings.Contains(body, "unknown e") {
				t.Errorf("%s?%s: %d %s", path, query, code, body)
			}
		}
	}
	if code, _ := get(h, "/api/history?exp=public"); code != http.StatusBadRequest {
		t.Errorf("history: %d", code)
	}
	// Configured, seen in the inventory only, or by default.
	for _, query := range []string{"env=dev", "env=lab", "", "exp=internet,none"} {
		if code, body := get(h, "/api/summary?"+query); code != http.StatusOK {
			t.Errorf("%q: %d %s", query, code, body)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	s := testServer(testDataset())
	for _, https := range []bool{false, true} {
		s.PublicURL = map[bool]string{false: "http://paindash.example", true: "https://paindash.example"}[https]
		for _, path := range []string{"/", "/api/summary", "/api/nope"} {
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			csp := rec.Header().Get("Content-Security-Policy")
			for _, want := range []string{"default-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"} {
				if !strings.Contains(csp, want) {
					t.Errorf("%s: no %s in %s", path, want, csp)
				}
			}
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Referrer-Policy") != "same-origin" {
				t.Errorf("%s: %v", path, rec.Header())
			}
			if got := rec.Header().Get("Strict-Transport-Security") != ""; got != https {
				t.Errorf("%s, https %v: HSTS %v", path, https, got)
			}
		}
	}
}

// The stream goes on past the timeouts that end the other requests.
func TestStreamOutlivesTimeouts(t *testing.T) {
	const timeout = 150 * time.Millisecond
	s := testServer(testDataset())
	s.writeTimeout = timeout
	serve := func(h http.Handler) *httptest.Server {
		srv := httptest.NewUnstartedServer(h)
		srv.Config = NewHTTPServer("", h)
		srv.Config.ReadTimeout = timeout
		srv.Start()
		t.Cleanup(srv.Close)
		return srv
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, serve(s.Handler()).URL+"/api/stream?env=prod", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	lines := bufio.NewScanner(res.Body)
	for i := range 3 {
		time.Sleep(2 * timeout)
		title := fmt.Sprint("event ", i)
		s.Hub.Publish(&model.LiveEvent{Env: "prod", Title: title})
		for lines.Scan() && !strings.Contains(lines.Text(), title) {
		}
		if err := lines.Err(); err != nil || !strings.Contains(lines.Text(), title) {
			t.Fatalf("stream ended before %s: %v", title, err)
		}
	}

	slow := serve(s.harden(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * timeout)
		_, _ = w.Write([]byte("too late"))
	})))
	if res, err := http.Get(slow.URL); err == nil {
		t.Errorf("a response past its deadline: %d", res.StatusCode)
		res.Body.Close()
	}
}

// A registry that has images named like ours is told about once.
func TestHintRegistries(t *testing.T) {
	var logs strings.Builder
	s := testServer(nil)
	s.Log = slog.New(slog.NewTextHandler(&logs, nil))
	s.FirstParty = view.FirstParty{Owners: []string{"acme"}, Registries: []string{"ghcr.io"}}
	ds := &model.Dataset{}
	for _, image := range []string{"ghcr.io/acme/api:1", "cache.example/ghcr/acme/api:1", "cache.example/ghcr/acme/web:2", "nginx:1"} {
		ds.Containers = append(ds.Containers, model.Container{Image: image})
	}
	s.hintRegistries(ds)
	s.hintRegistries(ds)
	if n := strings.Count(logs.String(), "\n"); n != 1 || !strings.Contains(logs.String(), "prefix=cache.example/ghcr ") {
		t.Errorf("%d lines: %s", n, logs.String())
	}
}

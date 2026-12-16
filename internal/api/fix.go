package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/fix"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/view"
)

func (s *Server) fixSettings() fix.Settings {
	return fix.Settings{GitOpsRepo: s.GitOpsRepo, Promotion: s.Promotion}
}

// page is the URL of a view, for the texts that leave the browser.
func (s *Server) page(r *http.Request, path string, query url.Values) string {
	base := strings.TrimRight(s.PublicURL, "/")
	if base == "" {
		base = "http://" + r.Host
		if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
			base = "https://" + r.Host
		}
	}
	// "," and "/" stay readable, as in the UI.
	return base + path + "?" + strings.NewReplacer("%2C", ",", "%2F", "/").Replace(query.Encode())
}

func workloadPath(w model.WorkloadRef) string {
	return fmt.Sprintf("/workloads/%s/%s/%s/%s", url.PathEscape(w.Cluster), url.PathEscape(w.Namespace), url.PathEscape(w.Kind), url.PathEscape(w.Name))
}

func parseFixScope(s string) (fix.Scope, error) {
	switch scope := fix.Scope(s); scope {
	case "":
		return fix.Todo, nil
	case fix.Todo, fix.Fixable:
		return scope, nil
	}
	return "", fmt.Errorf("unknown scope %q: want todo or fixable", s)
}

// workloadPrompt is the fix prompt of a workload (?scope=todo or fixable), and
// the repositories that it opens pull requests on.
func (s *Server) workloadPrompt(w http.ResponseWriter, r *http.Request) {
	ds, env, ref, ok := s.runningWorkload(w, r)
	if !ok {
		return
	}
	scope, err := parseFixScope(r.URL.Query().Get("scope"))
	if err != nil {
		badRequest(w, err)
		return
	}
	d, settings := s.workloadDetail(ds, env, ref), s.fixSettings()
	page := s.page(r, workloadPath(ref), url.Values{"env": {env}})
	writeJSON(w, http.StatusOK, map[string]any{
		"prompt": fix.WorkloadPrompt(d, scope, settings, page, time.Now()),
		"repos":  nonNil(fix.WorkloadRepos(d, scope, settings)),
	})
}

// vulnPrompt is the fix prompt of a vulnerability in a package (?vuln=, ?pkg=,
// ?type=), for the images of an env and scope that have it.
func (s *Server) vulnPrompt(w http.ResponseWriter, r *http.Request) {
	ds, env, sc, ok := s.scoped(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	for _, f := range s.envView(ds, env, sc).findings {
		if f.VulnID != q.Get("vuln") || f.Package.Name != q.Get("pkg") || f.Package.Type != q.Get("type") {
			continue
		}
		origins := map[string]model.ImageOrigin{}
		for _, c := range ds.Containers {
			if _, ok := origins[c.Digest]; !ok {
				origins[c.Digest] = view.Origin(c.Image, c.Source, c.Revision, s.FirstParty)
			}
		}
		settings := s.fixSettings()
		page := s.page(r, "/vulns", sc.query(url.Values{"env": {env}, "q": {f.VulnID}}))
		writeJSON(w, http.StatusOK, map[string]any{
			"prompt": fix.VulnPrompt(f, env, origins, settings, page, time.Now()),
			"repos":  nonNil(fix.VulnRepos(f, origins, settings)),
		})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found in this environment"})
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

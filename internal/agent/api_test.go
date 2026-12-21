package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIPath(t *testing.T) {
	for ref, want := range map[string]string{
		"meta":                                         "/api/v1/meta",
		"fix-tasks?env=prod&urgent=1":                  "/api/v1/fix-tasks?env=prod&urgent=1",
		"/api/v1/fix-tasks?env=prod":                   "/api/v1/fix-tasks?env=prod",
		"api/v1/fix-tasks?env=prod":                    "/api/v1/fix-tasks?env=prod",
		"workloads/prod-1/shop/Deployment/a":           "/api/v1/workloads/prod-1/shop/Deployment/a",
		"repos/acme/checkout%20api":                    "/api/v1/repos/acme/checkout%20api",
		"repos/acme%2Fcheckout":                        "/api/v1/repos/acme%2Fcheckout",
		"meta?":                                        "/api/v1/meta",
		"meta?next=https://elsewhere.example.com/../x": "/api/v1/meta?next=https%3A%2F%2Felsewhere.example.com%2F..%2Fx", // a parameter, not a path
		"findings?q=x net&env=prod":                    "/api/v1/findings?env=prod&q=x+net",
		"findings?q=caf\u00e9":                         "/api/v1/findings?q=caf%C3%A9",

		// Not of /api/v1.
		"":             "",
		"/api/v1":      "",
		"/api/v1/":     "",
		"api/v1":       "",
		"?env=prod":    "",
		"/api/tokens":  "",
		"/auth/login":  "",
		"/API/V1/meta": "",
		// Of /api/v1 once decoded only: a proxy would route it elsewhere, with the token.
		"/api%2Fv1/meta": "",
		"/api/v1%2Fmeta": "",
		"/%61pi/v1/meta": "",
		"/api/%761/meta": "",
		"%2Fapi/v1/meta": "",
		// Not a path: the token would go to another site.
		"https://elsewhere.example.com/api/v1/meta": "",
		"//elsewhere.example.com/api/v1/meta":       "",
		"///api/v1/meta":                            "",
		"http:/api/v1/meta":                         "",
		"mailto:meta":                               "",
		"meta#top":                                  "",
		// A path that paindash, or a proxy in front of it, would read as another one.
		"../tokens":             "",
		"/api/v1/../tokens":     "",
		"%2e%2e/tokens":         "",
		"/api/v1/%2e%2e/tokens": "",
		"/api/v1/..%2ftokens":   "",
		"%252e%252e/tokens":     "",
		"/api/v1/..;/tokens":    "",
		"meta;x=1":              "",
		`/api/v1/..\tokens`:     "",
		`\..\tokens`:            "",
		"/api/v1/./meta":        "",
		"meta/":                 "",
		"fix-tasks//x":          "",
		"meta%00":               "",
		"meta%0d%0ax":           "",
		"meta%7f":               "",
		"meta\tx":               "",
		// Not a query.
		"meta?a=%zz":   "",
		"meta?a=1;b=2": "",
	} {
		if got, err := apiPath(ref); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", ref, got, err)
		}
	}
}

// The answer is printed as paindash gave it, errors are paindash's.
func TestAPI(t *testing.T) {
	var asked, auth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked, auth = r.Method+" "+r.URL.RequestURI(), r.Header.Get("Authorization")
		if r.URL.Path == "/api/v1/fix-tasks/fx_unknown" {
			answer(w, 404, map[string]string{"error": "no such fix task"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total": 1, "items": [{"id": "fx_0123456789abcdef"}]}`))
	}))
	defer ts.Close()
	configured(t, Config{ts.URL, "pd_secret"})

	var out strings.Builder
	if err := API(t.Context(), "fix-tasks?env=prod&urgent=1", &out); err != nil {
		t.Fatal(err)
	}
	if want := `{"total": 1, "items": [{"id": "fx_0123456789abcdef"}]}` + "\n"; out.String() != want {
		t.Errorf("printed %q", out.String())
	}
	if asked != "GET /api/v1/fix-tasks?env=prod&urgent=1" || auth != "Bearer pd_secret" {
		t.Errorf("asked %q with %q", asked, auth)
	}

	out.Reset()
	err := API(t.Context(), "fix-tasks/fx_unknown", &out)
	if err == nil || !strings.Contains(err.Error(), "no such fix task") || out.Len() != 0 {
		t.Errorf("%v, printed %q", err, out.String())
	}

	asked = ""
	if err := API(t.Context(), "/api/tokens", &out); err == nil || asked != "" {
		t.Errorf("outside /api/v1: %v, asked %q", err, asked)
	}
	// What is wrong is said: the path, or its parameters.
	if err := API(t.Context(), "findings?q=100%", &out); err == nil || !strings.Contains(err.Error(), "its parameters are not ones") || asked != "" {
		t.Errorf("a query that is not one: %v, asked %q", err, asked)
	}

	// Interrupted: the command tells it apart, a script would take nothing for an answer.
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	out.Reset()
	if err := API(gone, "meta", &out); !errors.Is(err, context.Canceled) || out.Len() != 0 {
		t.Errorf("interrupted: %v, printed %q", err, out.String())
	}
}

package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// configured points the configuration at a temporary file.
func configured(t *testing.T, c Config) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "new", "agent.json")
	t.Setenv("PAINDASH_CONFIG", path)
	t.Setenv("PAINDASH_URL", "")
	t.Setenv("PAINDASH_TOKEN", "")
	if c.URL != "" {
		if _, err := c.save(); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// answer writes JSON, as paindash does.
func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func TestConfig(t *testing.T) {
	path := configured(t, Config{})
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "login") {
		t.Errorf("without a configuration: %v", err)
	}
	want := Config{"https://paindash.example.com", "pd_file"}
	if _, err := want.save(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info.Mode(), err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
	for _, tc := range []struct {
		name, url, token string
		want             Config
	}{
		{"file", "", "", want},
		{"token of the environment", "", "pd_env", Config{want.URL, "pd_env"}},
		{"same site", "https://paindash.example.com/", "", want},
		{"another site does not get the token", "https://other.example.com", "", Config{"https://other.example.com", ""}},
		{"environment only", "https://other.example.com", "pd_env", Config{"https://other.example.com", "pd_env"}},
	} {
		t.Setenv("PAINDASH_URL", tc.url)
		t.Setenv("PAINDASH_TOKEN", tc.token)
		if got, err := loadConfig(); err != nil || got != tc.want {
			t.Errorf("%s: %+v %v", tc.name, got, err)
		}
	}
	t.Setenv("PAINDASH_URL", "")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("broken file: %v", err)
	}
}

func TestSiteURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://paindash.example.com":       "https://paindash.example.com",
		"https://paindash.example.com/":      "https://paindash.example.com",
		"https://example.com/paindash/":      "https://example.com/paindash",
		"http://localhost:8080":              "http://localhost:8080",
		"http://127.0.0.1:8080":              "http://127.0.0.1:8080",
		"http://[::1]:8080":                  "http://[::1]:8080",
		"http://paindash.localhost":          "http://paindash.localhost",
		"http://paindash.example.com":        "",
		"http://10.0.0.1":                    "",
		"http://localhost.example.com":       "",
		"http://127.0.0.1.example.com":       "",
		"https://user:pw@paindash.example":   "",
		"https://paindash.example.com/?a=b":  "",
		"paindash.example.com":               "",
		"ftp://paindash.example.com":         "",
		"file:///etc/passwd":                 "",
		"":                                   "",
		"https://paindash.example.com/#/bad": "",
	} {
		if got, err := siteURL(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

// A sign-in that ends while the server runs is picked up, even in the middle of
// a request.
func TestSignInWithoutRestart(t *testing.T) {
	var ts *httptest.Server
	var tokens []string
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		tokens = append(tokens, token)
		if token == "pd_new" {
			answer(w, 200, map[string]string{"user": "alice"})
			return
		}
		if token == "pd_old" {
			if _, err := (Config{ts.URL, "pd_new"}).save(); err != nil {
				t.Error(err)
			}
		}
		answer(w, 401, map[string]string{"error": "unknown, expired or revoked API token"})
	}))
	defer ts.Close()
	configured(t, Config{ts.URL, "pd_old"})
	var m meta
	if err := get(t.Context(), "/api/v1/meta", nil, &m); err != nil || m.User != "alice" || len(tokens) != 2 {
		t.Errorf("%+v %v, tokens sent %v", m, err, tokens)
	}
	// Nothing new: one request, and what to do about it.
	if _, err := (Config{ts.URL, "pd_revoked"}).save(); err != nil {
		t.Fatal(err)
	}
	tokens = nil
	err := get(t.Context(), "/api/v1/meta", nil, &m)
	if err == nil || !strings.Contains(err.Error(), "paindash-agent login "+ts.URL) || strings.Contains(err.Error(), "pd_") || len(tokens) != 1 {
		t.Errorf("%v, tokens sent %v", err, tokens)
	}
}

// The token is for paindash: a redirect is not followed, not even within the
// site, and a proxy that answers in its place is named.
func TestProxyInFront(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("followed to %s with %q", r.URL, r.Header.Get("Authorization"))
	}))
	defer elsewhere.Close()
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls++; calls == 1 {
			http.Redirect(w, r, elsewhere.URL+"/sign-in", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<h1>Sign in</h1>"))
	}))
	defer ts.Close()
	configured(t, Config{ts.URL, "pd_secret"})
	for range 2 {
		var m meta
		if err := get(t.Context(), "/api/v1/meta", nil, &m); err == nil || !strings.Contains(err.Error(), "proxy") || strings.Contains(err.Error(), "pd_secret") {
			t.Errorf("%v", err)
		}
	}
}

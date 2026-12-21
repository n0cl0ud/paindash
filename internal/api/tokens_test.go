package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store/storetest"
)

// From the browser to the database and back: what a token opens, and what it
// does not.
func TestTokensEndToEnd(t *testing.T) {
	st := storetest.Open(t)
	var accounts strings.Builder
	for _, u := range []string{"alice:sec", "bob:dev"} {
		name, group, _ := strings.Cut(u, ":")
		h, err := bcrypt.GenerateFromPassword([]byte(name+" passphrase"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&accounts, "%s:%s:%s\n", name, h, group)
	}
	users := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(users, []byte(accounts.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	log := testServer(nil).Log
	policy := auth.Policy{Editors: []string{"sec"}}
	srv := &Server{Store: st, Hub: live.NewHub(), Envs: []string{"prod"}, Log: log}
	ts := httptest.NewServer(nil)
	defer ts.Close()
	sessions, err := auth.NewLocal(users, auth.SessionConfig{Key: make([]byte, 32), PublicURL: ts.URL, Policy: policy, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	srv.Auth, srv.Tokens, srv.Policy = sessions.Middleware, auth.NewTokens(st, "local", policy, sessions, log), policy.Policy
	ts.Config.Handler = srv.Handler()

	signedIn := func(name string) *http.Client {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		res, err := c.PostForm(ts.URL+"/auth/login", url.Values{"email": {name}, "password": {name + " passphrase"}, "rd": {"/api/tokens"}})
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%s signs in: %v %v", name, res, err)
		}
		res.Body.Close()
		return c
	}
	type answer struct {
		ID    int64
		Token string
		Error string
		Items []struct {
			ID         int64
			Name       string
			LastUsedAt *string
		}
		Redirect string
	}
	do := func(c *http.Client, method, path, body string, header ...string) (int, answer, string) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for i := 0; i < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var a answer
		_ = json.Unmarshal(raw, &a)
		return res.StatusCode, a, string(raw)
	}

	alice, bob, script := signedIn("alice"), signedIn("bob"), &http.Client{}
	// A read-only user can have a token: it only reads.
	code, made, raw := do(bob, "POST", "/api/tokens", `{"name": "ci", "days": 30}`)
	if code != http.StatusCreated || !strings.HasPrefix(made.Token, "pd_") || made.ID == 0 {
		t.Fatalf("%d %s", code, raw)
	}
	bearer := []string{"Authorization", "Bearer " + made.Token}
	if code, _, raw := do(script, "GET", "/api/v1/meta", "", bearer...); code != http.StatusOK || !strings.Contains(raw, `"user":"bob"`) {
		t.Errorf("with the token: %d %s", code, raw)
	}
	for _, path := range []string{"/api/exceptions", "/api/exceptions/1/revoke", "/api/tokens", fmt.Sprintf("/api/tokens/%d/revoke", made.ID), "/api/tokens/authorize", "/api/v1/fix-tasks"} {
		if code, a, _ := do(script, "POST", path, "{}", bearer...); code != http.StatusForbidden || a.Error == "" {
			t.Errorf("POST %s with a token: %d %+v", path, code, a)
		}
	}
	// Its text never comes back.
	code, list, raw := do(bob, "GET", "/api/tokens", "")
	if code != http.StatusOK || len(list.Items) != 1 || list.Items[0].Name != "ci" || list.Items[0].LastUsedAt == nil || strings.Contains(raw, "pd_") {
		t.Errorf("%d %s", code, raw)
	}
	// Users only see and revoke their own.
	if _, list, _ := do(alice, "GET", "/api/tokens", ""); len(list.Items) != 0 {
		t.Errorf("alice sees %+v", list.Items)
	}
	revoke := fmt.Sprintf("/api/tokens/%d/revoke", made.ID)
	if code, _, _ := do(alice, "POST", revoke, "{}"); code != http.StatusNotFound {
		t.Errorf("alice revokes the token of bob: %d", code)
	}
	if code, _, _ := do(bob, "POST", revoke, "{}", "Sec-Fetch-Site", "cross-site"); code != http.StatusForbidden {
		t.Errorf("from another site: %d", code)
	}
	if code, _, _ := do(bob, "POST", revoke, "{}"); code != http.StatusOK {
		t.Errorf("bob revokes: %d", code)
	}
	if code, _, _ := do(script, "GET", "/api/v1/meta", "", bearer...); code != http.StatusUnauthorized {
		t.Errorf("after the revocation: %d", code)
	}
	for _, bad := range []string{`{"name": "", "days": 30}`, `{"name": "x", "days": 365}`, `{"name": "x", "days": 1, "scope": "write"}`, `[]`} {
		if code, a, _ := do(bob, "POST", "/api/tokens", bad); code != http.StatusBadRequest || a.Error == "" {
			t.Errorf("%s: %d %+v", bad, code, a)
		}
	}
	if code, _, _ := do(script, "GET", "/api/tokens", ""); code != http.StatusUnauthorized {
		t.Errorf("nobody: %d", code)
	}

	// A client on this computer: the browser brings it a code, that it exchanges.
	const verifier = "secret of the client"
	sum := sha256.Sum256([]byte(verifier))
	ask := func(callback, state string) (int, answer) {
		body, _ := json.Marshal(map[string]any{"name": "agent", "days": 30, "challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "callback": callback, "state": state})
		code, a, _ := do(alice, "POST", "/api/tokens/authorize", string(body))
		return code, a
	}
	for _, elsewhere := range []string{"https://127.0.0.1:8080/callback", "https://evil.example/callback", "http://evil.example:8080/callback", "http://127.0.0.1.evil.example:8080/callback", "http://localhost:8080/callback",
		"http://127.0.0.1/callback", "http://127.0.0.1:8080/other", "http://x@127.0.0.1:8080/callback", "http://127.0.0.1:8080@evil.example/callback", "javascript:alert(1)", "http://10.0.0.1:8080/callback", ""} {
		if code, a := ask(elsewhere, "s"); code != http.StatusBadRequest || a.Redirect != "" {
			t.Errorf("callback %s: %d %+v", elsewhere, code, a)
		}
	}
	if code, _ := ask("http://127.0.0.1:8080/callback", ""); code != http.StatusBadRequest {
		t.Errorf("without a state: %d", code)
	}
	code, a := ask("http://127.0.0.1:8080/callback?x=1", "st&te")
	u, err := url.Parse(a.Redirect)
	if code != http.StatusOK || err != nil || u.Host != "127.0.0.1:8080" || u.Path != "/callback" || u.Query().Get("state") != "st&te" || u.Query().Get("code") == "" || len(u.Query()) != 2 {
		t.Fatalf("%d %+v", code, a)
	}
	exchange := fmt.Sprintf(`{"code": %q, "verifier": %q}`, u.Query().Get("code"), verifier)
	code, got, _ := do(script, "POST", "/api/v1/token", exchange)
	if code != http.StatusCreated || got.Token == "" {
		t.Fatalf("exchange: %d %+v", code, got)
	}
	if code, _, raw := do(script, "GET", "/api/v1/meta", "", "Authorization", "Bearer "+got.Token); code != http.StatusOK || !strings.Contains(raw, `"user":"alice"`) {
		t.Errorf("%d %s", code, raw)
	}
	if code, _, _ := do(script, "POST", "/api/v1/token", exchange); code != http.StatusBadRequest {
		t.Errorf("exchanged twice: %d", code)
	}

	// Revoked by those who run paindash.
	if n, err := st.RevokeTokensOf(t.Context(), "alice"); err != nil || n != 1 {
		t.Errorf("%d %v", n, err)
	}
	// No id means all of them.
	if code, _, _ := do(bob, "POST", "/api/tokens", `{"name": "ci", "days": 30}`); code != http.StatusCreated {
		t.Fatalf("%d", code)
	}
	for _, id := range []string{"0", "-1"} {
		if code, _, _ := do(bob, "POST", "/api/tokens/"+id+"/revoke", "{}"); code != http.StatusNotFound {
			t.Errorf("revoke %s: %d", id, code)
		}
	}
}

// Even if a token reached a handler that writes, it would be refused there.
func TestTokensNeverWrite(t *testing.T) {
	s := testServer(testDataset())
	withToken := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), &model.User{Email: "alice", Subject: "s|alice", CanEdit: true, Token: true})))
		})
	}
	s.Auth, s.Tokens, s.Policy = withToken, auth.NewTokens(nil, "oidc", auth.Policy{}, nil, s.Log), auth.Policy{}.Policy
	for _, path := range []string{"/api/exceptions", "/api/exceptions/1/revoke", "/api/tokens", "/api/tokens/1/revoke", "/api/tokens/authorize"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "only reads") {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
}

// Without authentication, there are no tokens to make.
func TestNoTokensWithoutUsers(t *testing.T) {
	h := testServer(testDataset()).Handler()
	if code, _ := get(h, "/api/tokens"); code != http.StatusNotFound {
		t.Errorf("%d", code)
	}
	if code, _ := get(h, "/api/v1/findings"); code != http.StatusOK {
		t.Errorf("/api/v1: %d", code)
	}
}

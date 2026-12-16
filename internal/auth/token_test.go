package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// tokenTable is the store of the tokens, in memory.
type tokenTable struct {
	rows map[string]model.APIToken
	now  func() time.Time
	err  error
}

func (s *tokenTable) AddToken(_ context.Context, hash []byte, t model.APIToken) (model.APIToken, error) {
	t.ID = int64(len(s.rows) + 1)
	s.rows[string(hash)] = t
	return t, s.err
}

func (s *tokenTable) TokenByHash(_ context.Context, hash []byte) (*model.APIToken, error) {
	t, ok := s.rows[string(hash)]
	if !ok || s.err != nil || !s.now().Before(t.ExpiresAt) {
		return nil, s.err
	}
	return &t, nil
}

func (s *tokenTable) ReplaceTokens(_ context.Context, by model.APIToken) error {
	maps.DeleteFunc(s.rows, func(_ string, t model.APIToken) bool {
		return t.Subject == by.Subject && t.Name == by.Name && t.ID != by.ID
	})
	return s.err
}

func (s *tokenTable) CountTokens(context.Context, string) (int, error) { return len(s.rows), s.err }

func newTable(now func() time.Time) *tokenTable {
	return &tokenTable{rows: map[string]model.APIToken{}, now: now}
}

// call sends a request with a token, and returns the status and who was served.
func call(h http.Handler, method, path, token string) (int, string) {
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, rec.Header().Get("X-User")
}

var whoami = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if u := UserFrom(r.Context()); u != nil {
		w.Header().Set("X-User", u.Email)
		if u.Token && !u.CanEdit {
			w.Header().Set("X-User", u.Email+" by token")
		}
	}
})

func TestTokens(t *testing.T) {
	a, clk, path := localSite(t, "alice:"+hash(t, "correct horse battery")+":sec\nbob:"+hash(t, "another passphrase")+":dev\n", Policy{Allowed: []string{"sec", "dev"}, Editors: []string{"sec"}})
	table := newTable(clk.now)
	tokens := NewTokens(table, "local", a.policy, a, testLog)
	tokens.now = clk.now
	h := tokens.Middleware(whoami, a.Middleware(whoami))
	ctx, alice := context.Background(), model.User{Email: "alice", Subject: "local|alice", Groups: []string{"sec"}, CanEdit: true}

	token, tok, err := tokens.Create(ctx, alice, TokenRequest{Name: "  laptop ", Days: 30})
	if err != nil || tok.Name != "laptop" || tok.Owner != "alice" || !tok.ExpiresAt.Equal(clk.t.Add(30*24*time.Hour)) {
		t.Fatalf("%+v %v", tok, err)
	}
	if len(token) != tokenLen || !strings.HasPrefix(token, "pd_") {
		t.Errorf("token %s", token)
	}
	// At rest, only a hash of the token.
	for key := range table.rows {
		if sum := sha256.Sum256([]byte(token)); key != string(sum[:]) {
			t.Errorf("stored under %x", key)
		}
	}
	other, _, err := tokens.Create(ctx, alice, TokenRequest{Name: "laptop", Days: 30})
	if err != nil || other == token {
		t.Errorf("two tokens: %v", err)
	}

	if code, who := call(h, http.MethodGet, "/api/v1/meta", token); code != http.StatusOK || who != "alice by token" {
		t.Errorf("%d %q", code, who)
	}
	// It reads /api/v1 and nothing else.
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/v1/fix-tasks"}, {"DELETE", "/api/v1/meta"}, {"PUT", "/api/v1/meta"}, {"POST", "/api/exceptions"}, {"POST", "/api/exceptions/1/revoke"},
		{"POST", "/api/tokens"}, {"GET", "/api/tokens"}, {"POST", "/api/tokens/1/revoke"}, {"GET", "/api/findings"}, {"GET", "/api/stream"}, {"GET", "/"},
		{"POST", "/auth/logout"}, {"GET", "/api/v1"}, {"GET", "/api/v11/meta"},
	} {
		if code, who := call(h, tc.method, tc.path, token); code != http.StatusForbidden || who != "" {
			t.Errorf("%s %s: %d %q", tc.method, tc.path, code, who)
		}
	}
	// All it can write, when its owner allowed it, is who works on a fix task.
	claimer, _, err := tokens.Create(ctx, alice, TokenRequest{Name: "agent", Days: 30, Claims: true})
	if err != nil {
		t.Fatal(err)
	}
	const claim = "/api/v1/fix-tasks/fx_0123456789abcdef/claim"
	for _, tc := range []struct {
		token, method, path string
		want                int
	}{
		{claimer, "POST", claim, 200}, {claimer, "POST", "/api/v1/fix-tasks/fx_0123456789abcdef/release", 200}, {claimer, "GET", "/api/v1/meta", 200}, {token, "POST", claim, 403},
		{claimer, "PUT", claim, 403}, {claimer, "POST", claim + "/x", 403}, {claimer, "POST", "/api/v1/fix-tasks/a/b/claim", 403}, {claimer, "POST", "/api/v1/fix-tasks/../exceptions/claim", 403},
		{claimer, "POST", "/api/exceptions", 403}, {claimer, "POST", "/api/tokens", 403}, {claimer, "POST", "/api/v1/fix-tasks", 403},
	} {
		if code, _ := call(h, tc.method, tc.path, tc.token); code != tc.want {
			t.Errorf("%s %s: %d, want %d", tc.method, tc.path, code, tc.want)
		}
	}

	// Unknown ones, and anything else that looks like a token.
	for _, bad := range []string{token[:len(token)-1], token + "A", "pd_", "pd_" + strings.Repeat("A", 40)} {
		if code, _ := call(h, http.MethodGet, "/api/v1/meta", bad); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", bad, code)
		}
	}
	// Other credentials are for the authentication of users.
	if code, _ := call(h, http.MethodGet, "/api/v1/meta", "eyJhbGciOi"); code != http.StatusUnauthorized {
		t.Errorf("another bearer: %d", code)
	}
	// A bad token does not fall back on the session of the browser.
	b := newBrowser(h, site)
	signIn(b, "alice", "correct horse battery", "/")
	r := httptest.NewRequest(http.MethodGet, "/api/v1/meta", nil)
	r.AddCookie(b.cookies["__Host-paindash_session"])
	r.Header.Set("Authorization", "Bearer pd_nope")
	rec := httptest.NewRecorder()
	if h.ServeHTTP(rec, r); rec.Code != http.StatusUnauthorized {
		t.Errorf("a bad token with a session: %d", rec.Code)
	}

	// A token of another mode is worthless.
	oidc := NewTokens(table, "oidc", a.policy, nil, testLog)
	if code, _ := call(oidc.Middleware(whoami, http.NotFoundHandler()), http.MethodGet, "/api/v1/meta", token); code != http.StatusUnauthorized {
		t.Errorf("in another mode: %d", code)
	}

	// The account decides, at each use.
	works := func(what string, want bool) {
		t.Helper()
		if code, _ := call(h, http.MethodGet, "/api/v1/meta", token); (code == http.StatusOK) != want {
			t.Errorf("%s: %d", what, code)
		}
	}
	line := func() string { acc, _ := a.local.account("alice"); return string(acc.hash) }()
	edit(t, path, clk, "alice:"+line+":hr\n")
	works("out of the allowed groups", false)
	edit(t, path, clk, "alice:"+line+":sec\n")
	works("back", true)
	edit(t, path, clk, "alice:*"+line+":sec\n")
	works("locked", false)
	edit(t, path, clk, "bob:"+line+":sec\n")
	works("removed", false)
	edit(t, path, clk, "alice:"+hash(t, "a new passphrase")+":sec\n")
	works("new password", false)
	edit(t, path, clk, "alice:"+line+":sec\n")
	works("back again", true)
	clk.t = clk.t.Add(31 * 24 * time.Hour)
	works("expired", false)

	table.err = errors.New("database unavailable")
	if code, _ := call(h, http.MethodGet, "/api/v1/meta", token); code != http.StatusInternalServerError {
		t.Errorf("without a database: %d", code)
	}
}

func TestTokenRequests(t *testing.T) {
	clk := &clock{time.Now()}
	table := newTable(clk.now)
	tokens := NewTokens(table, "pomerium", Policy{Allowed: []string{"sec"}}, nil, testLog)
	u := model.User{Email: "alice@example.com", Subject: "idp|1", Groups: []string{"sec", "irrelevant"}}
	for _, tc := range []struct {
		name string
		days int
	}{{"", 1}, {"   ", 1}, {strings.Repeat("a", 101), 1}, {"a\nb", 1}, {"a\x1b[0m", 1}, {"a", 0}, {"a", -1}, {"a", 91}} {
		var refused ErrToken
		if _, _, err := tokens.Create(context.Background(), u, TokenRequest{Name: tc.name, Days: tc.days}); !errors.As(err, &refused) {
			t.Errorf("%q for %d days: %v", tc.name, tc.days, err)
		}
	}
	for i := range maxTokens {
		if _, tok, err := tokens.Create(context.Background(), u, TokenRequest{Name: "ci", Days: 90}); err != nil || len(tok.Groups) != 1 {
			t.Fatalf("token %d: %+v %v", i, tok, err)
		}
	}
	if _, _, err := tokens.Create(context.Background(), u, TokenRequest{Name: "ci", Days: 90}); err == nil {
		t.Error("no limit")
	}
}

// The token of a client is agreed to in the browser, but only goes to the
// client that has the secret it started with.
func TestTokenExchange(t *testing.T) {
	clk := &clock{time.Now()}
	table := newTable(clk.now)
	tokens := NewTokens(table, "oidc", Policy{}, nil, testLog)
	tokens.now = clk.now
	ctx, u := context.Background(), model.User{Email: "alice@example.com", Subject: "idp|1"}
	const verifier = "a secret of the client"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	authorize := func() string {
		t.Helper()
		code, err := tokens.Authorize(u, TokenRequest{Name: "agent on laptop", Days: 30, Claims: true}, challenge)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	code := authorize()
	token, tok, err := tokens.Exchange(ctx, code, verifier)
	if err != nil || tok.Owner != u.Email || tok.Name != "agent on laptop" || !tok.Claims || !strings.HasPrefix(token, "pd_") {
		t.Fatalf("%+v %v", tok, err)
	}
	if _, _, err := tokens.Exchange(ctx, code, verifier); err == nil {
		t.Error("a code works twice")
	}
	// Signing in again replaces the token of that client, and only that one.
	if _, _, err := tokens.Create(ctx, u, TokenRequest{Name: "ci", Days: 30}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tokens.Exchange(ctx, authorize(), verifier); err != nil || len(table.rows) != 2 {
		t.Errorf("%d tokens, %v", len(table.rows), err)
	}
	if got, _ := tokens.user(ctx, token); got != nil {
		t.Error("the former token of the client still works")
	}
	code = authorize()
	if _, _, err := tokens.Exchange(ctx, code, "guess"); err == nil {
		t.Error("without the secret")
	}
	if _, _, err := tokens.Exchange(ctx, code, verifier); err == nil {
		t.Error("a code survives a wrong secret")
	}
	code = authorize()
	clk.t = clk.t.Add(codeLifetime)
	if _, _, err := tokens.Exchange(ctx, code, verifier); err == nil {
		t.Error("an expired code works")
	}
	for _, bad := range []string{"", "c2hvcnQ", challenge + "=", verifier} {
		if _, err := tokens.Authorize(u, TokenRequest{Name: "x", Days: 30}, bad); err == nil {
			t.Errorf("challenge %q accepted", bad)
		}
	}
	// A user cannot use up the codes of the others.
	var refused ErrToken
	for range maxUserCodes {
		authorize()
	}
	if _, err := tokens.Authorize(u, TokenRequest{Name: "x", Days: 30}, challenge); !errors.As(err, &refused) {
		t.Errorf("codes of a user pile up: %v", err)
	}
	for i := range maxPendingCodes - maxUserCodes {
		if _, err := tokens.Authorize(model.User{Email: "x", Subject: fmt.Sprint("idp|x", i)}, TokenRequest{Name: "x", Days: 30}, challenge); err != nil {
			t.Fatalf("user %d: %v", i, err)
		}
	}
	if _, err := tokens.Authorize(model.User{Email: "y", Subject: "idp|y"}, TokenRequest{Name: "x", Days: 30}, challenge); !errors.As(err, &refused) {
		t.Errorf("codes pile up: %v", err)
	}
	clk.t = clk.t.Add(codeLifetime)
	authorize() // the expired ones are gone

	// No identity is needed to exchange a code, and nothing else goes through.
	h := tokens.Middleware(whoami, http.NotFoundHandler())
	if status, _ := call(h, http.MethodPost, ExchangePath, ""); status != http.StatusOK {
		t.Errorf("exchange: %d", status)
	}
	for _, tc := range []struct{ method, path string }{{"GET", ExchangePath}, {"POST", ExchangePath + "/"}, {"POST", "/api/v1/meta"}} {
		if status, _ := call(h, tc.method, tc.path, ""); status != http.StatusNotFound {
			t.Errorf("%s %s without identity: %d", tc.method, tc.path, status)
		}
	}
}

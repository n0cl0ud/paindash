package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/model"
)

// tokenTable is the store of the tokens, in memory, with what was read of the
// groups of their owners.
type tokenTable struct {
	rows   map[string]model.APIToken
	seen   map[string]model.APIToken // by subject: Groups and SeenAt
	writes int                       // of the groups
	now    func() time.Time
	err    error
}

func (s *tokenTable) UpdatePrincipal(ctx context.Context, subject string, groups []string, at time.Time) error {
	if _, ok := s.seen[subject]; !ok && s.err == nil {
		s.writes++
		return nil
	}
	return s.SeePrincipal(ctx, subject, groups, at)
}

func (s *tokenTable) SeePrincipal(_ context.Context, subject string, groups []string, at time.Time) error {
	if s.writes++; s.err != nil {
		return s.err
	}
	if was, ok := s.seen[subject]; !ok || !was.SeenAt.After(at) {
		s.seen[subject] = model.APIToken{Groups: groups, SeenAt: &at}
	}
	return nil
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
	t.Groups, t.SeenAt = s.seen[t.Subject].Groups, s.seen[t.Subject].SeenAt
	return &t, nil
}

func (s *tokenTable) ReplaceTokens(_ context.Context, by model.APIToken) error {
	maps.DeleteFunc(s.rows, func(_ string, t model.APIToken) bool {
		return t.Subject == by.Subject && t.Name == by.Name && t.ID != by.ID
	})
	return s.err
}

func (s *tokenTable) TokenHashes(_ context.Context, most int) (hashes [][]byte, _ error) {
	for h, t := range s.rows {
		if s.now().Before(t.ExpiresAt) && len(hashes) < most {
			hashes = append(hashes, []byte(h))
		}
	}
	return hashes, s.err
}

func (s *tokenTable) CountTokens(context.Context, string) (int, error) { return len(s.rows), s.err }

func newTable(now func() time.Time) *tokenTable {
	return &tokenTable{rows: map[string]model.APIToken{}, seen: map[string]model.APIToken{}, now: now}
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
		if _, tok, err := tokens.Create(context.Background(), u, TokenRequest{Name: "ci", Days: 90}); err != nil || tok.Role != "reader" || tok.Groups != nil {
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
	NewPrincipals(table, testLog).Seen(ctx, u.Subject, nil, clk.t) // its owner signed in
	if got, _, _ := tokens.user(ctx, token, netip.Addr{}); got != nil {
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

// A token is made with a role and, when its owner names some, with what it is
// limited to: never an editor, never more than its owner.
func TestTokenRoles(t *testing.T) {
	p, _, err := access.Parse([]byte(`{"version": 1, "bindings": [
		{"name": "security", "groups": ["sec"], "role": "editor"},
		{"name": "payments", "groups": ["team-pay"], "role": "reader", "namespaces": ["pay"]},
		{"name": "direction", "groups": ["cto"], "role": "summary"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tokens := NewTokens(newTable(time.Now), "oidc", Policy{Access: access.NewSource(p)}, nil, testLog)
	scope := func(namespaces ...string) *model.TokenScope { return &model.TokenScope{Namespaces: namespaces} }
	for name, tc := range map[string]struct {
		groups  string
		ask     TokenRequest
		role    string
		scope   string
		refused string
	}{
		"by default, a reader":             {"sec", TokenRequest{}, "reader", "everything", ""},
		"claims, as before":                {"sec", TokenRequest{Claims: true}, "fixer", "everything", ""},
		"a fixer":                          {"sec", TokenRequest{Role: "fixer"}, "fixer", "everything", ""},
		"the role is what counts":          {"sec", TokenRequest{Role: "summary", Claims: true}, "summary", "everything", ""},
		"for a namespace":                  {"sec", TokenRequest{Role: "reader", Scope: scope("pay", "shop-*")}, "reader", "namespaces pay, shop-*", ""},
		"a scope that names nothing":       {"sec", TokenRequest{Scope: &model.TokenScope{}}, "reader", "everything", ""},
		"a list that lost its names":       {"sec", TokenRequest{Scope: &model.TokenScope{Namespaces: []string{}}}, "", "", "namespaces: an empty list"},
		"every dimension":                  {"sec", TokenRequest{Scope: &model.TokenScope{Envs: []string{"prod"}, Clusters: []string{"eu-*"}, Workloads: []string{"pay/api"}}}, "reader", "envs prod, in clusters eu-*, in workloads pay/api", ""},
		"never an editor":                  {"sec", TokenRequest{Role: "editor"}, "", "", `role "editor": one of summary, reader, fixer`},
		"an unknown role":                  {"sec", TokenRequest{Role: "admin"}, "", "", `role "admin"`},
		"a pattern that is none":           {"sec", TokenRequest{Scope: scope("pay", "shop/web")}, "", "", `namespaces: "shop/web": letters, digits`},
		"a workload without its namespace": {"sec", TokenRequest{Scope: &model.TokenScope{Workloads: []string{"api"}}}, "", "", `workloads: "api": a workload is namespace/name`},
		"more than its owner":              {"team-pay", TokenRequest{Role: "fixer"}, "", "", "role fixer: yours is reader"},
		"claims, more than its owner":      {"cto", TokenRequest{Claims: true}, "", "", "role fixer: yours is summary"},
		"a reader for who counts":          {"cto", TokenRequest{}, "", "", "role reader: yours is summary"},
		"as much as its owner":             {"cto", TokenRequest{Role: "summary"}, "summary", "everything", ""},
		"a reader of a part":               {"team-pay", TokenRequest{Scope: scope("pay")}, "reader", "namespaces pay", ""},
	} {
		tc.ask.Name, tc.ask.Days = "ci", 1
		_, tok, err := tokens.Create(context.Background(), model.User{Email: "u@example.com", Subject: "idp|" + name, Groups: []string{tc.groups}}, tc.ask)
		var refused ErrToken
		switch {
		case tc.refused != "":
			if !errors.As(err, &refused) || !strings.Contains(err.Error(), tc.refused) {
				t.Errorf("%s: %v, want %q", name, err, tc.refused)
			}
		case err != nil || tok.Role != tc.role || tok.Claims != (tc.role == "fixer") || access.SelectorOf(tok.Scope).String() != tc.scope:
			t.Errorf("%s: %s on %s (claims: %t), %v", name, tok.Role, access.SelectorOf(tok.Scope), tok.Claims, err)
		}
	}
	// The same for the token that a client asks for in the browser.
	if _, err := tokens.Authorize(model.User{Subject: "idp|1", Groups: []string{"sec"}}, TokenRequest{Name: "agent", Days: 1, Role: "editor"}, "x"); err == nil || !strings.Contains(err.Error(), `role "editor"`) {
		t.Errorf("an editor for a client: %v", err)
	}
}

// With an identity provider, a token has the groups of its owner as they were
// last read, and sleeps when that was too long ago.
func TestTokenGroups(t *testing.T) {
	p, _, err := access.Parse([]byte(`{"version": 1, "bindings": [
		{"name": "security", "groups": ["sec"], "role": "editor"},
		{"name": "payments", "groups": ["team-pay"], "role": "reader", "namespaces": ["pay"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{time.Now()}
	table := newTable(clk.now)
	policy := Policy{Access: access.NewSource(p), Principals: NewPrincipals(table, testLog)}
	tokens := NewTokens(table, "oidc", policy, nil, testLog)
	tokens.now = clk.now
	h := tokens.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := UserFrom(r.Context())
		fmt.Fprintf(w, "%s of %s: %s on %s, claims: %t, edits: %t", u.Email, strings.Join(u.Groups, "+"), u.TokenRole, access.SelectorOf(u.TokenScope), u.Claims, u.CanEdit)
	}), http.NotFoundHandler())
	ctx, alice := context.Background(), model.User{Email: "alice@example.com", Subject: "idp|1", Groups: []string{"sec"}, CanEdit: true}
	token, _, err := tokens.Create(ctx, alice, TokenRequest{Name: "ci", Days: 90, Role: "fixer", Scope: &model.TokenScope{Namespaces: []string{"pay*"}}})
	if err != nil {
		t.Fatal(err)
	}
	step := func(what string, status int, want string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/meta", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		if h.ServeHTTP(rec, r); rec.Code != status || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d %s, want %d %q", what, rec.Code, rec.Body.String(), status, want)
		}
	}
	seen := func(groups ...string) { policy.Principals.Seen(ctx, alice.Subject, groups, clk.t) }
	step("nobody read the groups of its owner", http.StatusUnauthorized, "this API token sleeps: its owner has not signed in to paindash for 7 days")
	seen("sec")
	step("its owner signed in", http.StatusOK, "alice@example.com of sec: fixer on namespaces pay*, claims: true, edits: false")
	clk.t = clk.t.Add(DefaultGroupsMaxAge)
	step("a week later, to the second", http.StatusOK, "alice@example.com of sec")
	clk.t = clk.t.Add(time.Second)
	step("more than a week later", http.StatusUnauthorized, "this API token sleeps")
	seen("team-pay")
	step("its owner signed in again, in another group", http.StatusOK, "alice@example.com of team-pay: fixer on namespaces pay*")
	clk.t = clk.t.Add(time.Hour)
	seen("hr")
	step("its owner is in no group of the policy anymore", http.StatusUnauthorized, "unknown, expired or revoked API token")
	clk.t = clk.t.Add(time.Hour)
	seen("sec")
	step("back", http.StatusOK, "alice@example.com of sec")
	// How long the groups are good for is a setting.
	tokens.GroupsMaxAge = 36 * time.Hour
	clk.t = clk.t.Add(37 * time.Hour)
	step("past another age", http.StatusUnauthorized, "has not signed in to paindash for 36h0m0s")
	tokens.GroupsMaxAge = 30 * 24 * time.Hour
	step("within a longer one", http.StatusOK, "alice@example.com of sec")
}

// The groups of a user are written when they change or after a minute, never
// from an older reading, and again after a failure.
func TestPrincipals(t *testing.T) {
	table := newTable(time.Now)
	p, ctx, at := NewPrincipals(table, testLog), context.Background(), time.Now()
	for i, tc := range []struct {
		subject string
		groups  string
		after   time.Duration
		writes  int
		kept    string // for alice
	}{
		{"alice", "a", 0, 1, "a"},
		{"alice", "a", 0, 1, "a"},                // the same reading: a request of the same session
		{"alice", "a", 30 * time.Second, 1, "a"}, // the same groups, a moment later
		{"alice", "a", 61 * time.Second, 2, "a"},
		{"alice", "b", 62 * time.Second, 3, "b"}, // other groups: at once
		{"alice", "a", 0, 3, "b"},                // an older reading: a session of before
		{"", "a", time.Hour, 3, "b"},             // nobody
		{"bob", "a", 0, 4, "b"},
	} {
		p.Seen(ctx, tc.subject, []string{tc.groups}, at.Add(tc.after))
		if got := strings.Join(table.seen["alice"].Groups, ","); table.writes != tc.writes || got != tc.kept {
			t.Errorf("step %d: %d writes and %q kept, want %d and %q", i, table.writes, got, tc.writes, tc.kept)
		}
	}
	table.err = errors.New("database unavailable")
	p.Seen(ctx, "alice", []string{"c"}, at.Add(2*time.Minute))
	table.err = nil
	if p.Seen(ctx, "alice", []string{"c"}, at.Add(2*time.Minute)); table.writes != 6 || table.seen["alice"].Groups[0] != "c" {
		t.Errorf("after a failure: %d writes, %v kept", table.writes, table.seen["alice"].Groups)
	}
	// Refused before they ever got in: nothing is written. Let in a moment later,
	// with the same groups: noted, once, and a refusal of before does not undo it.
	p.Refused(ctx, "carol", []string{"a"}, at)
	if _, there := table.seen["carol"]; there {
		t.Errorf("somebody who never got in is noted: %+v", table.seen["carol"])
	}
	for i, tc := range []struct {
		refused bool
		after   time.Duration
		kept    string
	}{
		{false, 0, "a"},                // at the same instant
		{false, 0, "a"},                // again: the same reading
		{true, -time.Second, "a"},      // an older refusal
		{true, 10 * time.Second, "a"},  // refused with the same groups: the policy changed, they did not
		{false, 20 * time.Second, "a"}, // and let in again, within the minute: they are there already
		{true, 30 * time.Second, "b"},  // out of the group: said to their tokens
	} {
		writes := table.writes
		note := p.Seen
		if tc.refused {
			note = p.Refused
		}
		note(ctx, "carol", []string{map[bool]string{false: "a", true: tc.kept}[tc.refused]}, at.Add(tc.after))
		written := table.writes != writes
		if got := strings.Join(table.seen["carol"].Groups, ","); got != tc.kept || written != (i == 0 || i == 5) {
			t.Errorf("carol, step %d: %q kept (written: %t), want %q", i, got, written, tc.kept)
		}
	}
	var none *Principals
	none.Seen(ctx, "alice", nil, at) // local accounts: nothing to note
	none.Refused(ctx, "alice", nil, at)
}

// slowTable tells at once that a token is one, and that it is none each time it
// is told to.
type slowTable struct {
	*tokenTable
	asked  chan string
	answer chan struct{}
}

func (s *slowTable) TokenByHash(ctx context.Context, hash []byte) (*model.APIToken, error) {
	t, err := s.tokenTable.TokenByHash(ctx, hash)
	s.asked <- string(hash)
	if t == nil {
		<-s.answer
	}
	return t, err
}

// Whoever sends tokens that are none waits behind their own, and the ones that
// are tokens do not wait for them.
func TestUnknownTokens(t *testing.T) {
	now := time.Now()
	table := &slowTable{newTable(func() time.Time { return now }), make(chan string, 100), make(chan struct{}, 100)}
	table.seen["s|alice"] = model.APIToken{SeenAt: &now}
	tokens := NewTokens(table, "oidc", Policy{}, nil, slog.New(slog.DiscardHandler))
	var err error
	if tokens.Proxies, err = ParseProxies([]string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	h := tokens.Middleware(whoami, http.NotFoundHandler())
	from := func(client, token string) <-chan int {
		code := make(chan int, 1)
		go func() {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/meta", nil)
			r.RemoteAddr = "10.1.2.3:4567"
			r.Header.Set("X-Forwarded-For", client)
			r.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			code <- rec.Code
		}()
		return code
	}
	is := func(what string, code <-chan int, want int) {
		t.Helper()
		select {
		case got := <-code:
			if got != want {
				t.Errorf("%s: %d, want %d", what, got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no answer", what)
		}
	}
	none := func(i int) string { return fmt.Sprintf("pd_%040d", i) }
	add := func(name string) string {
		token, _, err := tokens.Create(t.Context(), model.User{Email: "alice@example.com", Subject: "s|alice"}, TokenRequest{Name: name, Days: 1})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	// One of before the start, one made since, and one that this process did not see.
	known, unseen := add("known"), add("unseen")
	clear(tokens.known)
	if err := tokens.Load(t.Context()); err != nil || len(tokens.known) != 2 {
		t.Fatalf("%d tokens known: %v", len(tokens.known), err)
	}
	tokens.note(hashToken(unseen), false)
	fresh := add("new")

	var flood []<-chan int
	for i := range maxClientTokens {
		flood = append(flood, from("192.0.2.1", none(i)))
	}
	<-table.asked // one at a time, whatever their number
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		release, ok := tokens.ofClient.Try(netip.MustParseAddr("192.0.2.1"))
		if release(); !ok {
			break
		} else if time.Now().After(end) {
			t.Fatal("the lookups are not all waiting")
		}
	}
	is("one more from the same address", from("192.0.2.1", none(99)), http.StatusTooManyRequests)
	is("a token not seen yet, from it", from("192.0.2.1", unseen), http.StatusTooManyRequests)
	elsewhere := from("192.0.2.2", unseen)
	// The ones that are known pass in front of them all.
	is("a token of before the start", from("192.0.2.1", known), http.StatusOK)
	is("a token made since", from("192.0.2.1", fresh), http.StatusOK)
	select {
	case code := <-elsewhere:
		t.Errorf("a token not seen yet is told %d in front of the ones that wait", code)
	default:
	}
	for range maxClientTokens {
		table.answer <- struct{}{}
	}
	is("a token not seen yet, from another address", elsewhere, http.StatusOK)
	for i, code := range flood {
		is(fmt.Sprintf("unknown token %d", i), code, http.StatusUnauthorized)
	}

	// Once revoked, it is one that is none.
	clear(table.rows)
	table.answer <- struct{}{}
	is("a revoked token", from("192.0.2.1", known), http.StatusUnauthorized)
	if len(tokens.known) != 2 || tokens.known[string(hashToken(known))] {
		t.Errorf("%d tokens known, the revoked one: %t", len(tokens.known), tokens.known[string(hashToken(known))])
	}
}

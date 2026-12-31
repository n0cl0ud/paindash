package auth

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/access"
)

// fakeIdP is an OpenID Connect provider: discovery, JWKS, and a token
// endpoint that checks the client secret, the redirect URI and the PKCE
// verifier, and signs ID tokens (RS256) with claims set by the test.
type fakeIdP struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	down atomic.Bool // discovery answers 503

	mu     sync.Mutex
	claims map[string]any // added to the next ID tokens
	info   map[string]any // what the userinfo endpoint answers; nil: 503
	asked  int            // requests to the userinfo endpoint
	issuer string         // default: the URL of the server
	codes  map[string]grant
}

type grant struct{ challenge, nonce, redirect string }

const clientID, clientSecret = "paindash", "s3cret"

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, codes: map[string]grant{}, claims: map[string]any{}}
	b64 := base64.RawURLEncoding.EncodeToString
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": cmp.Or(f.issuer, f.srv.URL), "userinfo_endpoint": f.srv.URL + "/userinfo", "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /token", f.token)
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.asked++
		if f.info == nil || r.Header.Get("Authorization") != "Bearer at" {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f.info)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// authorize plays the browser at the provider: it reads the request paindash
// redirected to and returns a code for it.
func (f *fakeIdP) authorize(t *testing.T, location string) (code, state string) {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, f.srv.URL+"/authorize?") {
		t.Fatalf("not sent to the provider: %s", location)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != clientID || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("nonce") == "" || !slices.Contains(strings.Fields(q.Get("scope")), "openid") {
		t.Fatalf("authorization request: %v", q)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code = random()
	f.codes[code] = grant{q.Get("code_challenge"), q.Get("nonce"), q.Get("redirect_uri")}
	return code, q.Get("state")
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	f.mu.Lock()
	g, found := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code")) // a code is used once
	claims := map[string]any{"iss": cmp.Or(f.issuer, f.srv.URL), "aud": clientID, "sub": "u-1", "nonce": g.nonce,
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
	for k, v := range f.claims {
		claims[k] = v
	}
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case id != clientID || secret != clientSecret:
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
	case !found || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || r.PostForm.Get("redirect_uri") != g.redirect:
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": f.sign(claims)})
	}
}

func (f *fakeIdP) sign(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signed := enc(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeIdP) set(claims map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims = claims
}

func oidcSite(t *testing.T, f *fakeIdP, policy Policy, claim string) (*Sessions, *browser) {
	t.Helper()
	a, err := NewOIDC(context.Background(), OIDCConfig{Issuer: f.srv.URL, ClientID: clientID, ClientSecret: clientSecret, GroupsClaim: claim},
		SessionConfig{Key: testKey(), PublicURL: site, Policy: policy, Log: testLog})
	if err != nil {
		t.Fatal(err)
	}
	return a, newBrowser(a.Middleware(echo), site)
}

// login goes from a page to the provider and back, as a browser would.
func (f *fakeIdP) login(t *testing.T, b *browser, page string) *http.Response {
	t.Helper()
	res := b.do(http.MethodGet, page, nil)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("%s: %d", page, res.StatusCode)
	}
	res = b.do(http.MethodGet, res.Header.Get("Location"), nil)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("/auth/login: %d %s", res.StatusCode, body(res))
	}
	code, state := f.authorize(t, res.Header.Get("Location"))
	return b.do(http.MethodGet, "/auth/callback?"+url.Values{"code": {code}, "state": {state}}.Encode(), nil)
}

func TestOIDCSignIn(t *testing.T) {
	f := newFakeIdP(t)
	table := newTable(time.Now)
	a, b := oidcSite(t, f, Policy{Editors: []string{"sec"}, Principals: NewPrincipals(table, testLog)}, "")
	f.set(map[string]any{"email": "alice@example.com", "email_verified": true, "groups": []string{"dev", "sec"}})
	res := f.login(t, b, "/vulns?env=prod")
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/vulns?env=prod" {
		t.Fatalf("callback: %d %s %s", res.StatusCode, res.Header.Get("Location"), body(res))
	}
	if _, ok := b.cookies["__Host-paindash_login"]; ok {
		t.Error("login cookie kept after the callback")
	}
	u := b.user(t)
	if u == nil || u.Email != "alice@example.com" || !u.CanEdit || strings.Join(u.Groups, ",") != "sec" {
		t.Errorf("user: %+v", u)
	}
	s := opened(t, a, b)
	if s.Method != methodOIDC || time.Since(time.Unix(s.SignedIn, 0)) > time.Minute {
		t.Errorf("session: %+v", s)
	}
	// Its groups are noted for the API tokens of the user, as of the sign-in,
	// once whatever the number of requests and the time that passes.
	for i := range 3 {
		a.now = func() time.Time { return time.Now().Add(time.Duration(i) * 20 * time.Minute) }
		b.user(t)
	}
	if got := table.seen[s.Subject]; s.Subject == "" || len(table.seen) != 1 || table.writes != 1 || strings.Join(got.Groups, ",") != "sec" || got.SeenAt.Unix() != s.SignedIn {
		t.Errorf("noted: %+v after %d writes", table.seen, table.writes)
	}
	// Signed in: /auth/login goes straight back.
	if res := b.do(http.MethodGet, "/auth/login?rd=%2Fworkloads", nil); res.Header.Get("Location") != "/workloads" {
		t.Errorf("signed in, /auth/login: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestOIDCGroupsAndIdentity(t *testing.T) {
	f := newFakeIdP(t)
	_, b := oidcSite(t, f, Policy{Allowed: []string{"paindash"}, Editors: []string{"paindash-admin"}}, "realm_access.roles")
	// Unverified email: the username names the user.
	f.set(map[string]any{"email": "boss@example.com", "email_verified": "false", "preferred_username": "mallory",
		"realm_access": map[string]any{"roles": []string{"paindash"}}})
	f.login(t, b, "/")
	if u := b.user(t); u == nil || u.Email != "mallory" || u.CanEdit || strings.Join(u.Groups, ",") != "paindash" {
		t.Errorf("user: %+v", u)
	}

	// In none of the allowed groups: refused, no session.
	_, b = oidcSite(t, f, Policy{Allowed: []string{"paindash"}}, "realm_access.roles")
	f.set(map[string]any{"email": "eve@example.com", "realm_access": map[string]any{"roles": "other"}})
	if res := f.login(t, b, "/"); res.StatusCode != http.StatusForbidden || b.user(t) != nil {
		t.Errorf("not allowed: %d", res.StatusCode)
	}
}

// The name of the user signs the exceptions: the email only when it is verified.
func TestIdentity(t *testing.T) {
	for _, tc := range []struct {
		claims     map[string]any
		trustEmail bool
		want       string
	}{
		{map[string]any{"email": "a@example.com", "email_verified": true, "preferred_username": "a", "sub": "u-1"}, false, "a@example.com"},
		{map[string]any{"email": "a@example.com", "email_verified": "true", "sub": "u-1"}, false, "a@example.com"},
		{map[string]any{"email": "a@example.com", "email_verified": false, "preferred_username": "a", "sub": "u-1"}, false, "a"},
		{map[string]any{"email": "a@example.com", "preferred_username": "a", "sub": "u-1"}, false, "a"}, // not said: not verified
		{map[string]any{"email": "a@example.com", "sub": "u-1"}, false, "u-1"},
		{map[string]any{"email": "a@example.com", "sub": "u-1"}, true, "a@example.com"},
		{map[string]any{"email": "a@example.com", "email_verified": false, "sub": "u-1"}, true, "u-1"}, // said not to be
		{map[string]any{"groups": []any{"sec"}}, true, ""},
	} {
		if got := identity(tc.claims, tc.trustEmail); got != tc.want {
			t.Errorf("%v (trusted: %v): %q, want %q", tc.claims, tc.trustEmail, got, tc.want)
		}
	}
}

// An ID token that names nobody opens no session.
func TestOIDCNobody(t *testing.T) {
	f := newFakeIdP(t)
	_, b := oidcSite(t, f, Policy{}, "")
	f.set(map[string]any{"sub": "", "email": "alice@example.com"})
	if res := f.login(t, b, "/"); res.StatusCode != http.StatusForbidden || b.user(t) != nil || !strings.Contains(body(res), "did not say who you are") {
		t.Errorf("nobody: %d", res.StatusCode)
	}
}

func TestOIDCCallbackChecks(t *testing.T) {
	f := newFakeIdP(t)
	a, b := oidcSite(t, f, Policy{}, "")
	f.set(map[string]any{"email": "alice@example.com"})
	start := func() (code, state string) {
		res := b.do(http.MethodGet, "/auth/login", nil)
		return f.authorize(t, res.Header.Get("Location"))
	}
	callback := func(q url.Values) *http.Response { return b.do(http.MethodGet, "/auth/callback?"+q.Encode(), nil) }

	code, _ := start()
	if res := callback(url.Values{"code": {code}, "state": {"forged"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("wrong state: %d", res.StatusCode)
	}
	if b.user(t) != nil {
		t.Fatal("signed in")
	}

	// The provider refused (the user cancelled).
	_, state := start()
	if res := callback(url.Values{"error": {"access_denied"}, "state": {state}}); res.StatusCode != http.StatusForbidden || !strings.Contains(body(res), "access_denied") {
		t.Errorf("provider error: %d", res.StatusCode)
	}

	// A code replayed, or one that does not match the PKCE verifier.
	code, state = start()
	f.mu.Lock()
	g := f.codes[code]
	g.challenge = "not-the-challenge"
	f.codes[code] = g
	f.mu.Unlock()
	if res := callback(url.Values{"code": {code}, "state": {state}}); res.StatusCode != http.StatusBadGateway {
		t.Errorf("PKCE mismatch: %d", res.StatusCode)
	}

	// An ID token for another sign-in (nonce).
	code, state = start()
	f.mu.Lock()
	g = f.codes[code]
	g.nonce = "another"
	f.codes[code] = g
	f.mu.Unlock()
	if res := callback(url.Values{"code": {code}, "state": {state}}); res.StatusCode != http.StatusBadGateway {
		t.Errorf("nonce mismatch: %d", res.StatusCode)
	}

	// The login cookie expires after 10 minutes.
	clk := &clock{time.Now()}
	a.now = clk.now
	code, state = start()
	clk.t = clk.t.Add(10 * time.Minute)
	if res := callback(url.Values{"code": {code}, "state": {state}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("expired login: %d", res.StatusCode)
	}
	if b.user(t) != nil {
		t.Error("signed in after failed callbacks")
	}
}

// An unreachable provider does not stop paindash: sign-in says so, and works
// once the provider answers.
func TestOIDCProviderDown(t *testing.T) {
	f := newFakeIdP(t)
	f.down.Store(true)
	_, b := oidcSite(t, f, Policy{}, "")
	if res := b.do(http.MethodGet, "/auth/login", nil); res.StatusCode != http.StatusBadGateway {
		t.Errorf("provider down: %d", res.StatusCode)
	}
	f.down.Store(false)
	f.set(map[string]any{"email": "alice@example.com"})
	if res := f.login(t, b, "/"); res.StatusCode != http.StatusSeeOther || b.user(t) == nil {
		t.Errorf("provider back: %d", res.StatusCode)
	}
}

func TestGroupsAt(t *testing.T) {
	var claims map[string]any
	if err := json.Unmarshal([]byte(`{
		"groups": ["a", 1, "b"], "one": "x", "none": [], "null": null, "flags": {"admin": false},
		"realm_access": {"roles": ["r"]},
		"resource_access": {"paindash.example.com": {"roles": ["c"]}},
		"https://example.com/groups": ["auth0"],
		"cognito:groups": ["pool"],
		"urn:zitadel:iam:org:project:roles": {"viewer": {"1": "acme.test"}, "admin": {"1": "acme.test"}},
		"listed": [{"admin": {"1": "acme.test"}}, {"viewer": {"1": "acme.test"}}]
	}`), &claims); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"groups": "a,b", "one": "x", "none": "", "null": "-", "flags": "", "missing": "-", "one.deeper": "-", "realm_access.none": "-", ".": "-", "": "-",
		"realm_access.roles":                         "r",
		"resource_access.paindash.example.com.roles": "c",
		"https://example.com/groups":                 "auth0",
		"cognito:groups":                             "pool",
		"urn:zitadel:iam:org:project:roles":          "admin,viewer",
		"listed":                                     "admin,viewer",
	} {
		groups, found := groupsAt(claims, path)
		got := strings.Join(groups, ",")
		if !found {
			got = "-"
		}
		if got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// What the ID token does not say is asked at the userinfo endpoint.
func TestOIDCUserInfo(t *testing.T) {
	overage := map[string]any{"preferred_username": "alice", "_claim_names": map[string]any{"groups": "src1"},
		"_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://graph.example.com/getMemberObjects"}}}
	for _, tc := range []struct {
		name       string
		token      map[string]any
		info       map[string]any
		open       bool // anybody is let in
		user       string
		groups     string
		asked      int
		status     int
		says       string
		tokensKept bool
		apart      bool // the endpoint gave groups to somebody before
	}{
		{name: "all in the ID token", token: map[string]any{"preferred_username": "alice", "groups": []string{"paindash"}},
			info: map[string]any{"sub": "u-1", "preferred_username": "other", "groups": []string{"admin"}}, user: "alice", groups: "paindash"},
		{name: "all at the endpoint", info: map[string]any{"sub": "u-1", "email": "a@example.com", "email_verified": true, "groups": []string{"paindash"}},
			user: "a@example.com", groups: "paindash", asked: 1},
		{name: "the name of the ID token stays", token: map[string]any{"preferred_username": "alice"},
			info: map[string]any{"sub": "u-1", "email": "a@example.com", "email_verified": true, "groups": []string{"paindash"}}, user: "alice", groups: "paindash", asked: 1},
		{name: "the groups of the ID token stay", token: map[string]any{"groups": []string{"paindash"}},
			info: map[string]any{"sub": "u-1", "preferred_username": "alice", "groups": []string{"admin"}}, user: "alice", groups: "paindash", asked: 1},
		{name: "no group in the ID token is an answer", token: map[string]any{"preferred_username": "alice", "groups": []string{}},
			info: map[string]any{"sub": "u-1", "groups": []string{"paindash"}}, status: http.StatusForbidden, says: "not allowed in paindash"},
		{name: "an email that is not verified", info: map[string]any{"sub": "u-1", "email": "boss@example.com", "groups": []string{"paindash"}},
			user: "u-1", groups: "paindash", asked: 1},
		{name: "about somebody else", info: map[string]any{"sub": "u-2", "preferred_username": "bob", "groups": []string{"paindash"}},
			asked: 1, status: http.StatusForbidden, says: "not allowed in paindash"},
		{name: "about nobody", apart: true, info: map[string]any{"groups": []string{"paindash"}},
			asked: 1, status: http.StatusForbidden, says: "did not give your groups", tokensKept: true},
		// Maybe they left their last group: a refusal, that their tokens learn.
		{name: "down, never gave groups", asked: 1, status: http.StatusForbidden, says: "not allowed in paindash"},
		{name: "down, gave groups before", apart: true, asked: 1, status: http.StatusForbidden, says: "did not give your groups", tokensKept: true},
		{name: "an email that the ID token says is not verified", token: map[string]any{"email_verified": false, "groups": []string{"paindash"}},
			info: map[string]any{"sub": "u-1", "email": "boss@example.com", "email_verified": true}, user: "u-1", groups: "paindash", asked: 1},
		{name: "down, groups known", token: map[string]any{"groups": []string{"paindash"}}, user: "u-1", groups: "paindash", asked: 1},
		{name: "down, anybody is let in", open: true, user: "u-1", asked: 1},
		{name: "too many groups", token: overage, status: http.StatusForbidden, says: "too many groups", tokensKept: true},
		{name: "too many groups, anybody is let in", token: overage, open: true, user: "alice"},
		{name: "no groups anywhere", info: map[string]any{"sub": "u-1"}, asked: 1, status: http.StatusForbidden, says: "not allowed in paindash"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeIdP(t)
			f.claims, f.info = tc.token, tc.info
			table := newTable(time.Now)
			subject := subjectOf(f.srv.URL, "u-1")
			// Signed in before, with an API token that has this group.
			if err := table.SeePrincipal(context.Background(), subject, []string{"paindash"}, time.Now().Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
			policy := Policy{Allowed: []string{"paindash"}, Editors: []string{"admin"}, Principals: NewPrincipals(table, testLog)}
			if tc.open {
				policy.Allowed = nil
			}
			a, b := oidcSite(t, f, policy, "")
			if tc.apart {
				f.claims, f.info = map[string]any{"sub": "u-0"}, map[string]any{"sub": "u-0", "groups": []string{"paindash"}}
				f.login(t, newBrowser(a.Middleware(echo), site), "/")
				f.claims, f.info, f.asked = tc.token, tc.info, 0
			}
			res := f.login(t, b, "/")
			if want := cmp.Or(tc.status, http.StatusSeeOther); res.StatusCode != want {
				t.Fatalf("%d, want %d", res.StatusCode, want)
			}
			if page := body(res); !strings.Contains(page, tc.says) {
				t.Errorf("page: %s", page)
			}
			u := b.user(t)
			if (u != nil) != (tc.user != "") || u != nil && (u.Email != tc.user || strings.Join(u.Groups, ",") != tc.groups) {
				t.Errorf("user: %+v", u)
			}
			if f.asked != tc.asked {
				t.Errorf("userinfo asked %d times, want %d", f.asked, tc.asked)
			}
			if tc.status != 0 && (len(table.seen[subject].Groups) == 1) != tc.tokensKept {
				t.Errorf("groups of the API tokens: %v", table.seen[subject].Groups)
			}
		})
	}
}

// The slash at the end of an issuer is easy to forget: the one of the provider
// is taken. Another issuer is refused.
func TestOIDCIssuerSlash(t *testing.T) {
	for _, tc := range []struct {
		configured, discovered string
		ok                     bool
	}{{"", "/", true}, {"/", "", true}, {"/", "/", true}, {"", "/other", false}, {"", "//", false}} {
		f := newFakeIdP(t)
		f.issuer = f.srv.URL + tc.discovered
		f.set(map[string]any{"preferred_username": "alice", "groups": []string{}})
		a, err := NewOIDC(context.Background(), OIDCConfig{Issuer: f.srv.URL + tc.configured, ClientID: clientID, ClientSecret: clientSecret},
			SessionConfig{Key: testKey(), PublicURL: site, Log: testLog})
		if err != nil {
			t.Fatal(err)
		}
		b := newBrowser(a.Middleware(echo), site)
		if !tc.ok {
			if res := b.do(http.MethodGet, "/auth/login", nil); res.StatusCode != http.StatusBadGateway {
				t.Errorf("%+v: %d", tc, res.StatusCode)
			}
			continue
		}
		f.login(t, b, "/")
		if u := b.user(t); u == nil || u.Email != "alice" {
			t.Errorf("%+v: %+v", tc, u)
		}
	}
}

// Somebody who left their last group is refused at their next sign-in, and
// their API tokens stop then: not seven days later.
func TestOIDCLastGroupLeft(t *testing.T) {
	f := newFakeIdP(t)
	table := newTable(time.Now)
	policy := Policy{Allowed: []string{"paindash"}, Principals: NewPrincipals(table, testLog)}
	a, b := oidcSite(t, f, policy, "")
	f.set(map[string]any{"email": "alice@example.com", "email_verified": true, "groups": []string{"paindash", "staff"}})
	f.login(t, b, "/")
	u := b.user(t)
	if u == nil {
		t.Fatal("not signed in")
	}
	u.Subject = opened(t, a, b).Subject // not in what the API says of a user
	ctx := context.Background()
	tokens := NewTokens(table, "oidc", policy, nil, testLog)
	token, _, err := tokens.Create(ctx, *u, TokenRequest{Name: "ci", Days: 30})
	if got, _, _ := tokens.user(ctx, token, netip.Addr{}); err != nil || got == nil || strings.Join(got.Groups, ",") != "paindash" {
		t.Fatalf("the token of somebody who is let in: %+v, %v", got, err)
	}
	a.now = func() time.Time { return time.Now().Add(time.Minute) }
	f.set(map[string]any{"email": "alice@example.com", "email_verified": true, "groups": []string{"staff"}})
	other := newBrowser(a.Middleware(echo), site)
	if res := f.login(t, other, "/"); res.StatusCode != http.StatusForbidden || other.user(t) != nil {
		t.Fatalf("out of the allowed groups: %d", res.StatusCode)
	}
	if got, asleep, err := tokens.user(ctx, token, netip.Addr{}); got != nil || asleep || err != nil {
		t.Errorf("the token of somebody who is refused: %+v, asleep %t, %v", got, asleep, err)
	}
	// The session of before lasts until it expires, and does not undo it: its
	// reading is the older one, and nothing is written for it.
	writes := table.writes
	if b.user(t); len(table.seen) != 1 || len(table.seen[u.Subject].Groups) != 0 || table.writes != writes {
		t.Errorf("noted: %+v, after %d writes", table.seen, table.writes-writes)
	}
}

// Refused, then let in once the policy gives their group a role, without
// waiting: their groups are noted then, and the token they make works.
func TestOIDCRefusedThenLetIn(t *testing.T) {
	f := newFakeIdP(t)
	table := newTable(time.Now)
	parse := func(bindings string) *access.Policy {
		t.Helper()
		p, _, err := access.Parse([]byte(`{"version": 1, "bindings": [` + bindings + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Their group is named by the policy, for a grant: it does not let them in.
	source := access.NewSource(parse(`{"name": "security", "groups": ["sec"], "role": "editor"}, {"name": "tokens", "groups": ["staff"], "grant": ["tokens:create"]}`))
	policy := Policy{Access: source, Principals: NewPrincipals(table, testLog)}
	a, b := oidcSite(t, f, policy, "")
	f.set(map[string]any{"email": "eve@example.com", "email_verified": true, "groups": []string{"staff"}})
	if res := f.login(t, b, "/"); res.StatusCode != http.StatusForbidden || len(table.seen) != 0 {
		t.Fatalf("a grant alone: %d, noted %+v", res.StatusCode, table.seen)
	}
	source.Set(parse(`{"name": "security", "groups": ["sec"], "role": "editor"}, {"name": "staff", "groups": ["staff"], "role": "reader"}, {"name": "tokens", "groups": ["staff"], "grant": ["tokens:create"]}`))
	b = newBrowser(a.Middleware(echo), site)
	f.login(t, b, "/")
	u := b.user(t)
	if u == nil {
		t.Fatal("not let in with a role")
	}
	u.Subject = opened(t, a, b).Subject
	tokens := NewTokens(table, "oidc", policy, nil, testLog)
	token, _, err := tokens.Create(context.Background(), *u, TokenRequest{Name: "ci", Days: 1})
	if got, asleep, _ := tokens.user(context.Background(), token, netip.Addr{}); err != nil || got == nil || asleep || strings.Join(table.seen[u.Subject].Groups, ",") != "staff" {
		t.Errorf("the token of somebody who was refused a moment before: %+v, asleep %t, %v, noted %+v", got, asleep, err, table.seen)
	}
}

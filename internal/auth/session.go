package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Cookie names, prefixed with __Host- over HTTPS (host-only, Secure, Path=/).
const (
	sessionCookie = "paindash_session"
	loginCookie   = "paindash_login" // OpenID Connect state, nonce and PKCE verifier, for 10 minutes
)

// SessionConfig is shared by the oidc and local modes.
type SessionConfig struct {
	// Key seals the cookies (AES-256-GCM, 32 bytes): store.Secret keeps it
	// across restarts, so that a restart signs nobody out. KeyFile, when set,
	// replaces it with keys of its own (see keyring): whoever has the key can
	// make a session for anyone, and a database gets copied around.
	Key     []byte
	KeyFile string
	// Revocations keeps the sessions signed out (nil: until a restart).
	Revocations Revocations
	// PublicURL is the URL browsers use, e.g. https://paindash.example.com:
	// the OpenID Connect redirect URI, the origin form posts must come from,
	// and Secure cookies when it is https.
	PublicURL string
	// TTL is the session lifetime, from sign-in. By default 12 h for local
	// accounts, which are checked on every request, and 1 h with OpenID Connect,
	// whose users and groups are read at sign-in only.
	TTL time.Duration
	// Proxies are the reverse proxies whose X-Forwarded-For names the client,
	// for the rate limits of the local sign-in (ParseProxies).
	Proxies []netip.Prefix
	Policy  Policy
	Log     *slog.Logger
}

// Sessions signs users in and keeps them in an encrypted cookie: the server
// only stores the sessions ended by a sign-out, until they would have expired.
// Local accounts are checked again on every request.
type Sessions struct {
	ttl     time.Duration
	policy  Policy
	log     *slog.Logger
	keys    *keyring
	revoked *revoked
	origin  string // scheme://host[:port] of PublicURL
	secure  bool
	public  string // PublicURL without trailing slash
	proxies []netip.Prefix
	kind    string // "oidc" or "local": a session of one mode is worthless in the other
	oidc    *oidcLogin
	local   *localLogin
	now     func() time.Time
}

type session struct {
	ID      string   `json:"i"`
	Email   string   `json:"e"`
	Subject string   `json:"s"` // model.User.Subject
	Groups  []string `json:"g,omitempty"`
	Expires int64    `json:"x"`
	Check   string   `json:"c,omitempty"` // local: fingerprint of the account's hash field
	// How and when the user signed in, for actions that will want a recent
	// sign-in, such as enrolling a passkey (ROADMAP).
	Method   string `json:"m,omitempty"`
	SignedIn int64  `json:"t,omitempty"`
}

// Sign-in methods recorded in sessions.
const (
	methodPassword = "password"
	methodOIDC     = "oidc"
)

func newSessions(c SessionConfig) (*Sessions, error) {
	keys, err := newKeyring(c)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(strings.TrimRight(c.PublicURL, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" {
		return nil, fmt.Errorf("PAINDASH_PUBLIC_URL %q: want the URL browsers use, e.g. https://paindash.example.com", c.PublicURL)
	}
	revoked, err := newRevoked(c.Revocations)
	if err != nil {
		return nil, fmt.Errorf("revoked sessions: %w", err)
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) && c.Log != nil {
		c.Log.Warn("PAINDASH_PUBLIC_URL is plain http: passwords and session cookies travel unencrypted; use https outside a local test", "url", u.String())
	}
	return &Sessions{
		ttl: c.TTL, policy: c.Policy, log: c.Log, keys: keys, revoked: revoked,
		origin: u.Scheme + "://" + u.Host, secure: u.Scheme == "https", public: u.String(),
		proxies: c.Proxies, now: time.Now,
	}, nil
}

// Middleware serves the /auth/ pages and lets the rest through to signed-in
// users only. Pages send others to the sign-in; API calls get a 401, which
// the UI answers with a reload.
func (a *Sessions) Middleware(next http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("POST /auth/logout", a.logout)
	mux.HandleFunc("GET /auth/signed-out", a.signedOut)
	if a.oidc != nil {
		mux.HandleFunc("GET /auth/callback", a.callback)
	}
	if a.local != nil {
		mux.HandleFunc("POST /auth/login", a.loginPost)
	}
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := a.current(r); u != nil {
			// Asked again by what outlives the request of a page: the live stream.
			ctx := context.WithValue(WithUser(r.Context(), u), checkKey{}, func() bool { return a.current(r) != nil })
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") {
			http.Redirect(w, r, "/auth/login?rd="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"sign-in required"}` + "\n"))
	}))
	return mux
}

// current returns the user of a valid session cookie, nil otherwise.
func (a *Sessions) current(r *http.Request) *model.User {
	c, err := r.Cookie(a.cookieName(sessionCookie))
	if err != nil {
		return nil
	}
	var s session
	if !a.open(c.Value, a.sessionPurpose(), &s) || a.now().Unix() >= s.Expires || s.ID == "" || s.Subject == "" || a.revoked.has(s.ID) {
		return nil
	}
	groups := s.Groups
	if a.local != nil {
		// Removed, or its password changed: signed out.
		acc, ok := a.local.account(s.Email)
		if !ok || fingerprint(acc.hash) != s.Check {
			return nil
		}
		groups = acc.groups
	}
	// With OpenID Connect, the groups were read from the identity provider when
	// the session was opened: noted for the API tokens of the user, also when
	// they do not let them in anymore.
	if !a.policy.allows(groups) {
		if a.oidc != nil {
			a.policy.Principals.Refused(r.Context(), s.Subject, groups, time.Unix(s.SignedIn, 0))
		}
		return nil
	}
	if a.oidc != nil {
		a.policy.Principals.Seen(r.Context(), s.Subject, groups, time.Unix(s.SignedIn, 0))
	}
	return a.policy.user(s.Email, s.Subject, groups)
}

// signIn opens the session of an authenticated user and goes back to rd.
func (a *Sessions) signIn(w http.ResponseWriter, r *http.Request, s session, rd string) {
	now := a.now()
	allowed := a.policy.allows(s.Groups) // once: the policy can change between two looks
	if a.oidc != nil {
		// Also when the sign-in is refused: somebody who left their last group
		// takes their API tokens along.
		note := a.policy.Principals.Seen
		if !allowed {
			note = a.policy.Principals.Refused
		}
		note(r.Context(), s.Subject, a.policy.relevant(s.Groups), time.Unix(now.Unix(), 0))
	}
	if !allowed {
		// Their names as the provider writes them: object IDs, a leading slash...
		a.log.Warn("sign-in refused: in none of the allowed groups", "user", s.Email, "groups", s.Groups[:min(len(s.Groups), 50)], "count", len(s.Groups))
		a.render(w, http.StatusForbidden, page{Title: "Access denied", Message: "Your account is not allowed in paindash. Ask an administrator to add you to an allowed group."})
		return
	}
	if a.local != nil {
		s.Groups = nil // read from the accounts file on every request
	}
	s.ID, s.Groups, s.SignedIn, s.Expires = rand.Text(), a.policy.relevant(s.Groups), now.Unix(), now.Add(a.ttl).Unix()
	v, err := a.seal(s, a.sessionPurpose())
	if err != nil {
		a.fail(w, err)
		return
	}
	a.setCookie(w, sessionCookie, v, a.ttl)
	a.log.Info("signed in", "user", s.Email, "bindings", strings.Join(a.policy.Policy().For(s.Groups, nil).Bindings(), ", "))
	http.Redirect(w, r, rd, http.StatusSeeOther)
}

// login answers GET /auth/login: the form of local accounts, or the identity
// provider of OpenID Connect.
func (a *Sessions) login(w http.ResponseWriter, r *http.Request) {
	rd := localPath(r.URL.Query().Get("rd"))
	if a.current(r) != nil {
		http.Redirect(w, r, rd, http.StatusSeeOther)
		return
	}
	if a.oidc != nil {
		a.startOIDC(w, r, rd)
		return
	}
	a.render(w, http.StatusOK, page{Title: "Sign in", Form: true, RD: rd})
}

func (a *Sessions) logout(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		a.render(w, http.StatusForbidden, page{Title: "Sign-out refused", Message: "The request did not come from paindash."})
		return
	}
	if c, err := r.Cookie(a.cookieName(sessionCookie)); err == nil {
		var s session
		if a.open(c.Value, a.sessionPurpose(), &s) && s.ID != "" && a.now().Unix() < s.Expires {
			// The browser may leave before the answer: the session ends anyway.
			if err := a.revoked.add(context.WithoutCancel(r.Context()), s.ID, time.Unix(s.Expires, 0), a.now()); err != nil {
				a.log.Error("sign-out not saved: a copy of the cookie works again after a restart, until the session expires", "user", s.Email, "err", err)
			}
			a.log.Info("signed out", "user", s.Email)
		}
	}
	a.setCookie(w, sessionCookie, "", -1)
	http.Redirect(w, r, "/auth/signed-out", http.StatusSeeOther)
}

func (a *Sessions) signedOut(w http.ResponseWriter, r *http.Request) {
	msg := "You are signed out of paindash."
	if a.oidc != nil {
		msg += " Your identity provider may still have you signed in: signing in again can be immediate."
	}
	a.render(w, http.StatusOK, page{Title: "Signed out", Message: msg, Link: "/auth/login", LinkText: "Sign in again"})
}

// sameOrigin refuses form posts from other sites (login CSRF, forced
// sign-out): browsers send Origin and Sec-Fetch-Site with every form post.
func (a *Sessions) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	o := r.Header.Get("Origin")
	return o == "" || o == a.origin
}

// localPath returns where to go after the sign-in: rd when it is on this site.
func localPath(rd string) string {
	if isLocalURL(rd) {
		return rd
	}
	return "/"
}

// isLocalURL accepts a path on this site such as /vulns?env=prod, never a URL,
// //host or /\host, which browsers would follow elsewhere, nor the sign-in
// pages.
func isLocalURL(rd string) bool {
	u, err := url.Parse(rd)
	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil &&
		strings.HasPrefix(rd, "/") && !strings.HasPrefix(rd, "//") && !strings.HasPrefix(rd, "/\\") && !strings.HasPrefix(rd, "/auth/") &&
		!strings.ContainsFunc(rd, func(c rune) bool { return c == '\\' || c <= ' ' || c == 0x7f })
}

// loopback: hosts browsers treat as a secure context over plain http.
func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || ip != nil && ip.IsLoopback()
}

func (a *Sessions) sessionPurpose() string { return sessionCookie + "/" + a.kind }

func (a *Sessions) cookieName(base string) string {
	if a.secure {
		return "__Host-" + base
	}
	return base
}

// setCookie sets a cookie for maxAge, or deletes it when maxAge < 0.
func (a *Sessions) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	c := &http.Cookie{
		Name: a.cookieName(name), Value: value, Path: "/",
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode,
	}
	if maxAge < 0 {
		c.MaxAge = -1
	} else {
		c.MaxAge = int(maxAge.Seconds())
	}
	http.SetCookie(w, c)
}

// seal encrypts and authenticates v for the cookie called purpose: a cookie
// cannot be read, forged, or used as another one.
func (a *Sessions) seal(v any, purpose string) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	aead := a.keys.current()[0]
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(purpose))), nil
}

func (a *Sessions) open(sealed, purpose string, v any) bool {
	b, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return false
	}
	for _, aead := range a.keys.current() {
		n := aead.NonceSize()
		if len(b) < n {
			return false
		}
		if plain, err := aead.Open(nil, b[:n], b[n:], []byte(purpose)); err == nil {
			return json.Unmarshal(plain, v) == nil
		}
	}
	return false
}

func (a *Sessions) fail(w http.ResponseWriter, err error) {
	a.log.Error("auth", "err", err)
	a.render(w, http.StatusInternalServerError, page{Title: "Sign-in failed", Message: "An internal error occurred. Try again in a moment.", Link: "/auth/login", LinkText: "Try again"})
}

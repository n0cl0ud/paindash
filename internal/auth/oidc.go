package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCConfig signs users in with an OpenID Connect provider (Keycloak, Dex,
// Entra ID, Okta, Google...), authorization code flow with PKCE.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string   // empty for a public client (PKCE only)
	Scopes       []string // default openid, email, profile
	// GroupsClaim names the claim holding the groups (default "groups"), read
	// in the ID token, else at the userinfo endpoint; a dotted path reaches into
	// objects, e.g. realm_access.roles.
	GroupsClaim string
	// TrustEmail names users by their email even when the provider does not
	// say that it is verified (Entra ID never does).
	TrustEmail bool
}

type oidcLogin struct {
	cfg      OIDCConfig
	redirect string
	client   *http.Client

	mu   sync.Mutex
	prov *provider
}

// provider is what the discovery of the identity provider gave.
type provider struct {
	*oidc.Provider
	oauth *oauth2.Config
	ver   *oidc.IDTokenVerifier
	// groupsApart: the userinfo endpoint gave groups that an ID token did not
	// have, once. Only then does its failure mean that the groups are not known.
	groupsApart atomic.Bool
}

// loginState travels in the login cookie between the redirect to the identity
// provider and its callback.
type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	RD       string `json:"r"`
	Expires  int64  `json:"x"`
}

// NewOIDC returns sessions opened by an OpenID Connect sign-in. The provider
// is discovered at the first sign-in (and retried until it answers), so that
// paindash starts and serves signed-in users while it is unreachable.
func NewOIDC(ctx context.Context, cfg OIDCConfig, sc SessionConfig) (*Sessions, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, errors.New("PAINDASH_OIDC_ISSUER and PAINDASH_OIDC_CLIENT_ID are required")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "email", "profile"}
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if sc.TTL <= 0 {
		sc.TTL = time.Hour
	}
	a, err := newSessions(sc)
	if err != nil {
		return nil, err
	}
	a.kind = "oidc"
	a.oidc = &oidcLogin{cfg: cfg, redirect: a.public + "/auth/callback", client: &http.Client{Timeout: 15 * time.Second}}
	// Discovered now in the background, to log a wrong issuer early without
	// delaying the start.
	go func() {
		if _, err := a.oidc.provider(ctx); err != nil {
			a.log.Warn("OpenID Connect provider unreachable, retried at the next sign-in", "issuer", cfg.Issuer, "err", err)
		}
	}()
	return a, nil
}

func (o *oidcLogin) ctx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, o.client)
}

func (o *oidcLogin) provider(ctx context.Context) (*provider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.prov == nil {
		p, err := oidc.NewProvider(o.ctx(ctx), o.cfg.Issuer)
		// The issuers of some end with a slash (Auth0, Authentik), easy to forget
		// or to add. Nothing else may differ.
		if e, ok := errors.AsType[*oidc.IssuerMismatchError](err); ok && strings.TrimSuffix(e.Discovered, "/") == strings.TrimSuffix(o.cfg.Issuer, "/") {
			p, err = oidc.NewProvider(o.ctx(ctx), e.Discovered)
		}
		if err != nil {
			return nil, err
		}
		o.prov = &provider{
			Provider: p,
			oauth: &oauth2.Config{
				ClientID: o.cfg.ClientID, ClientSecret: o.cfg.ClientSecret,
				Endpoint: p.Endpoint(), RedirectURL: o.redirect, Scopes: o.cfg.Scopes,
			},
			ver: p.Verifier(&oidc.Config{ClientID: o.cfg.ClientID}),
		}
	}
	return o.prov, nil
}

// userInfo asks the userinfo endpoint what the ID token does not say. Nil when
// the provider has no such endpoint.
func (o *oidcLogin) userInfo(ctx context.Context, p *provider, tok *oauth2.Token, subject string) (map[string]any, error) {
	if p.UserInfoEndpoint() == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(o.ctx(ctx), 10*time.Second)
	defer cancel()
	info, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err != nil {
		return nil, err
	}
	// OpenID Connect Core 5.3.2: an answer about somebody else is not to be used.
	if info.Subject != subject {
		return nil, errors.New("the userinfo endpoint answered for another subject than the ID token")
	}
	var claims map[string]any
	err = info.Claims(&claims)
	return claims, err
}

// startOIDC sends the browser to the identity provider.
func (a *Sessions) startOIDC(w http.ResponseWriter, r *http.Request, rd string) {
	p, err := a.oidc.provider(r.Context())
	if err != nil {
		a.log.Error("OpenID Connect provider unreachable", "issuer", a.oidc.cfg.Issuer, "err", err)
		a.render(w, http.StatusBadGateway, page{Title: "Sign-in unavailable", Message: "The identity provider cannot be reached. Try again in a moment.", Link: "/auth/login?rd=" + url.QueryEscape(rd), LinkText: "Try again"})
		return
	}
	ls := loginState{State: random(), Nonce: random(), Verifier: oauth2.GenerateVerifier(), RD: rd, Expires: a.now().Add(10 * time.Minute).Unix()}
	v, err := a.seal(ls, loginCookie)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.setCookie(w, loginCookie, v, 10*time.Minute)
	http.Redirect(w, r, p.oauth.AuthCodeURL(ls.State, oidc.Nonce(ls.Nonce), oauth2.S256ChallengeOption(ls.Verifier)), http.StatusFound)
}

// callback answers GET /auth/callback, where the identity provider sends the
// browser back with an authorization code.
func (a *Sessions) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var ls loginState
	c, err := r.Cookie(a.cookieName(loginCookie))
	if err != nil || !a.open(c.Value, loginCookie, &ls) || a.now().Unix() >= ls.Expires ||
		subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(ls.State)) != 1 {
		// Expired, replayed, or started in another tab since.
		a.render(w, http.StatusBadRequest, page{Title: "Sign-in expired", Message: "This sign-in took too long or was replaced by another one.", Link: "/auth/login?rd=" + url.QueryEscape(localPath(ls.RD)), LinkText: "Sign in again"})
		return
	}
	a.setCookie(w, loginCookie, "", -1)
	retry := "/auth/login?rd=" + url.QueryEscape(ls.RD)
	if e := q.Get("error"); e != "" {
		a.log.Warn("sign-in refused by the identity provider", "error", e, "description", q.Get("error_description"))
		why := strings.TrimSpace(e + " " + q.Get("error_description"))
		a.render(w, http.StatusForbidden, page{Title: "Sign-in refused", Message: "The identity provider refused the sign-in: " + clip(why, 200), Link: retry, LinkText: "Try again"})
		return
	}
	p, err := a.oidc.provider(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	ctx := a.oidc.ctx(r.Context())
	tok, err := p.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		a.log.Warn("OpenID Connect code exchange failed", "err", err)
		a.render(w, http.StatusBadGateway, page{Title: "Sign-in failed", Message: "The identity provider did not confirm the sign-in.", Link: retry, LinkText: "Try again"})
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := p.ver.Verify(ctx, raw)
	if err != nil || subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(ls.Nonce)) != 1 {
		a.log.Warn("invalid ID token", "err", err)
		a.render(w, http.StatusBadGateway, page{Title: "Sign-in failed", Message: "The identity provider sent an invalid ID token.", Link: retry, LinkText: "Try again"})
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		a.fail(w, err)
		return
	}
	who := identity(claims, a.oidc.cfg.TrustEmail)
	if who == "" {
		// The subject is mandatory: without it, exceptions would have no author.
		a.log.Warn("sign-in refused: the ID token names nobody", "issuer", a.oidc.cfg.Issuer)
		a.render(w, http.StatusForbidden, page{Title: "Sign-in refused", Message: "The identity provider did not say who you are.", Link: retry, LinkText: "Try again"})
		return
	}
	path := a.oidc.cfg.GroupsClaim
	groups, found := groupsAt(claims, path)
	unread := "" // why the groups of the user are not known
	switch {
	case !found && overage(claims, path):
		unread = tooManyGroups
	case !found || who == idt.Subject:
		// Some providers only give these at the userinfo endpoint (Authelia,
		// GitLab). What the ID token says stays.
		info, err := a.oidc.userInfo(r.Context(), p, tok, idt.Subject)
		if err != nil {
			a.log.Warn("the userinfo endpoint of the identity provider did not answer", "user", who, "err", clip(err.Error(), 300))
			if !found && p.groupsApart.Load() {
				unread = "The identity provider did not give your groups."
			}
			break
		}
		if !found {
			groups, found = groupsAt(info, path)
			switch {
			case found:
				p.groupsApart.Store(true)
			case overage(info, path):
				unread = tooManyGroups
			}
		}
		if who == idt.Subject {
			if _, said := claims["email_verified"]; said {
				delete(info, "email") // about the email, the ID token has the last word
			}
			who = cmp.Or(identity(info, a.oidc.cfg.TrustEmail), who)
		}
	}
	if !found {
		level := slog.LevelInfo // some leave the claim out for who has no group
		if unread != "" {
			level = slog.LevelWarn
		}
		a.log.Log(r.Context(), level, "the identity provider gave no groups", "user", who, "claim", path, "why", unread, "claims", slices.Sorted(maps.Keys(claims)))
		// Not a refusal to note: it would take the rights of their API tokens away.
		if unread != "" && !a.policy.allows(nil) {
			a.render(w, http.StatusForbidden, page{Title: "Sign-in failed", Message: unread, Link: retry, LinkText: "Try again"})
			return
		}
	}
	a.signIn(w, r, session{Email: who, Subject: subjectOf(idt.Issuer, idt.Subject), Groups: groups, Method: methodOIDC}, ls.RD)
}

const tooManyGroups = "You are in too many groups for the identity provider to list them. Ask an administrator to have it send only the groups assigned to paindash, or roles."

// overage tells whether the provider left the groups out because there are too
// many of them, as Entra ID does above 200.
func overage(claims map[string]any, path string) bool {
	elsewhere, _ := claims["_claim_names"].(map[string]any)
	_, ok := elsewhere[path]
	return ok || claims["hasgroups"] == true
}

// identity names the user: the email when the provider says it is verified
// (anyone could claim someone else's otherwise, and sign exceptions with it) or
// when it is trusted to only give verified ones, else the username, else the
// subject.
func identity(claims map[string]any, trustEmail bool) string {
	switch v := claims["email_verified"].(type) {
	case bool:
		trustEmail = v
	case string: // some providers
		trustEmail = v == "true"
	}
	keys := []string{"preferred_username", "sub"}
	if trustEmail {
		keys = append([]string{"email"}, keys...)
	}
	for _, k := range keys {
		if s, _ := claims[k].(string); s != "" {
			return s
		}
	}
	return ""
}

// groupsAt reads the groups at a path, and tells whether there is something
// there: a list of strings, a single one, or an object whose keys are the
// groups, alone or in a list (the roles of Zitadel).
func groupsAt(claims map[string]any, path string) (groups []string, found bool) {
	v, found := valueAt(claims, path)
	switch v := v.(type) {
	case nil:
		return nil, false
	case []any:
		for _, x := range v {
			groups = append(groups, groupNames(x)...)
		}
	default:
		groups = groupNames(v)
	}
	return groups, found
}

func groupNames(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case map[string]any:
		// {"admin": {"<organization>": "<domain>"}}, and not {"admin": false}.
		for _, x := range v {
			if _, ok := x.(map[string]any); !ok {
				return nil
			}
		}
		return slices.Sorted(maps.Keys(v))
	}
	return nil
}

// valueAt follows a dotted path. The name of a claim can have dots itself, as
// https://example.com/groups (Auth0) or the client IDs of Keycloak: the longest
// name that is there goes first.
func valueAt(claims map[string]any, path string) (any, bool) {
	if v, ok := claims[path]; ok {
		return v, true
	}
	for i := strings.LastIndexByte(path, '.'); i > 0; i = strings.LastIndexByte(path[:i], '.') {
		if m, ok := claims[path[:i]].(map[string]any); ok {
			if v, ok := valueAt(m, path[i+1:]); ok {
				return v, true
			}
		}
	}
	return nil, false
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

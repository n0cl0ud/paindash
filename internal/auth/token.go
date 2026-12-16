package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/n0cl0ud/paindash/internal/model"
)

const (
	tokenPrefix = "pd_"
	tokenLen    = len(tokenPrefix) + 40
	// TokenPaths are the only ones that tokens give access to.
	TokenPaths = "/api/v1/"
	// ExchangePath trades a code for a token. It needs no identity: the code and
	// its verifier are the proof.
	ExchangePath = "/api/v1/token"

	MaxTokenDays    = 90
	maxTokens       = 20 // per user
	codeLifetime    = 2 * time.Minute
	maxPendingCodes = 1000
)

// TokenStore keeps the tokens, by the hash of their text.
type TokenStore interface {
	AddToken(ctx context.Context, hash []byte, t model.APIToken) (model.APIToken, error)
	// TokenByHash returns nil for an unknown or expired token, and notes its use.
	TokenByHash(ctx context.Context, hash []byte) (*model.APIToken, error)
	CountTokens(ctx context.Context, owner string) (int, error)
	// ReplaceTokens revokes the other tokens of the same owner and name.
	ReplaceTokens(ctx context.Context, by model.APIToken) error
}

// Tokens lets scripts and agents read /api/v1 in the name of a user, whatever
// the way users sign in. A token can read, and nothing else: not even the rest
// of the API, where exceptions and tokens are made.
type Tokens struct {
	store    TokenStore
	mode     string
	policy   Policy
	sessions *Sessions // local mode: the accounts are checked at each use
	log      *slog.Logger
	now      func() time.Time

	mu    sync.Mutex
	codes map[[32]byte]pendingToken
}

// pendingToken is a token agreed to in the browser, for a client that is still
// to prove that it asked for it (PKCE, RFC 7636).
type pendingToken struct {
	user      model.User
	name      string
	days      int
	challenge string
	expires   time.Time
}

// ErrToken is a refusal to show to the user.
type ErrToken string

func (e ErrToken) Error() string { return string(e) }

// NewTokens returns the tokens of an authentication mode. sessions are the ones
// of the oidc and local modes, nil with Pomerium.
func NewTokens(store TokenStore, mode string, policy Policy, sessions *Sessions, log *slog.Logger) *Tokens {
	return &Tokens{store: store, mode: mode, policy: policy, sessions: sessions, log: log, now: time.Now, codes: map[[32]byte]pendingToken{}}
}

// Middleware serves the requests with a token, and leaves the others to the
// authentication of users. A token is never completed by a session.
func (t *Tokens) Middleware(next, users http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == ExchangePath {
			next.ServeHTTP(w, r)
			return
		}
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(token, tokenPrefix) {
			users.ServeHTTP(w, r)
			return
		}
		u, err := t.user(r.Context(), token)
		switch {
		case err != nil:
			t.log.Error("api token", "err", err)
			refuse(w, http.StatusInternalServerError, "internal error")
		case u == nil:
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			refuse(w, http.StatusUnauthorized, "unknown, expired or revoked API token")
		case r.Method != http.MethodGet && r.Method != http.MethodHead, !strings.HasPrefix(r.URL.Path, TokenPaths):
			refuse(w, http.StatusForbidden, "an API token only reads "+TokenPaths)
		default:
			next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), u)))
		}
	})
}

func refuse(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// user returns the owner of a token, nil when it is not valid (anymore).
func (t *Tokens) user(ctx context.Context, token string) (*model.User, error) {
	if len(token) != tokenLen {
		return nil, nil
	}
	tok, err := t.store.TokenByHash(ctx, hashToken(token))
	if err != nil || tok == nil || tok.Mode != t.mode {
		return nil, err
	}
	groups := tok.Groups
	if t.local() != nil {
		// Removed, locked, or with a new password: its tokens die like its sessions.
		acc, ok := t.local().account(tok.Owner)
		if !ok || fingerprint(acc.hash) != tok.Account {
			return nil, nil
		}
		groups = acc.groups
	}
	if !t.policy.allows(groups) {
		return nil, nil
	}
	u := t.policy.user(tok.Owner, groups)
	u.Token, u.CanEdit = true, false
	return u, nil
}

func (t *Tokens) local() *localLogin {
	if t.sessions == nil {
		return nil
	}
	return t.sessions.local
}

// checkRequest reads what a user asks for.
func checkRequest(name string, days int) (string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "" || len(name) > 100:
		return "", ErrToken("name: 1 to 100 characters")
	case strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return "", ErrToken("name: control characters")
	case days < 1 || days > MaxTokenDays:
		return "", ErrToken(fmt.Sprintf("days: 1 to %d", MaxTokenDays))
	}
	return name, nil
}

// Create makes a token for a signed-in user. Its text is returned here and
// nowhere else.
func (t *Tokens) Create(ctx context.Context, u model.User, name string, days int) (token string, tok model.APIToken, err error) {
	if name, err = checkRequest(name, days); err != nil {
		return "", tok, err
	}
	tok = model.APIToken{Name: name, Owner: u.Email, Mode: t.mode, Groups: t.policy.relevant(u.Groups), ExpiresAt: t.now().Add(time.Duration(days) * 24 * time.Hour)}
	if t.local() != nil {
		acc, ok := t.local().account(u.Email)
		if !ok {
			return "", tok, ErrToken("the account is gone")
		}
		tok.Account = fingerprint(acc.hash)
	}
	n, err := t.store.CountTokens(ctx, u.Email)
	if err != nil {
		return "", tok, err
	}
	if n >= maxTokens {
		return "", tok, ErrToken(fmt.Sprintf("%d tokens already: revoke one first", n))
	}
	token = tokenPrefix + (rand.Text() + rand.Text())[:tokenLen-len(tokenPrefix)]
	tok, err = t.store.AddToken(ctx, hashToken(token), tok)
	if err != nil {
		return "", tok, err
	}
	t.log.Info("api token created", "user", u.Email, "token", tok.ID, "name", name, "expires", tok.ExpiresAt)
	return token, tok, nil
}

// Authorize notes that a user agrees to give a token to the client that sent
// challenge, the SHA-256 hash of a secret of its own. The code goes through the
// browser, the token does not.
func (t *Tokens) Authorize(u model.User, name string, days int, challenge string) (code string, err error) {
	if name, err = checkRequest(name, days); err != nil {
		return "", err
	}
	if b, err := base64.RawURLEncoding.DecodeString(challenge); err != nil || len(b) != sha256.Size {
		return "", ErrToken("challenge: want a SHA-256 hash in base64url")
	}
	code = rand.Text()
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, p := range t.codes {
		if !t.now().Before(p.expires) {
			delete(t.codes, k)
		}
	}
	if len(t.codes) >= maxPendingCodes {
		return "", errors.New("too many sign-ins of clients in progress")
	}
	t.codes[sha256.Sum256([]byte(code))] = pendingToken{u, name, days, challenge, t.now().Add(codeLifetime)}
	return code, nil
}

// Exchange gives its token to the client that has the secret behind the
// challenge, in place of the one it got the last time. A code works once, even
// when the secret is wrong.
func (t *Tokens) Exchange(ctx context.Context, code, verifier string) (token string, tok model.APIToken, err error) {
	k := sha256.Sum256([]byte(code))
	t.mu.Lock()
	p, ok := t.codes[k]
	delete(t.codes, k)
	t.mu.Unlock()
	proof := sha256.Sum256([]byte(verifier))
	if !ok || !t.now().Before(p.expires) ||
		subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(proof[:])), []byte(p.challenge)) != 1 {
		return "", tok, ErrToken("unknown, expired or already used code")
	}
	if token, tok, err = t.Create(ctx, p.user, p.name, p.days); err != nil {
		return "", tok, err
	}
	return token, tok, t.store.ReplaceTokens(ctx, tok)
}

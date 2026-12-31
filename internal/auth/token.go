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
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/limit"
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
	maxUserCodes    = 5       // of them, per user
	maxLookups      = 2       // at once: they share the few connections to the database
	maxClientTokens = 16      // unknown tokens of an address to be looked up
	maxKnown        = 100_000 // tokens
)

// TokenStore keeps the tokens, by the hash of their text.
type TokenStore interface {
	AddToken(ctx context.Context, hash []byte, t model.APIToken) (model.APIToken, error)
	// TokenByHash returns nil for an unknown or expired token, and notes its use.
	// The token comes with the groups of its owner as they were last read.
	TokenByHash(ctx context.Context, hash []byte) (*model.APIToken, error)
	// TokenHashes returns the ones of the tokens that have not expired, so many
	// at most, the last used first.
	TokenHashes(ctx context.Context, most int) ([][]byte, error)
	CountTokens(ctx context.Context, subject string) (int, error)
	// ReplaceTokens revokes the other tokens of the same user and name.
	ReplaceTokens(ctx context.Context, by model.APIToken) error
}

// Tokens lets scripts and agents read /api/v1 in the name of a user, whatever
// the way users sign in. A token reads nothing else: not even the rest of the
// API, where exceptions and tokens are made. All it can write, when its owner
// allowed it, is who works on a fix task. It does what its owner may now, less
// what its role and its scope leave out, never more.
type Tokens struct {
	// GroupsMaxAge is how old the groups of an owner can be: past it their
	// tokens sleep, until the owner signs in again. Not for the local accounts,
	// whose file tells the groups at each use.
	GroupsMaxAge time.Duration
	// Proxies are the ones whose X-Forwarded-For names the client.
	Proxies []netip.Prefix

	store    TokenStore
	mode     string
	policy   Policy
	sessions *Sessions // local mode: the accounts are checked at each use
	log      *slog.Logger
	now      func() time.Time

	// Anyone can send tokens. The ones that never were any wait for each other,
	// so many for each address, and leave a lookup to those that are.
	lookups  chan struct{}
	unknown  chan struct{}
	ofClient *limit.Each[netip.Addr]

	mu    sync.Mutex
	codes map[[32]byte]pendingToken
	known map[string]bool // hashes of the tokens, as far as this process saw
}

// pendingToken is a token agreed to in the browser, for a client that is still
// to prove that it asked for it (PKCE, RFC 7636).
type pendingToken struct {
	user      model.User
	want      TokenRequest
	challenge string
	expires   time.Time
}

// TokenRequest is what a user asks for.
type TokenRequest struct {
	Name string
	Days int
	// Role is the most that the token does: summary, reader (the default) or
	// fixer. Claims is how the clients of before ask for fixer.
	Role   string
	Claims bool
	// Scope limits it to what it names, nil to what its owner reads.
	Scope *model.TokenScope
}

// ErrToken is a refusal to show to the user.
type ErrToken string

func (e ErrToken) Error() string { return string(e) }

// NewTokens returns the tokens of an authentication mode. sessions are the ones
// of the oidc and local modes, nil with Pomerium.
func NewTokens(store TokenStore, mode string, policy Policy, sessions *Sessions, log *slog.Logger) *Tokens {
	return &Tokens{GroupsMaxAge: DefaultGroupsMaxAge, store: store, mode: mode, policy: policy, sessions: sessions, log: log, now: time.Now,
		lookups: make(chan struct{}, maxLookups), unknown: make(chan struct{}, maxLookups-1), ofClient: limit.NewEach[netip.Addr](maxClientTokens),
		codes: map[[32]byte]pendingToken{}, known: map[string]bool{}}
}

// Load reads which tokens there are, for the ones in use not to wait among those
// that never were any after a start.
func (t *Tokens) Load(ctx context.Context) error {
	hashes, err := t.store.TokenHashes(ctx, maxKnown/2)
	for _, h := range hashes {
		t.note(h, true)
	}
	return err
}

// note remembers whether a hash is the one of a token.
func (t *Tokens) note(hash []byte, is bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !is {
		delete(t.known, string(hash))
		return
	}
	if len(t.known) >= maxKnown {
		clear(t.known)
	}
	t.known[string(hash)] = true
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
		u, asleep, err := t.user(r.Context(), token, clientAddr(r, t.Proxies))
		switch {
		case errors.Is(err, errTooMany):
			w.Header().Set("Retry-After", "1")
			refuse(w, http.StatusTooManyRequests, err.Error())
		case err != nil:
			t.log.Error("api token", "err", err)
			refuse(w, http.StatusInternalServerError, "internal error")
		case asleep:
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			refuse(w, http.StatusUnauthorized, "this API token sleeps: its owner has not signed in to paindash for "+days(t.GroupsMaxAge)+", and wakes it up by signing in")
		case u == nil:
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			refuse(w, http.StatusUnauthorized, "unknown, expired or revoked API token")
		case claimPath.MatchString(r.URL.Path) && r.Method == http.MethodPost:
			if !u.Claims {
				refuse(w, http.StatusForbidden, "this API token may not claim fix tasks: its owner did not allow it")
				return
			}
			next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), u)))
		case r.Method != http.MethodGet && r.Method != http.MethodHead, !strings.HasPrefix(r.URL.Path, TokenPaths):
			refuse(w, http.StatusForbidden, "an API token only reads "+TokenPaths)
		default:
			next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), u)))
		}
	})
}

// claimPath is the only place where a token writes.
var claimPath = regexp.MustCompile(`^` + TokenPaths + `fix-tasks/[a-z0-9_]+/(claim|release)$`)

func refuse(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// days tells a duration as the users count it.
func days(d time.Duration) string {
	if d%(24*time.Hour) == 0 && d > 24*time.Hour {
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return d.String()
}

var errTooMany = errors.New("too many unknown API tokens at once from this address: try again in a moment")

// lookUp finds a token in the store, in its turn.
func (t *Tokens) lookUp(ctx context.Context, hash []byte, client netip.Addr) (*model.APIToken, error) {
	t.mu.Lock()
	known := t.known[string(hash)]
	t.mu.Unlock()
	queues := []chan struct{}{t.lookups}
	if !known {
		release, ok := t.ofClient.Try(client)
		if !ok {
			return nil, errTooMany
		}
		defer release()
		queues = []chan struct{}{t.unknown, t.lookups}
	}
	for _, q := range queues {
		select {
		case q <- struct{}{}:
			defer func() { <-q }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	tok, err := t.store.TokenByHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	t.note(hash, tok != nil)
	return tok, nil
}

// user returns the owner of a token, nil when it is not valid (anymore), with
// the groups that they have now. asleep: it is valid, and nobody read the
// groups of its owner for too long.
func (t *Tokens) user(ctx context.Context, token string, client netip.Addr) (u *model.User, asleep bool, err error) {
	if len(token) != tokenLen {
		return nil, false, nil
	}
	tok, err := t.lookUp(ctx, hashToken(token), client)
	if err != nil || tok == nil || tok.Mode != t.mode {
		return nil, false, err
	}
	groups := tok.Groups
	if t.local() != nil {
		// Removed, locked, or with a new password: its tokens die like its sessions.
		acc, ok := t.local().account(tok.Owner)
		if !ok || fingerprint(acc.hash) != tok.Account {
			return nil, false, nil
		}
		groups = acc.groups
	} else if tok.SeenAt == nil || t.now().Sub(*tok.SeenAt) > t.GroupsMaxAge {
		return nil, true, nil
	}
	if !t.policy.allows(groups) {
		return nil, false, nil
	}
	u = t.policy.user(tok.Owner, tok.Subject, groups)
	u.Token, u.TokenName, u.TokenRole, u.TokenScope, u.Claims, u.CanEdit = true, tok.Name, tok.Role, tok.Scope, tok.Role == access.Fixer.String(), false
	return u, false, nil
}

func (t *Tokens) local() *localLogin {
	if t.sessions == nil {
		return nil
	}
	return t.sessions.local
}

func (q *TokenRequest) check() error {
	q.Name = strings.TrimSpace(q.Name)
	switch {
	case q.Name == "" || len(q.Name) > 100:
		return ErrToken("name: 1 to 100 characters")
	case strings.ContainsFunc(q.Name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return ErrToken("name: control characters")
	case q.Days < 1 || q.Days > MaxTokenDays:
		return ErrToken(fmt.Sprintf("days: 1 to %d", MaxTokenDays))
	}
	if q.Role == "" {
		q.Role = access.Reader.String()
		if q.Claims {
			q.Role = access.Fixer.String()
		}
	}
	if q.Scope != nil && q.Scope.Envs == nil && q.Scope.Clusters == nil && q.Scope.Namespaces == nil && q.Scope.Workloads == nil {
		q.Scope = nil // limited to nothing in particular
	}
	if _, err := access.Restrict(q.Role, access.SelectorOf(q.Scope)); err != nil {
		return ErrToken(err.Error())
	}
	q.Claims = q.Role == access.Fixer.String()
	return nil
}

// Create makes a token for a signed-in user. Its text is returned here and
// nowhere else.
func (t *Tokens) Create(ctx context.Context, u model.User, q TokenRequest) (token string, tok model.APIToken, err error) {
	if err = q.check(); err != nil {
		return "", tok, err
	}
	// A token that would do more than its owner does would do it nowhere.
	if level, _ := access.ParseLevel(q.Role); level > t.policy.Policy().For(u.Groups, nil).Max() {
		return "", tok, ErrToken(fmt.Sprintf("role %s: yours is %s", q.Role, t.policy.Policy().For(u.Groups, nil).Max()))
	}
	tok = model.APIToken{Name: q.Name, Owner: u.Email, Subject: u.Subject, Role: q.Role, Scope: q.Scope, Claims: q.Claims, Mode: t.mode, ExpiresAt: t.now().Add(time.Duration(q.Days) * 24 * time.Hour)}
	if t.local() != nil {
		acc, ok := t.local().account(u.Email)
		if !ok {
			return "", tok, ErrToken("the account is gone")
		}
		tok.Account = fingerprint(acc.hash)
	}
	n, err := t.store.CountTokens(ctx, u.Subject)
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
	t.note(hashToken(token), true)
	t.log.Info("api token created", "user", u.Email, "token", tok.ID, "name", q.Name, "role", q.Role, "scope", access.SelectorOf(q.Scope).String(), "expires", tok.ExpiresAt)
	return token, tok, nil
}

// Authorize notes that a user agrees to give a token to the client that sent
// challenge, the SHA-256 hash of a secret of its own. The code goes through the
// browser, the token does not.
func (t *Tokens) Authorize(u model.User, q TokenRequest, challenge string) (code string, err error) {
	if err = q.check(); err != nil {
		return "", err
	}
	if b, err := base64.RawURLEncoding.DecodeString(challenge); err != nil || len(b) != sha256.Size {
		return "", ErrToken("challenge: want a SHA-256 hash in base64url")
	}
	code = rand.Text()
	t.mu.Lock()
	defer t.mu.Unlock()
	var theirs int
	for k, p := range t.codes {
		switch {
		case !t.now().Before(p.expires):
			delete(t.codes, k)
		case p.user.Subject == u.Subject:
			theirs++
		}
	}
	if theirs >= maxUserCodes || len(t.codes) >= maxPendingCodes {
		return "", ErrToken("too many clients waiting for their token: try again in two minutes")
	}
	t.codes[sha256.Sum256([]byte(code))] = pendingToken{u, q, challenge, t.now().Add(codeLifetime)}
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
	if token, tok, err = t.Create(ctx, p.user, p.want); err != nil {
		return "", tok, err
	}
	return token, tok, t.store.ReplaceTokens(ctx, tok)
}

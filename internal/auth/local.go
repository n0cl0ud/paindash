package auth

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// HashCost is the bcrypt cost of paindash hash-password (about 250 ms).
const HashCost = 12

// HashPassword returns the bcrypt hash of a password, for the accounts file.
func HashPassword(password string) (string, error) {
	if len(password) < 12 {
		return "", errors.New("use a password of 12 characters or more, e.g. a passphrase")
	}
	if len(password) > 72 {
		return "", errors.New("bcrypt reads 72 bytes at most: use a shorter password")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), HashCost)
	return string(h), err
}

type account struct {
	name   string
	hash   []byte
	groups []string
}

// locked: a * in front of the hash locks the account, keeping its line, groups
// and hash (remove the * to unlock), as ! does in /etc/shadow. A * alone means
// no password: it is reserved for passkey-only accounts (ROADMAP), and locks
// until then. Passkey sign-in will have to refuse the first form only.
func (a account) locked() bool { return len(a.hash) > 0 && a.hash[0] == '*' }

// localLogin checks passwords against the accounts file: one account per line,
// name:bcrypt-hash[:group,group...], the format of htpasswd -B. The file is
// read again when it changes (a mounted Secret is updated in place), so
// accounts are added, removed, locked or changed without a restart.
type localLogin struct {
	path    string
	limiter *limiter
	sem     chan struct{} // bcrypt is slow on purpose: bounds the CPU spent on attempts
	compare func(hash, password []byte) error
	sleep   func(ctx context.Context, d time.Duration) error
	proxied sync.Once // warning about an unlisted proxy

	mu       sync.Mutex
	accounts map[string]account // by lowercase name
	modTime  time.Time
	checked  time.Time
	now      func() time.Time
	warn     func(msg string, args ...any)
}

// NewLocal returns sessions opened by a password check against the accounts
// file. It fails on an unreadable file or a malformed line.
func NewLocal(usersFile string, sc SessionConfig) (*Sessions, error) {
	if usersFile == "" {
		return nil, errors.New("PAINDASH_USERS_FILE is required: the accounts file (name:bcrypt-hash[:groups] lines)")
	}
	if sc.TTL <= 0 {
		sc.TTL = 12 * time.Hour
	}
	a, err := newSessions(sc)
	if err != nil {
		return nil, err
	}
	l := &localLogin{
		path: usersFile, limiter: newLimiter(), sem: make(chan struct{}, 4),
		compare: bcrypt.CompareHashAndPassword, sleep: sleep, now: time.Now, warn: a.log.Warn,
	}
	if err := l.reload(); err != nil {
		return nil, err
	}
	a.kind, a.local = "local", l
	go dummy() // so that the first unknown account is not slower than the others
	return a, nil
}

// loginPost answers the sign-in form.
func (a *Sessions) loginPost(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		a.render(w, http.StatusForbidden, page{Title: "Sign-in refused", Message: "The request did not come from paindash.", Link: "/auth/login", LinkText: "Sign in"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		a.render(w, http.StatusBadRequest, page{Title: "Sign in", Form: true, RD: "/", Error: "The form could not be read."})
		return
	}
	name, rd := strings.TrimSpace(r.PostForm.Get("email")), localPath(r.PostForm.Get("rd"))
	form := page{Title: "Sign in", Form: true, RD: rd, Email: name}
	client := clientAddr(r, a.proxies)
	if len(a.proxies) == 0 && r.Header.Get("X-Forwarded-For") != "" {
		a.local.proxied.Do(func() {
			a.log.Warn("sign-in through a proxy: every user counts as one client for the rate limits until PAINDASH_TRUSTED_PROXIES lists it", "peer", r.RemoteAddr)
		})
	}
	at, refused := a.local.limiter.reserve(client, name, a.device(r, name))
	if refused != nil {
		form.Error = refused.msg
		w.Header().Set("Retry-After", strconv.Itoa(int(refused.wait/time.Second)+1))
		a.render(w, http.StatusTooManyRequests, form)
		return
	}
	acc, found, ok, err := a.local.check(r.Context(), at, name, r.PostForm.Get("password"))
	if err != nil {
		a.local.limiter.dropped(at)
		return // the browser went away: nothing compared, nobody to answer
	}
	if !ok {
		a.local.limiter.failed(at)
		switch {
		case !found:
			// Not logged: often a password typed in the wrong field.
			a.log.Warn("sign-in failed: unknown account", "client", client)
		case acc.locked():
			a.log.Warn("sign-in refused: account locked", "user", acc.name, "client", client)
		default:
			a.log.Warn("sign-in failed: wrong password", "user", acc.name, "client", client)
		}
		form.Error = "Wrong email or password."
		a.render(w, http.StatusUnauthorized, form)
		return
	}
	a.local.limiter.succeeded(at)
	if a.policy.allows(acc.groups) {
		a.rememberDevice(w, at, acc)
	}
	a.signIn(w, r, session{Email: acc.name, Subject: subjectOf("local", strings.ToLower(acc.name)), Groups: acc.groups, Check: fingerprint(acc.hash), Method: methodPassword}, rd)
}

// deviceCookie tells the limiter that this browser already signed in to an
// account. It is no identity: the password is asked all the same.
const (
	deviceCookie = "paindash_device"
	deviceTTL    = 180 * 24 * time.Hour
)

type device struct {
	ID      string `json:"i"`
	Account string `json:"a"`
	Check   string `json:"c"` // fingerprint of the account: a new password forgets the browsers
	Expires int64  `json:"x"`
}

// device is the one of a browser known for the account called name, or "".
func (a *Sessions) device(r *http.Request, name string) string {
	c, err := r.Cookie(a.cookieName(deviceCookie))
	if err != nil {
		return ""
	}
	var d device
	if !a.open(c.Value, deviceCookie, &d) || a.now().Unix() >= d.Expires || d.Account != strings.ToLower(name) {
		return ""
	}
	if acc, ok := a.local.account(name); !ok || fingerprint(acc.hash) != d.Check {
		return ""
	}
	return d.ID
}

func (a *Sessions) rememberDevice(w http.ResponseWriter, at *attempt, acc account) {
	v, err := a.seal(device{cmp.Or(at.device, rand.Text()), strings.ToLower(acc.name), fingerprint(acc.hash), a.now().Add(deviceTTL).Unix()}, deviceCookie)
	if err != nil {
		a.log.Error("auth", "err", err) // the sign-in goes on without it
		return
	}
	a.setCookie(w, deviceCookie, v, deviceTTL)
}

// dummy is compared when the account does not exist or is locked, so that the
// answer takes as long as for a wrong password and reveals neither. Its
// password is public: check never lets it sign in.
var dummy = sync.OnceValue(func() []byte {
	h, _ := bcrypt.GenerateFromPassword([]byte(dummyPassword), HashCost)
	return h
})

const dummyPassword = "paindash: no such account"

// check compares the password of a reserved attempt, after its delay and once
// a comparison slot is free. It gives up, with an error, when the request ends
// before.
func (l *localLogin) check(ctx context.Context, at *attempt, name, password string) (acc account, found, ok bool, err error) {
	if err := l.sleep(ctx, at.delay); err != nil {
		return account{}, false, false, err
	}
	select {
	case l.sem <- struct{}{}:
		defer func() { <-l.sem }()
	case <-ctx.Done():
	}
	if err := ctx.Err(); err != nil {
		return account{}, false, false, err
	}
	acc, found = l.account(name)
	hash := acc.hash
	if !found || acc.locked() {
		hash = dummy()
	}
	match := l.compare(hash, []byte(password)) == nil
	return acc, found, found && !acc.locked() && match, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// account looks a name up, after reading the file again if it changed (at
// most every 10 s).
func (l *localLogin) account(name string) (account, bool) {
	l.mu.Lock()
	if l.now().Sub(l.checked) >= 10*time.Second {
		l.checked = l.now()
		if st, err := os.Stat(l.path); err == nil && !st.ModTime().Equal(l.modTime) {
			if err := l.reloadLocked(); err != nil {
				l.warn("accounts file not reloaded, previous accounts kept", "file", l.path, "err", err)
			}
		}
	}
	acc, ok := l.accounts[strings.ToLower(name)]
	l.mu.Unlock()
	return acc, ok
}

func (l *localLogin) reload() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checked = l.now()
	return l.reloadLocked()
}

func (l *localLogin) reloadLocked() error {
	st, err := os.Stat(l.path)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(l.path)
	if err != nil {
		return err
	}
	accounts, err := parseAccounts(b)
	if err != nil {
		return fmt.Errorf("%s: %w", l.path, err)
	}
	for _, a := range accounts {
		if c, _ := bcrypt.Cost(a.hash); c < 10 && !a.locked() {
			l.warn("weak password hash: bcrypt cost below 10, hash it again with paindash hash-password", "user", a.name, "cost", c)
		}
	}
	l.accounts, l.modTime = accounts, st.ModTime()
	return nil
}

func parseAccounts(b []byte) (map[string]account, error) {
	out := map[string]account{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 || parts[0] == "" {
			return nil, fmt.Errorf("line %d: want name:bcrypt-hash[:group,...]", n)
		}
		acc := account{name: parts[0], hash: []byte(parts[1])}
		if _, err := bcrypt.Cost(acc.hash); err != nil && !acc.locked() {
			return nil, fmt.Errorf("line %d: not a bcrypt hash (paindash hash-password, or htpasswd -nBC 12)", n)
		}
		if len(parts) == 3 {
			for _, g := range strings.Split(parts[2], ",") {
				if g = strings.TrimSpace(g); g != "" {
					acc.groups = append(acc.groups, g)
				}
			}
		}
		key := strings.ToLower(acc.name)
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: %s is listed twice", n, acc.name)
		}
		out[key] = acc
	}
	return out, sc.Err()
}

// fingerprint ties a session to the hash field it was opened with: a new
// password, or a * in front of it, signs the account out everywhere.
func fingerprint(hash []byte) string {
	sum := sha256.Sum256(hash)
	return hex.EncodeToString(sum[:8])
}

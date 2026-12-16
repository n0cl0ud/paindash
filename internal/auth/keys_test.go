package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestParseKeys(t *testing.T) {
	a, b := append(key(0xfb)[:31:31], 0xff), key(2) // a has + and / in base64
	for name, file := range map[string]string{
		"openssl":          base64.StdEncoding.EncodeToString(a) + "\n" + base64.StdEncoding.EncodeToString(b) + "\n",
		"url, no padding":  base64.RawURLEncoding.EncodeToString(a) + "\r\n" + base64.RawURLEncoding.EncodeToString(b),
		"hexadecimal":      hex.EncodeToString(a) + "\n" + strings.ToUpper(hex.EncodeToString(b)),
		"comments, spaces": "# since December\n  " + base64.StdEncoding.EncodeToString(a) + "  \n\n# before\n" + hex.EncodeToString(b) + "\n",
	} {
		if got, err := parseKeys([]byte(file)); err != nil || len(got) != 2 || !bytes.Equal(got[0], a) || !bytes.Equal(got[1], b) {
			t.Errorf("%s: %x %v", name, got, err)
		}
	}
	for name, file := range map[string]string{
		"empty": "", "only comments": "# nothing\n\n", "short": base64.StdEncoding.EncodeToString(a[:16]), "long": hex.EncodeToString(append(a, b...)),
		"a password": "correct horse battery staple", "one bad line": base64.StdEncoding.EncodeToString(a) + "\nsecret!",
	} {
		_, err := parseKeys([]byte(file))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "horse") {
			t.Errorf("%s: the error shows the key: %v", name, err)
		}
	}
}

// A new key on top of the file replaces the previous one without signing anyone
// out; taking the previous one away ends the sessions that it sealed.
func TestKeyRotation(t *testing.T) {
	line := func(b byte) string { return base64.StdEncoding.EncodeToString(key(b)) + "\n" }
	file := writeAccounts(t, line(1))
	users := writeAccounts(t, "alice:"+hash(t, "correct horse battery")+"\n")
	a, err := NewLocal(users, SessionConfig{KeyFile: file, PublicURL: site, Log: testLog})
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{time.Now()}
	a.now, a.keys.now = clk.now, clk.now
	visit := func() *browser {
		b := newBrowser(a.Middleware(echo), site)
		signIn(b, "alice", "correct horse battery", "/")
		if b.user(t) == nil {
			t.Fatal("not signed in")
		}
		return b
	}
	old := visit()
	edit(t, file, clk, line(2)+line(1))
	if old.user(t) == nil {
		t.Error("signed out by the rotation")
	}
	recent := visit()
	edit(t, file, clk, "not a key\n") // a mistake: the previous keys stay
	if old.user(t) == nil || recent.user(t) == nil {
		t.Error("signed out by an unreadable file")
	}
	edit(t, file, clk, line(2))
	if old.user(t) != nil {
		t.Error("a session of a key that was taken away still works")
	}
	if recent.user(t) == nil {
		t.Error("signed out with the current key")
	}

	if _, err := NewLocal(users, SessionConfig{KeyFile: file + ".missing", PublicURL: site, Log: testLog}); err == nil || !strings.Contains(err.Error(), "PAINDASH_SESSION_KEY_FILE") {
		t.Errorf("missing file: %v", err)
	}
}

// memory keeps revocations like the store does, and can fail.
type memory struct {
	ids map[string]time.Time
	err error
}

func (m *memory) RevokeSession(_ context.Context, id string, expires time.Time) error {
	if m.err == nil {
		m.ids[id] = expires
	}
	return m.err
}

func (m *memory) RevokedSessions(context.Context) (map[string]time.Time, error) { return m.ids, m.err }

// A session signed out stays so after a restart, and only that one.
func TestSignOutLasts(t *testing.T) {
	users := writeAccounts(t, "alice:"+hash(t, "correct horse battery")+"\n")
	db := &memory{ids: map[string]time.Time{}}
	clk := &clock{time.Now()}
	start := func() *Sessions {
		a, err := NewLocal(users, SessionConfig{Key: testKey(), Revocations: db, PublicURL: site, Log: testLog})
		if err != nil {
			t.Fatal(err)
		}
		a.now = clk.now
		return a
	}
	a := start()
	home, work := newBrowser(a.Middleware(echo), site), newBrowser(a.Middleware(echo), site)
	signIn(home, "alice", "correct horse battery", "/")
	signIn(work, "alice", "correct horse battery", "/")
	stolen := *home.cookies["__Host-paindash_session"]
	home.do(http.MethodPost, "/auth/logout", url.Values{})
	home.cookies["__Host-paindash_session"] = &stolen

	restarted := start().Middleware(echo)
	home.h, work.h = restarted, restarted
	if u := home.user(t); u != nil {
		t.Errorf("signed out, then in again after a restart: %+v", u)
	}
	if work.user(t) == nil {
		t.Error("the other session ended too")
	}
	if len(db.ids) != 1 {
		t.Errorf("%d sessions recorded", len(db.ids))
	}

	// A database that is down does not keep the session alive.
	db.err = errors.New("database unavailable")
	work.h = a.Middleware(echo)
	stolen = *work.cookies["__Host-paindash_session"]
	if res := work.do(http.MethodPost, "/auth/logout", url.Values{}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("sign-out without a database: %d", res.StatusCode)
	}
	work.cookies["__Host-paindash_session"] = &stolen
	if u := work.user(t); u != nil {
		t.Errorf("still signed in: %+v", u)
	}
	if _, err := NewLocal(users, SessionConfig{Key: testKey(), Revocations: db, PublicURL: site, Log: testLog}); err == nil {
		t.Error("started without knowing the sessions that ended")
	}

	// The list forgets the sessions that expired.
	clk.t = clk.t.Add(13 * time.Hour)
	if err := a.revoked.add(context.Background(), "x", clk.t.Add(time.Hour), clk.t); err == nil {
		t.Error("the failure is hidden")
	}
	if n := len(a.revoked.until); n != 1 {
		t.Errorf("%d sessions in memory", n)
	}
}

// How long a removal from the identity provider, or from a group, takes.
func TestSessionLifetime(t *testing.T) {
	users := writeAccounts(t, "alice:"+hash(t, "correct horse battery")+"\n")
	for want, ttl := range map[[2]time.Duration]time.Duration{
		{time.Hour, 12 * time.Hour}:          0,
		{30 * time.Minute, 30 * time.Minute}: 30 * time.Minute,
	} {
		sc := SessionConfig{Key: testKey(), PublicURL: site, TTL: ttl, Log: testLog}
		o, err := NewOIDC(context.Background(), OIDCConfig{Issuer: "http://127.0.0.1:1", ClientID: "paindash"}, sc)
		if err != nil {
			t.Fatal(err)
		}
		l, err := NewLocal(users, sc)
		if err != nil {
			t.Fatal(err)
		}
		if o.ttl != want[0] || l.ttl != want[1] {
			t.Errorf("TTL %s: oidc %s, local %s", ttl, o.ttl, l.ttl)
		}
	}
}

// What lasts longer than a request asks again whether the session is valid.
func TestStillSignedIn(t *testing.T) {
	if !StillSignedIn(context.Background()) {
		t.Error("without sessions, nothing ends")
	}
	a, clk, _ := localSite(t, "alice:"+hash(t, "correct horse battery")+"\n", Policy{})
	var ctx context.Context
	b := newBrowser(a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ctx = r.Context() })), site)
	signIn(b, "alice", "correct horse battery", "/")
	b.do(http.MethodGet, "/api/stream", nil)
	if !StillSignedIn(ctx) {
		t.Error("signed in")
	}
	clk.t = clk.t.Add(13 * time.Hour)
	if StillSignedIn(ctx) {
		t.Error("expired")
	}
	clk.t = clk.t.Add(-13 * time.Hour)
	b.do(http.MethodPost, "/auth/logout", url.Values{})
	if StillSignedIn(ctx) {
		t.Error("signed out")
	}
}

// A cookie of a version without session IDs could not be revoked.
func TestSessionWithoutID(t *testing.T) {
	a, _, _ := localSite(t, "alice:"+hash(t, "correct horse battery")+"\n", Policy{})
	acc, _ := a.local.account("alice")
	v, err := a.seal(session{Email: "alice", Check: fingerprint(acc.hash), Expires: time.Now().Add(time.Hour).Unix()}, a.sessionPurpose())
	if err != nil {
		t.Fatal(err)
	}
	b := newBrowser(a.Middleware(echo), site)
	b.cookies["__Host-paindash_session"] = &http.Cookie{Name: "__Host-paindash_session", Value: v}
	if u := b.user(t); u != nil {
		t.Errorf("%+v", u)
	}
}

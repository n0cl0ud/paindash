package auth

import (
	"context"
	"errors"
	"fmt"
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
)

// postFrom sends the sign-in form from an address, and returns the status and
// the page.
func postFrom(h http.Handler, addr, name, password string) (int, string) {
	req := newRequest(http.MethodPost, "/auth/login", url.Values{"email": {name}, "password": {password}, "rd": {"/"}}.Encode(),
		map[string]string{"Origin": site, "Sec-Fetch-Site": "same-origin"})
	req.RemoteAddr = addr + ":40000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// within fails the test when cond does not become true.
func within(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// slowSite is a site whose password comparisons are counted and wait for
// release.
func slowSite(t *testing.T, accounts string) (a *Sessions, compared *atomic.Int32, release func()) {
	t.Helper()
	a, _, _ = localSite(t, accounts, Policy{})
	a.local.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	compared, gate := new(atomic.Int32), make(chan struct{})
	a.local.compare = func(_, _ []byte) error {
		compared.Add(1)
		<-gate
		return errors.New("wrong")
	}
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	return a, compared, release
}

// Parallel guesses cannot all pass the check before the first one fails.
func TestConcurrentGuesses(t *testing.T) {
	a, compared, release := slowSite(t, "alice:"+hash(t, "correct horse battery")+"\n")
	h := a.Middleware(echo)
	const guesses = 50
	var unauthorized, refused atomic.Int32
	var wg sync.WaitGroup
	for i := range guesses {
		wg.Go(func() {
			switch code, _ := postFrom(h, "192.0.2.1", "alice", fmt.Sprint("guess ", i)); code {
			case http.StatusUnauthorized:
				unauthorized.Add(1)
			case http.StatusTooManyRequests:
				refused.Add(1)
			}
		})
	}
	within(t, "the guesses past the limit are refused while the first ones are compared", func() bool { return refused.Load() == guesses-clientFails })
	release()
	wg.Wait()
	if n := compared.Load(); n != clientFails || unauthorized.Load() != clientFails {
		t.Errorf("%d passwords compared, %d answered 401, want %d", n, unauthorized.Load(), clientFails)
	}
}

// The attempts waiting for their check are bounded, in total and per address.
func TestQueueFull(t *testing.T) {
	a, _, release := slowSite(t, "alice:"+hash(t, "correct horse battery")+"\n")
	h := a.Middleware(echo)
	pending := func() (n int) {
		a.local.limiter.mu.Lock()
		defer a.local.limiter.mu.Unlock()
		for _, x := range a.local.limiter.attempts {
			if x.pending {
				n++
			}
		}
		return n
	}
	var wg sync.WaitGroup
	fill := func(addr string) {
		before := pending()
		for i := range pendingClientMax {
			wg.Go(func() { postFrom(h, addr, fmt.Sprint(addr, " user ", i), "guess") })
		}
		within(t, "attempts of "+addr+" pending", func() bool { return pending() == before+pendingClientMax })
	}

	fill("192.0.2.1")
	if code, s := postFrom(h, "192.0.2.1", "one more", "guess"); code != http.StatusTooManyRequests || !strings.Contains(s, "Too many sign-ins at once") {
		t.Errorf("one address past its share: %d", code)
	}
	for i := 2; pending() < pendingMax; i++ { // another address still gets in, until the queue is full
		fill(fmt.Sprint("192.0.2.", i))
	}
	if code, s := postFrom(h, "198.51.100.1", "alice", "guess"); code != http.StatusTooManyRequests || !strings.Contains(s, "Too many sign-ins at once") {
		t.Errorf("full queue: %d", code)
	}
	release()
	wg.Wait()
	if n := pending(); n != 0 {
		t.Errorf("%d attempts still pending", n)
	}
	if code, _ := postFrom(h, "198.51.100.1", "alice", "guess"); code != http.StatusUnauthorized {
		t.Errorf("after the queue: %d", code)
	}
}

// An attempt whose browser goes away while it waits is neither compared nor
// counted.
func TestAbandonedAttempt(t *testing.T) {
	a, compared, release := slowSite(t, "alice:"+hash(t, "correct horse battery")+"\n")
	h := a.Middleware(echo)
	var wg sync.WaitGroup
	for i := range cap(a.local.sem) { // every comparison slot is taken
		wg.Go(func() { postFrom(h, fmt.Sprint("192.0.2.", i), "bob", "guess") })
	}
	within(t, "slots taken", func() bool { return int(compared.Load()) == cap(a.local.sem) })

	ctx, cancel := context.WithCancel(context.Background())
	done, waiting := make(chan error), make(chan struct{})
	a.local.sleep = func(context.Context, time.Duration) error { close(waiting); return nil } // past its delay
	at, refused := a.local.limiter.reserve(netip.MustParseAddr("198.51.100.1"), "alice", "")
	if refused != nil {
		t.Fatal(refused.msg)
	}
	go func() {
		_, _, _, err := a.local.check(ctx, at, "alice", "guess")
		done <- err
	}()
	<-waiting
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	a.local.limiter.dropped(at)
	release()
	wg.Wait()
	if int(compared.Load()) != cap(a.local.sem) {
		t.Error("the abandoned attempt was compared")
	}
	if slices.Contains(a.local.limiter.attempts, at) {
		t.Error("the abandoned attempt still counts")
	}
}

func TestLimiter(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	setup := func() (*limiter, *clock) {
		clk := &clock{time.Now()}
		l := newLimiter()
		l.now = clk.now
		return l, clk
	}
	fail := func(t *testing.T, l *limiter, client netip.Addr, name string) time.Duration {
		t.Helper()
		at, refused := l.reserve(client, name, "")
		if refused != nil {
			t.Fatalf("%s on %s refused: %s", client, name, refused.msg)
		}
		l.failed(at)
		return at.delay
	}

	t.Run("one address cannot lock an account for the others", func(t *testing.T) {
		l, clk := setup()
		for range clientFails {
			fail(t, l, a, "alice")
			clk.t = clk.t.Add(time.Second)
		}
		if _, refused := l.reserve(a, "ALICE", ""); refused == nil || refused.wait != attemptWindow-clientFails*time.Second {
			t.Errorf("not refused until the oldest failure is out of the window: %+v", refused)
		}
		fail(t, l, b, "alice")
		fail(t, l, a, "bob")
		clk.t = clk.t.Add(attemptWindow - clientFails*time.Second)
		fail(t, l, a, "alice")
	})

	t.Run("an account has a ceiling across addresses", func(t *testing.T) {
		l, _ := setup()
		addr := b
		for i := range accountFails {
			if i%clientFails == 0 {
				addr = addr.Next()
			}
			fail(t, l, addr, "alice")
		}
		if _, refused := l.reserve(a, "alice", ""); refused == nil {
			t.Error("no ceiling")
		}
		fail(t, l, a, "bob")
	})

	t.Run("a success only forgets the failures of its address", func(t *testing.T) {
		l, _ := setup()
		addr := b
		for i := range accountFails - clientFails {
			if i%clientFails == 0 {
				addr = addr.Next()
			}
			fail(t, l, addr, "alice")
		}
		for range clientFails - 1 {
			fail(t, l, a, "alice")
		}
		at, refused := l.reserve(a, "alice", "")
		if refused != nil {
			t.Fatal(refused.msg)
		}
		l.succeeded(at)
		if n := len(l.attempts); n != accountFails-clientFails {
			t.Errorf("%d failures left, want the %d of other addresses", n, accountFails-clientFails)
		}
	})

	t.Run("spraying slows its address down, then everyone", func(t *testing.T) {
		l, clk := setup()
		var last time.Duration
		for i := range 200 {
			d := fail(t, l, a, fmt.Sprint("user", i))
			if i < clientFree && d != 0 || d < last || d > delayMax {
				t.Fatalf("attempt %d delayed by %s after %s", i, d, last)
			}
			last = d
		}
		if last != delayMax {
			t.Errorf("delay after 200 attempts: %s", last)
		}
		// Alone, an address neither refuses nor delays the others.
		if d := fail(t, l, b, "alice"); d != 0 {
			t.Errorf("another address is delayed by %s", d)
		}
		for i := range 5 { // from several addresses, everyone waits a little
			addr := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
			for j := range clientFree {
				fail(t, l, addr, fmt.Sprint("victim", i, j))
			}
		}
		if d := fail(t, l, b, "bob"); d <= 0 || d > delayMax {
			t.Errorf("distributed spraying: delay %s", d)
		}
		clk.t = clk.t.Add(delayWindow)
		if d := fail(t, l, a, "carol"); d != 0 {
			t.Errorf("a minute later: delay %s", d)
		}
	})
}

func TestClientAddr(t *testing.T) {
	trusted, err := ParseProxies([]string{"10.42.0.0/16", "192.0.2.7", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		peer, forwarded, want string
	}{
		{"198.51.100.1:1234", "", "198.51.100.1"},
		{"198.51.100.1:1234", "203.0.113.9", "198.51.100.1"}, // not a proxy of ours: what it says is ignored
		{"10.42.0.3:1234", "203.0.113.9", "203.0.113.9"},
		{"10.42.0.3:1234", "203.0.113.66, 203.0.113.9", "203.0.113.9"}, // the left one was sent by the client
		{"10.42.0.3:1234", "203.0.113.66, 203.0.113.9, 192.0.2.7", "203.0.113.9"},
		{"10.42.0.3:1234", "10.42.1.1, 192.0.2.7", "10.42.1.1"}, // a client inside the cluster
		{"10.42.0.3:1234", "", "10.42.0.3"},
		{"10.42.0.3:1234", "203.0.113.9, garbage", "10.42.0.3"},
		{"10.42.0.3:1234", "203.0.113.9:5555", "203.0.113.9"},
		{"[::ffff:10.42.0.3]:1234", "203.0.113.9", "203.0.113.9"},
		{"[fd00::1]:1234", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"}, // an IPv6 client is its /64
		{"[fd00::1]:1234", "[2001:db8:1:2:3:4:5:6]:5555", "2001:db8:1:2::"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = tc.peer
		if tc.forwarded != "" {
			req.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		if got := clientAddr(req, trusted); got.String() != tc.want {
			t.Errorf("peer %s, forwarded for %q: %s, want %s", tc.peer, tc.forwarded, got, tc.want)
		}
	}
	// Several headers are one list.
	req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req.RemoteAddr = "10.42.0.3:1234"
	req.Header["X-Forwarded-For"] = []string{"203.0.113.66", "203.0.113.9"}
	if got := clientAddr(req, trusted).String(); got != "203.0.113.9" {
		t.Errorf("two headers: %s", got)
	}
	for _, bad := range []string{"10.42.0.0/33", "ingress", "1"} {
		if _, err := ParseProxies([]string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// Guessing from a few addresses locks an account, but not for the browser of its
// owner.
func TestKnownBrowser(t *testing.T) {
	a, clk, path := localSite(t, "alice:"+hash(t, "correct horse battery")+"\nbob:"+hash(t, "another passphrase")+"\n", Policy{})
	a.local.limiter.now = clk.now
	a.local.sleep = func(context.Context, time.Duration) error { return nil }
	h := a.Middleware(echo)
	known := newBrowser(h, site)
	if rec := signIn(known, "alice", "correct horse battery", "/"); rec.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d", rec.StatusCode)
	}
	cookie := known.cookies[a.cookieName(deviceCookie)]
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure || strings.Contains(cookie.Value, "alice") {
		t.Fatalf("%+v", cookie)
	}
	for i := range accountFails {
		postFrom(h, fmt.Sprint("198.51.100.", i/4), "alice", "guess")
	}
	if code, _ := postFrom(h, "203.0.113.9", "alice", "correct horse battery"); code != http.StatusTooManyRequests {
		t.Errorf("an unknown browser: %d", code)
	}
	if rec := signIn(known, "Alice", "correct horse battery", "/"); rec.StatusCode != http.StatusSeeOther {
		t.Errorf("the browser of alice: %d", rec.StatusCode)
	}
	// It is no password, has a limit of its own, and is for one account.
	for i := range clientFails {
		if rec := signIn(known, "alice", "guess", "/"); rec.StatusCode != http.StatusUnauthorized {
			t.Errorf("guess %d: %d", i, rec.StatusCode)
		}
	}
	if rec := signIn(known, "alice", "correct horse battery", "/"); rec.StatusCode != http.StatusTooManyRequests {
		t.Errorf("after %d guesses: %d", clientFails, rec.StatusCode)
	}
	for i := range accountFails {
		postFrom(h, fmt.Sprint("198.51.100.", 100+i/4), "bob", "guess")
	}
	if rec := signIn(known, "bob", "another passphrase", "/"); rec.StatusCode != http.StatusTooManyRequests {
		t.Errorf("bob, from the browser of alice: %d", rec.StatusCode)
	}
	// A new password: whoever knew the former one has no browser of alice.
	r := httptest.NewRequest(http.MethodPost, site+"/auth/login", nil)
	r.AddCookie(cookie)
	if a.device(r, "alice") == "" {
		t.Error("not known before")
	}
	now := clk.t
	if clk.t = now.Add(deviceTTL + time.Hour); a.device(r, "alice") != "" {
		t.Error("known for ever")
	}
	clk.t = now
	edit(t, path, clk, "alice:"+hash(t, "a new passphrase")+"\n")
	if a.device(r, "alice") != "" {
		t.Error("still known with a new password")
	}
}

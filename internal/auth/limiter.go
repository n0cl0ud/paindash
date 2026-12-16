package auth

import (
	"crypto/sha256"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Limits of the sign-in form.
const (
	attemptWindow = 15 * time.Minute
	clientFails   = 5  // failures on an account from one address, within attemptWindow
	accountFails  = 20 // same, from every address: locking someone else out takes several

	delayWindow = time.Minute
	clientFree  = 10 // attempts of an address within delayWindow before they get slower
	totalFree   = 30 // same, from every address
	delayStep   = 100 * time.Millisecond
	delayMax    = 3 * time.Second

	pendingMax       = 64 // attempts waiting for the check of their password
	pendingClientMax = 16 // same, from one address
)

// limiter slows password guessing. An attempt counts as a failure before its
// password is compared (reserve) and is forgotten when it succeeds, so that
// parallel attempts cannot all slip under a limit. Past clientFails or
// accountFails, an account is refused until the oldest failure is 15 minutes
// old, but not to a browser that already signed in to it (device): guessing from
// a few addresses must not keep its owner out. Nothing locks every account:
// guesses spread over accounts only get slower. Kept in memory: one replica.
type limiter struct {
	mu       sync.Mutex
	attempts []*attempt // of the last attemptWindow, oldest first
	now      func() time.Time
}

type attempt struct {
	client  netip.Addr
	device  string            // of a browser that signed in to the account before, "" for the others
	account [sha256.Size]byte // of the lowercase name: whoever tries chooses its length
	at      time.Time
	delay   time.Duration // to wait before the check
	pending bool          // not checked yet
}

// refusal is why an attempt is not checked, for the sign-in form.
type refusal struct {
	msg  string
	wait time.Duration
}

func newLimiter() *limiter { return &limiter{now: time.Now} }

// reserve counts an attempt of client on the account called name, to be ended
// by failed, succeeded or dropped, or refuses it. device is the one of a browser
// known for this account: it only answers for its own failures.
func (l *limiter) reserve(client netip.Addr, name, device string) (*attempt, *refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.attempts = slices.DeleteFunc(l.attempts, func(x *attempt) bool { return now.Sub(x.at) >= attemptWindow })

	a := &attempt{client: client, device: device, account: sha256.Sum256([]byte(strings.ToLower(name))), at: now, pending: true}
	var onAccount, fromClient, fromDevice []*attempt // on the account, from everywhere, from client and from device
	var pending, pendingClient int
	lately := map[netip.Addr]int{}
	for _, x := range l.attempts {
		if x.account == a.account {
			onAccount = append(onAccount, x)
			if x.client == client {
				fromClient = append(fromClient, x)
			}
			if device != "" && x.device == device {
				fromDevice = append(fromDevice, x)
			}
		}
		if x.pending {
			pending++
			if x.client == client {
				pendingClient++
			}
		}
		if now.Sub(x.at) < delayWindow {
			lately[x.client]++
		}
	}
	type limit struct {
		fails []*attempt
		max   int
	}
	limits := []limit{{fromClient, clientFails}, {onAccount, accountFails}}
	if device != "" {
		limits = []limit{{fromDevice, clientFails}}
	}
	for _, f := range limits {
		if len(f.fails) >= f.max {
			wait := f.fails[0].at.Add(attemptWindow).Sub(now)
			return nil, &refusal{fmt.Sprintf("Too many failed attempts. Try again in %d minute(s).", int(math.Ceil(wait.Minutes()))), wait}
		}
	}
	if pending >= pendingMax || pendingClient >= pendingClientMax {
		return nil, &refusal{"Too many sign-ins at once. Try again in a moment.", delayMax}
	}

	// An address adds clientFree at most to the total: alone, it slows nobody
	// else down.
	total := 0
	for _, n := range lately {
		total += min(n, clientFree)
	}
	excess := max(0, lately[client]-clientFree, total-totalFree)
	a.delay = min(time.Duration(excess)*delayStep, delayMax)
	l.attempts = append(l.attempts, a)
	return a, nil
}

// failed ends an attempt with a wrong password: it counts until it is
// attemptWindow old.
func (l *limiter) failed(a *attempt) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a.pending = false
}

// succeeded ends an attempt with the right password, and forgets the failures
// of its client on this account: typos. Those of other addresses still count.
func (l *limiter) succeeded(a *attempt) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts = slices.DeleteFunc(l.attempts, func(x *attempt) bool {
		return x == a || !x.pending && x.account == a.account && (x.client == a.client || a.device != "" && x.device == a.device)
	})
}

// dropped forgets an attempt whose password was never compared.
func (l *limiter) dropped(a *attempt) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts = slices.DeleteFunc(l.attempts, func(x *attempt) bool { return x == a })
}

// ParseProxies reads PAINDASH_TRUSTED_PROXIES: addresses and CIDRs.
func ParseProxies(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("%q: want an address or a CIDR, e.g. 10.42.0.0/16", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p)
	}
	return out, nil
}

// clientAddr is the address a request comes from: its peer's or, when that is
// a trusted proxy, the right-most one of X-Forwarded-For that is not (what is
// left of it is whatever the client sent). An IPv6 client is its /64, as it
// can use any address in it.
func clientAddr(r *http.Request, trusted []netip.Prefix) netip.Addr {
	peer, _ := parseAddr(r.RemoteAddr)
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && isTrusted(peer, trusted); i-- {
		hop, ok := parseAddr(strings.TrimSpace(hops[i]))
		if !ok {
			break
		}
		peer = hop
	}
	if peer.Is6() {
		if p, err := peer.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return peer
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a) })
}

// parseAddr reads an address, with or without a port.
func parseAddr(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return a.Unmap().WithZone(""), err == nil
}

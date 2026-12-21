package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// What a token gives is the protocol between a paindash and a scanner: with
// other values here, the ones of two versions no longer know each other, which
// is to say in the changelog. The key and what paindash says are the ones of
// HKDF-SHA-256 (RFC 5869) and of Ed25519 (RFC 8032), computed apart.
const (
	wantPublic = "b2366e3c850316ff034590bc7d44055c02252dc5c6997f4dd60b6288b20bca30"
	wantSaid   = "77e4339b0c13210c1306b9636dc9b41e9b3b6dad92046db6dbce5bf3e0f24472"
	wantSum    = "4f3111f81879aedf8cec4e41456594e72d21ce6028baadff04405381bda95304" // SHA-256 of the certificate
)

func TestLinkKeys(t *testing.T) {
	keys, err := derive(testToken)
	if err != nil {
		t.Fatal(err)
	}
	public := keys.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	sum := sha256.Sum256(keys.cert.Certificate[0])
	for what, tc := range map[string]struct{ got, want string }{
		"the key of the scanner":         {hex.EncodeToString(public), wantPublic},
		"what paindash says":             {keys.bearer, wantSaid},
		"the certificate of the scanner": {hex.EncodeToString(sum[:]), wantSum},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %s, want %s", what, tc.got, tc.want)
		}
	}
	// Made apart by paindash and by its scanner: the same, byte for byte.
	again, err := derive(testToken)
	if err != nil || !bytes.Equal(again.cert.Certificate[0], keys.cert.Certificate[0]) || again.bearer != keys.bearer {
		t.Errorf("the keys of the same token, made twice: %v", err)
	}
	// Of that token only, which is in none of them.
	for _, token := range []string{testToken + "0", testToken[1:], strings.ToUpper(testToken)} {
		other, err := derive(token)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(other.cert.Certificate[0], keys.cert.Certificate[0]) || other.bearer == keys.bearer || other.said(keys.bearer) {
			t.Errorf("%q has the keys of %q", token, testToken)
		}
	}
	if keys.bearer == hex.EncodeToString(keys.cert.PrivateKey.(ed25519.PrivateKey).Seed()) {
		t.Error("what paindash says is the key of the scanner")
	}
	for _, crossing := range [][]byte{keys.cert.Certificate[0], []byte(keys.bearer)} {
		if bytes.Contains(crossing, []byte(testToken)) {
			t.Error("the token crosses")
		}
	}
	// The certificate is one of a server, under the name that paindash asks
	// for, and signs nothing else. It does not expire: nothing would renew it.
	leaf := keys.cert.Leaf
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != linkName || leaf.VerifyHostname(linkName) != nil ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("the certificate: CA %v, names %q, usages %v and %v", leaf.IsCA, leaf.DNSNames, leaf.ExtKeyUsage, leaf.KeyUsage)
	}
	if !leaf.NotBefore.Before(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)) || leaf.NotAfter.Year() != 9999 {
		t.Errorf("the certificate is valid from %s to %s", leaf.NotBefore, leaf.NotAfter)
	}

	// Kept as long as the token is the same, and no longer.
	var l link
	token := testToken
	read := func() (string, error) { return token, nil }
	first, err := l.of(read)
	if err != nil {
		t.Fatal(err)
	}
	if same, err := l.of(read); err != nil || same != first {
		t.Errorf("the same token: other keys, %v", err)
	}
	token += "0"
	if next, err := l.of(read); err != nil || next == first || next.bearer == first.bearer {
		t.Errorf("another token: the same keys, %v", err)
	}
	token = ""
	if _, err := l.of(read); err == nil {
		t.Error("no token: keys")
	}
	if _, err := l.of(func() (string, error) { return testToken, errors.New("unreadable") }); err == nil {
		t.Error("a token that cannot be read: keys")
	}

	// paindash trusts that certificate and nothing else: neither the authorities
	// of the system nor the name of the URL.
	transport := keys.client.Transport.(*http.Transport)
	config := transport.TLSClientConfig
	if config.InsecureSkipVerify || config.RootCAs == nil || !config.RootCAs.Equal(pool(leaf)) || config.ServerName != linkName ||
		config.MinVersion != tls.VersionTLS13 || config.VerifyPeerCertificate != nil || config.VerifyConnection != nil || config.ClientSessionCache != nil {
		t.Errorf("the TLS of paindash: %+v", config)
	}
	// HTTP/1.1, whatever the scanner offers: a connection is a call.
	if transport.ForceAttemptHTTP2 || transport.TLSNextProto == nil || len(transport.TLSNextProto) != 0 || len(config.NextProtos) != 1 || config.NextProtos[0] != "http/1.1" {
		t.Errorf("the HTTP of paindash: HTTP/2 %v, %v, %q", transport.ForceAttemptHTTP2, transport.TLSNextProto, config.NextProtos)
	}
}

// Calls at the same time, while the token changes: each gets the keys of the
// token it read, and says what goes with the certificate it trusts.
func TestLinkTogether(t *testing.T) {
	tokens := []string{testToken, "another-token-0123456789abcdef-0123", strings.Repeat("c", 40)}
	var want []*linkKeys
	for _, token := range tokens {
		keys, err := derive(token)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, keys)
	}
	var l link
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range 50 {
				which := (i + n) % len(tokens)
				keys, err := l.of(fixed(tokens[which]))
				if err != nil {
					t.Error(err)
					return
				}
				trusted := keys.client.Transport.(*http.Transport).TLSClientConfig.RootCAs
				if keys.bearer != want[which].bearer || !keys.cert.Leaf.Equal(want[which].cert.Leaf) || !trusted.Equal(pool(want[which].cert.Leaf)) {
					t.Errorf("the keys of another token than the one that was read")
					return
				}
			}
		}()
	}
	wg.Wait()
}

// A scanner that can no longer read its token shows the key it had, so that
// the kubelet restarts nothing, scans for nobody, and says so once.
func TestLinkLast(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	token, broken := testToken, error(nil)
	read := func() (string, error) { mu.Lock(); defer mu.Unlock(); return token, broken }
	set := func(to string, err error) { mu.Lock(); defer mu.Unlock(); token, broken = to, err }
	var warned atomic.Int32
	fake := &fakeScanner{}
	server := &Server{Scanner: fake, Rules: "rules-1", Token: read, Warn: func(string, ...any) { warned.Add(1) }}
	server.loaded.Store(true)
	config := server.TLS()
	set("", errors.New("no such file")) // before anyone asked: it has the key of its start
	srv := linked(t, server.Handler(), config)
	shown := func() *x509.Certificate {
		t.Helper()
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0]
	}
	asked := func(bearer string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/db", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set(rulesHeader, "rules-1")
		resp, err := anyone.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	first, err := derive(testToken)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if !shown().Equal(first.cert.Leaf) {
			t.Fatal("without its token, the scanner shows another certificate than the one it had")
		}
	}
	if n := warned.Load(); n != 1 {
		t.Errorf("warned %d times", n)
	}
	// The paindash of the token it had is known, and not answered.
	r := &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
	if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "refuses the token") {
		t.Errorf("a scanner without its token: %v", err)
	}
	if status := asked(first.bearer); status != http.StatusUnauthorized || fake.calls.Load() != 0 {
		t.Errorf("a scanner without its token: %d, %d calls", status, fake.calls.Load())
	}
	// Another token in its place: its certificate, and nothing for the one before.
	const other = "another-token-0123456789abcdef-0123"
	set(other, nil)
	next, err := derive(other)
	if err != nil {
		t.Fatal(err)
	}
	if !shown().Equal(next.cert.Leaf) {
		t.Error("with another token, the scanner shows the certificate it had")
	}
	if status := asked(first.bearer); status != http.StatusUnauthorized || fake.calls.Load() != 0 {
		t.Errorf("what the paindash of the token before says: %d, %d calls", status, fake.calls.Load())
	}
	if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "does not hold the token") {
		t.Errorf("the paindash of the token before: %v", err)
	}
	r.Token = fixed(other)
	if _, err := r.SBOM(ctx, testRef); err != nil || fake.calls.Load() != 1 {
		t.Errorf("the paindash of the new token: %v, %d calls", err, fake.calls.Load())
	}
	// Said again when it happens again, not at each connection.
	set(other, errors.New("no such file"))
	for range 2 {
		if !shown().Equal(next.cert.Leaf) {
			t.Error("without its token again, the scanner shows another certificate than the one it had")
		}
	}
	if n := warned.Load(); n != 2 {
		t.Errorf("without its token again: warned %d times", n)
	}

	// A scanner that never read its token shows nothing: there is nobody to know it by.
	never := &Server{Scanner: fake, Rules: "rules-1", Token: func() (string, error) { return "", errors.New("no such file") }}
	blind := linked(t, never.Handler(), never.TLS())
	if conn, err := tls.Dial("tcp", blind.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}); err == nil {
		conn.Close()
		t.Error("a scanner that never had a token shows a certificate")
	}
}

func pool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

// signed is a certificate like the one of the scanner, with another key or
// written otherwise.
func signed(t *testing.T, key any, public any, serial int64, names ...string) tls.Certificate {
	t.Helper()
	like, err := derive(testToken)
	if err != nil {
		t.Fatal(err)
	}
	template := *like.cert.Leaf
	template.SerialNumber, template.SignatureAlgorithm, template.PublicKey = big.NewInt(serial), x509.UnknownSignatureAlgorithm, public
	if len(names) > 0 {
		template.DNSNames = names
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// paindash says nothing to who does not show the certificate of its token, and
// waits: it is not its scanner, or not yet.
func TestLinkRefuses(t *testing.T) {
	ctx := context.Background()
	keys, err := derive(testToken)
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	var heard atomic.Value // what was said to who answered
	witness := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		heard.Store(r.Header.Get("Authorization"))
		w.Header().Set(rulesHeader, "rules-1")
		_, _ = w.Write([]byte(`{"source":"` + r.Proto + `"}`))
	})
	theirs, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	own := keys.cert.PrivateKey.(ed25519.PrivateKey)
	var names []string // of what ends TLS for many sites: they are in the error of the library
	for i := range 90 {
		names = append(names, fmt.Sprintf("site-%02d.%s.example.com", i, strings.Repeat("a", 40)))
	}
	for name, config := range map[string]*tls.Config{
		"a proxy with its own certificate": {Certificates: []tls.Certificate{signed(t, theirs, &theirs.PublicKey, 3, names...)}},
		"another token":                    holding("another-token-0123456789abcdef-0123"),
		"the same name, another key":       {Certificates: []tls.Certificate{signed(t, theirs, &theirs.PublicKey, 1)}},
		// Its key, and a certificate written otherwise: another version of paindash.
		"its key, another certificate": {Certificates: []tls.Certificate{signed(t, own, own.Public(), 2)}},
		"TLS 1.2":                      {Certificates: []tls.Certificate{*keys.cert}, MaxVersion: tls.VersionTLS12},
	} {
		srv := linked(t, witness, config)
		r := &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
		_, errSBOM := r.SBOM(ctx, testRef)
		_, errMatch := r.Match(ctx, []byte(`{}`))
		_, errDB := r.UpdateDB(ctx)
		for _, err := range []error{errSBOM, errMatch, errDB} {
			if !errors.Is(err, ErrUnavailable) {
				t.Errorf("%s: %v", name, err)
			}
			// Another certificate: the error names the token, and says what was shown.
			if name != "TLS 1.2" && (!strings.Contains(err.Error(), "does not hold the token") || !strings.Contains(err.Error(), "(x509: ")) {
				t.Errorf("%s: %v", name, err)
			}
			// Of what answers there, a part: it chooses that text.
			if len(err.Error()) > 500 {
				t.Errorf("%s: an error of %d bytes", name, len(err.Error()))
			}
		}
		if n := asked.Load(); n != 0 {
			t.Errorf("%s: asked %d times, and said %q", name, n, heard.Load())
		}
		srv.Close()
	}
	// In clear, as a scanner listened until 0.7.1: nothing is said either.
	clear := httptest.NewServer(witness)
	defer clear.Close()
	for _, u := range []string{clear.URL, "https://" + clear.Listener.Addr().String()} {
		r := &Remote{URL: u, Token: fixed(testToken), Rules: "rules-1"}
		if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || asked.Load() != 0 {
			t.Errorf("%s: %v, asked %d times, and said %q", u, err, asked.Load(), heard.Load())
		}
	}

	// To its scanner, wherever it is: TLS 1.3 and HTTP/1.1, and not the token.
	var version, proto atomic.Value
	srv := linked(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		version.Store(r.TLS.Version)
		proto.Store(r.TLS.NegotiatedProtocol)
		witness(w, r)
	}), holding(testToken))
	r := &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
	sbom, err := r.SBOM(ctx, testRef)
	if err != nil || string(sbom) != `{"source":"HTTP/1.1"}` || version.Load() != uint16(tls.VersionTLS13) || proto.Load() != "http/1.1" {
		t.Errorf("its scanner: %s, %v, TLS %x, %q", sbom, err, version.Load(), proto.Load())
	}
	if said := heard.Load(); said != "Bearer "+keys.bearer || strings.Contains(said.(string), testToken) {
		t.Errorf("paindash said %q", said)
	}
	// The scanner shows the certificate of its token, to whoever asks.
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) != 1 || !state.PeerCertificates[0].Equal(keys.cert.Leaf) || state.Version != tls.VersionTLS13 {
		t.Errorf("the scanner shows %d certificates, TLS %x", len(state.PeerCertificates), state.Version)
	}
	// And keeps nothing of a connection for the next one.
	if config := holding(testToken); !config.SessionTicketsDisabled || config.MinVersion != tls.VersionTLS13 {
		t.Errorf("the TLS of the scanner: %+v", config)
	}
}

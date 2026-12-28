package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
)

// fakeRDS signs users in the way Amazon RDS does with IAM authentication: it
// asks for the password as it is, which is the token. It notes what it gets,
// and whether that came over TLS.
type fakeRDS struct {
	addr, ca string
	tls      *tls.Config // nil: it refuses TLS

	mu       sync.Mutex
	accepts  func(password string) bool
	overTLS  []string // passwords
	inClear  []string
	startups int // sign-ins started in clear
}

func newFakeRDS(t *testing.T, withTLS bool) *fakeRDS {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := &fakeRDS{addr: l.Addr().String(), accepts: func(string) bool { return true }}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake RDS"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s.ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(s.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if withTLS {
		s.tls = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *fakeRDS) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	b := pgproto3.NewBackend(conn, conn)
	msg, err := b.ReceiveStartupMessage()
	if err != nil {
		return
	}
	secure := false
	if _, ok := msg.(*pgproto3.SSLRequest); ok {
		if s.tls == nil {
			_, _ = conn.Write([]byte("N"))
		} else {
			_, _ = conn.Write([]byte("S"))
			tc := tls.Server(conn, s.tls)
			if tc.Handshake() != nil {
				return
			}
			conn, secure = tc, true
			b = pgproto3.NewBackend(conn, conn)
		}
		if msg, err = b.ReceiveStartupMessage(); err != nil {
			return
		}
	}
	if _, ok := msg.(*pgproto3.StartupMessage); !ok {
		return
	}
	if !secure {
		s.mu.Lock()
		s.startups++
		s.mu.Unlock()
	}
	b.Send(&pgproto3.AuthenticationCleartextPassword{})
	if b.Flush() != nil || b.SetAuthType(pgproto3.AuthTypeCleartextPassword) != nil {
		return
	}
	m, err := b.Receive()
	pw, ok := m.(*pgproto3.PasswordMessage)
	if err != nil || !ok {
		return
	}
	s.mu.Lock()
	if secure {
		s.overTLS = append(s.overTLS, pw.Password)
	} else {
		s.inClear = append(s.inClear, pw.Password)
	}
	accepted := s.accepts(pw.Password)
	s.mu.Unlock()
	if !accepted {
		b.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28000", Message: "PAM authentication failed for user"})
		_ = b.Flush()
		return
	}
	b.Send(&pgproto3.AuthenticationOk{})
	b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if b.Flush() != nil {
		return
	}
	for {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		m, err := b.Receive()
		if _, ok := m.(*pgproto3.Query); err != nil || !ok { // Terminate included
			return
		}
		b.Send(&pgproto3.EmptyQueryResponse{})
		b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if b.Flush() != nil {
			return
		}
	}
}

func (s *fakeRDS) seen() (overTLS, inClear []string, startups int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.overTLS), slices.Clone(s.inClear), s.startups
}

// url of the database, with the parameters given ("sslrootcert" alone stands
// for the certificate of the server).
func (s *fakeRDS) url(userinfo string, params ...string) string {
	q := url.Values{}
	for _, p := range params {
		k, v, _ := strings.Cut(p, "=")
		if p == "sslrootcert" {
			v = s.ca
		}
		q.Set(k, v)
	}
	return "postgres://" + userinfo + "@" + s.addr + "/paindash?" + q.Encode()
}

// warnings collects what Options.Warn is told.
type warnings struct {
	mu   sync.Mutex
	msgs []string
}

func (w *warnings) warn(msg string, _ ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.msgs = append(w.msgs, msg)
}

func (w *warnings) has(part string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.msgs, func(m string) bool { return strings.Contains(m, part) })
}

// Each new connection signs in with a token of its own, made for the host, the
// port and the user of the URL, and sent over a verified TLS connection.
func TestTokenPerConnection(t *testing.T) {
	ctx := context.Background()
	rds := newFakeRDS(t, true)
	var mu sync.Mutex
	var made []string
	var fail error
	token := func(_ context.Context, host string, port uint16, user string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if fail != nil {
			return "", fail
		}
		if net.JoinHostPort(host, fmt.Sprint(port)) != rds.addr || user != "paindash" {
			t.Errorf("token asked for %s:%d as %s", host, port, user)
		}
		made = append(made, fmt.Sprint("token-", len(made)+1))
		return made[len(made)-1], nil
	}
	var w warnings
	cfg, err := poolConfig(rds.url("paindash:left-over", "sslmode=verify-full", "sslrootcert"), Options{MaxConns: 3, Token: token, Warn: w.warn})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxConns != 3 || !w.has("is not used") || w.has("not verified") {
		t.Errorf("max %d, warnings %q", cfg.MaxConns, w.msgs)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// Two connections at once: two tokens.
	a, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(a.Ping(ctx), b.Ping(ctx)); err != nil {
		t.Fatal(err)
	}
	a.Release()
	b.Release()
	overTLS, inClear, startups := rds.seen()
	slices.Sort(overTLS)
	if !slices.Equal(overTLS, []string{"token-1", "token-2"}) || len(inClear)+startups != 0 {
		t.Errorf("over TLS %q, in clear %q, %d sign-ins started in clear", overTLS, inClear, startups)
	}
	if err := pool.Ping(ctx); err != nil || len(made) != 2 {
		t.Errorf("an open connection asks for no token: %d made, %v", len(made), err)
	}

	// Tokens expire: a connection made later never reuses one.
	rds.mu.Lock()
	rds.accepts = func(pw string) bool { return pw == "token-3" }
	rds.mu.Unlock()
	pool.Reset()
	if err := pool.Ping(ctx); err != nil {
		t.Errorf("after the first tokens expired: %v", err)
	}

	// No token, no connection, and the reason is said.
	mu.Lock()
	fail = errors.New("no role for this pod")
	mu.Unlock()
	pool.Reset()
	if err := pool.Ping(ctx); err == nil || !strings.Contains(err.Error(), "database token: no role for this pod") {
		t.Errorf("without a token: %v", err)
	}
	if overTLS, _, _ := rds.seen(); len(overTLS) != 3 {
		t.Errorf("the left-over password of the URL was sent: %q", overTLS)
	}
}

// With a password too, a connection that somebody else could answer is told.
func TestPasswordWarnings(t *testing.T) {
	ca := newFakeRDS(t, true).ca
	for dsn, want := range map[string]string{
		"postgres://u:p@db.example/x?sslmode=verify-full":                                  "",
		"postgres://u:p@db.example/x?sslmode=verify-ca":                                    "", // with the CAs of the system, pgx checks the name too
		"postgres://u:p@db.example/x?sslmode=verify-ca&sslrootcert=" + url.QueryEscape(ca): nameUnchecked,
		"postgres://u:p@db.example/x?sslmode=require":                                      unverified,
		"postgres://u:p@db.example/x":                                                      unverified, // prefer: TLS first
		"postgres://u:p@db.example/x?sslmode=disable":                                      "in clear",
		"postgres://u:p@db.example/x?sslmode=allow":                                        "in clear",
		"postgres://u:p@localhost/x?sslmode=disable":                                       "",
		"postgres://u:p@127.0.0.1/x":                                                       "",
		"postgres://u:p@/x?host=/var/run/postgresql":                                       "",
		"postgres://u:p@localhost,db.example/x?sslmode=disable":                            "in clear",
		"postgres://u:p@a.example,b.example/x?sslmode=verify-full":                         "",
		"host=db.example user=u password=p dbname=x sslmode=require port=5432":             unverified,
	} {
		var w warnings
		if _, err := poolConfig(dsn, Options{Warn: w.warn}); err != nil {
			t.Errorf("%s: %v", dsn, err)
		}
		if want == "" && len(w.msgs) != 0 || want != "" && (len(w.msgs) != 1 || !w.has(want) || !w.has("verify-full")) {
			t.Errorf("%s: %q", dsn, w.msgs)
		}
	}
	if _, err := poolConfig("postgres://u:p@db.example/x", Options{}); err != nil {
		t.Errorf("without Warn: %v", err)
	}
}

// A token is never sent in clear, nor to another host, whatever the URL says.
// What the warnings about TLS say.
const (
	unverified    = "certificate of the database is not verified"
	nameUnchecked = "name of the database is not checked"
)

func TestTokensOnlyOverTLS(t *testing.T) {
	ctx := context.Background()
	token := func(context.Context, string, uint16, string) (string, error) { return "the-token", nil }
	rds := newFakeRDS(t, true)
	for name, tc := range map[string]struct {
		params  []string
		refused string // part of the error
		warned  string // part of the warning
	}{
		"verified, and the name too":      {[]string{"sslmode=verify-full", "sslrootcert"}, "", ""},
		"verified, but not the name":      {[]string{"sslmode=verify-ca", "sslrootcert"}, "", nameUnchecked},
		"require with a CA: not the name": {[]string{"sslmode=require", "sslrootcert"}, "", nameUnchecked},
		"require":                         {[]string{"sslmode=require"}, "", unverified},
		"prefer, the default of libpq":    {nil, "", unverified},
		"prefer with a CA: no check":      {[]string{"sslrootcert"}, "", unverified},
		"allow starts in clear":           {[]string{"sslmode=allow"}, "never sent in clear", ""},
		"disable":                         {[]string{"sslmode=disable"}, "never sent in clear", ""},
	} {
		var w warnings
		cfg, err := poolConfig(rds.url("paindash", tc.params...), Options{Token: token, Warn: w.warn})
		if tc.refused != "" {
			if err == nil || !strings.Contains(err.Error(), tc.refused) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		about := len(w.msgs) == 0
		if tc.warned != "" {
			about = len(w.msgs) == 1 && w.has(tc.warned)
		}
		if c := cfg.ConnConfig; c.TLSConfig == nil || len(c.Fallbacks) != 0 || !about {
			t.Errorf("%s: TLS %v, %d fallbacks, warnings %q", name, c.TLSConfig != nil, len(c.Fallbacks), w.msgs)
		}
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := pool.Ping(ctx); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		pool.Close()
	}
	if overTLS, inClear, startups := rds.seen(); len(overTLS) != 6 || len(inClear)+startups != 0 {
		t.Errorf("%d over TLS, in clear %q, %d sign-ins started in clear", len(overTLS), inClear, startups)
	}
	if _, err := poolConfig("postgres://paindash@a.example.com,b.example.com/paindash?sslmode=verify-full", Options{Token: token}); err == nil || !strings.Contains(err.Error(), "one host") {
		t.Errorf("two hosts: %v", err)
	}
	if _, err := poolConfig("postgres://paindash@a.example.com/paindash?sslmode=verify-full", Options{Token: token}); err != nil {
		t.Errorf("without Warn: %v", err)
	}

	// A server that refuses TLS, or whoever answers in its place: with a
	// password, libpq's default goes on in clear. With tokens, nothing is sent.
	clear := newFakeRDS(t, false)
	ping := func(o Options) error {
		t.Helper()
		cfg, err := poolConfig(clear.url("paindash:a-password"), o)
		if err != nil {
			t.Fatal(err)
		}
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		return pool.Ping(ctx)
	}
	if err := ping(Options{Token: token}); err == nil {
		t.Error("signed in without TLS")
	}
	if overTLS, inClear, startups := clear.seen(); len(overTLS)+len(inClear)+startups != 0 {
		t.Errorf("sent in clear: %q, %d sign-ins started", inClear, startups)
	}
	if err := ping(Options{}); err != nil {
		t.Errorf("with a password: %v", err)
	}
	if _, inClear, _ := clear.seen(); !slices.Equal(inClear, []string{"a-password"}) {
		t.Errorf("the test would not see a password in clear: %q", inClear)
	}
}

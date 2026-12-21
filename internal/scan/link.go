package scan

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// The link between paindash and its scanner is TLS 1.3, with a certificate
// that both derive from the token they share: the scanner serves with it, and
// paindash trusts no other one. The token itself never crosses, nor anything
// that can be said again: what paindash says next, to be known in turn, is
// derived too, and only goes to who showed the key of that certificate. There
// is nothing to issue, to renew or to hand out but the token.
//
// These are the protocol: with other ones, or another certificate for the same
// token, a paindash and a scanner no longer know each other.
const (
	linkSalt   = "paindash scanner link v1"
	linkKey    = "the key of the scanner"
	linkBearer = "what paindash says"
	// linkName is the name in the certificate, and the one that paindash asks
	// for, wherever the scanner is: its key says who it is, not its address.
	linkName = "scanner.paindash.internal"
)

// linkKeys are what a token gives, to both.
type linkKeys struct {
	cert   *tls.Certificate // what the scanner shows
	bearer string           // what paindash says, once it knows who answers
	client *http.Client     // paindash asks who shows that certificate, and nobody else
}

// link keeps the keys of the token as it was last read.
type link struct {
	mu   sync.Mutex
	sum  [sha256.Size]byte // of the token that the keys come from
	keys *linkKeys
}

// of reads the token, once: what is checked and what is said in a call come
// from the same one, when the Secret that holds it changes meanwhile.
func (l *link) of(token Token) (*linkKeys, error) {
	t, err := token()
	if err != nil {
		return nil, err
	}
	if t == "" {
		return nil, errors.New("there is none")
	}
	sum := sha256.Sum256([]byte(t))
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys == nil || l.sum != sum {
		keys, err := derive(t)
		if err != nil {
			return nil, err
		}
		l.sum, l.keys = sum, keys
	}
	return l.keys, nil
}

// derive makes the keys of a token: always the same ones, byte for byte, as
// two processes make them apart.
func derive(token string) (*linkKeys, error) {
	seed, err := hkdf.Key(sha256.New, []byte(token), []byte(linkSalt), linkKey, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	said, err := hkdf.Key(sha256.New, []byte(token), []byte(linkSalt), linkBearer, sha256.Size)
	if err != nil {
		return nil, err
	}
	key := ed25519.NewKeyFromSeed(seed)
	// Signed by its own key, as there is no authority: valid as long as the
	// token is, which is what a rotation changes.
	self := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "paindash scanner"},
		DNSNames:              []string{linkName},
		NotBefore:             time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, self, self, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &linkKeys{
		cert:   &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
		bearer: hex.EncodeToString(said),
		client: linkClient(leaf),
	}, nil
}

// linkClient asks the scanner that shows cert, and nothing else. It trusts that
// certificate only, under its own name: neither the authorities of the system
// nor the name in the URL say who a scanner is. It follows no redirection: a
// scanner that an image took over would send paindash to what paindash can
// reach, and bring the answer back as an SBOM. It has no proxy: the one of the
// environment is for the registries. And it makes a connection for each call:
// one kept from the call before fails the same way whether the scanner
// restarted meanwhile or went away during the scan, which is not the same.
func linkClient(cert *x509.Certificate) *http.Client {
	only := x509.NewCertPool()
	only.AddCert(cert)
	direct := http.DefaultTransport.(*http.Transport).Clone()
	direct.Proxy = nil
	direct.DisableKeepAlives = true
	direct.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: only, ServerName: linkName, NextProtos: []string{"http/1.1"}}
	// HTTP/1.1: a connection is a call, and ends as the scan does.
	direct.ForceAttemptHTTP2 = false
	direct.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	return &http.Client{Transport: direct, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// server is the TLS of the scanner that holds token, read at each connection:
// the Secret that holds it changes without a restart. While the token cannot
// be read, the scanner shows the key it had: the kubelet, which checks none,
// still gets its answers and restarts nothing, and nobody is answered anything
// else (see Server.Handler). It says so once, with warn: its paindash only
// knows why when it reads the same file.
func (l *link) server(token Token, warn func(msg string, args ...any)) *tls.Config {
	var unreadable atomic.Bool
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		// Each connection shows the key of the token as it is now.
		SessionTicketsDisabled: true,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			keys, err := l.of(token)
			if was := unreadable.Swap(err != nil); err != nil && !was && warn != nil {
				warn("the token of the scanner cannot be read: it scans for nobody until it is", "err", err)
			}
			if err != nil {
				if keys = l.last(); keys == nil {
					return nil, fmt.Errorf("the token of the scanner: %w", err)
				}
			}
			return keys.cert, nil
		},
	}
}

// last gives the keys of the token as it was last read, if it ever was.
func (l *link) last() *linkKeys {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.keys
}

// said tells whether got is what the paindash of these keys says.
func (k *linkKeys) said(got string) bool {
	sum, want := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(k.bearer))
	return subtle.ConstantTimeCompare(sum[:], want[:]) == 1
}

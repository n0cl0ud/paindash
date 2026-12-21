package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Between paindash and its scanner.
const (
	rulesHeader = "Paindash-Rules"
	// notReadyHeader is on the 503 of a scanner without a vulnerability DB yet:
	// a 503 without it says something else, which may be about the image.
	notReadyHeader  = "Paindash-Not-Ready"
	maxRef          = 4 << 10
	maxScannerError = 1 << 10 // syft and grype: the end of what they print, where the cause is
	maxDescription  = 32 << 10
)

// maxAnswer is as much as the scanners may print, and no more. A variable for
// the tests.
var maxAnswer int64 = maxOutput

// ErrUnavailable is the error of a scanner that could not be asked: away,
// starting, or not set as its paindash is. It says nothing of the image.
var ErrUnavailable = errors.New("the scanner is not available")

// unavailable is an error that is ErrUnavailable too, with its own text.
type unavailable struct{ error }

func (u unavailable) Unwrap() error        { return u.error }
func (u unavailable) Is(target error) bool { return target == ErrUnavailable }

// Remote is a Scanner in another process, `paindash scanner`: the images are
// pulled and parsed there, away from the database and the secrets of paindash.
// Server is its other end.
type Remote struct {
	URL   string // of the scanner: https://paindash-scanner:8443
	Token Token  // what it shares with its callers, and never crosses: see link
	// Rules are the matching rules of paindash. A scanner with other ones is
	// another version of it, or has other settings: its matches would be
	// recorded as made with these.
	Rules string

	link link
}

// Token gives the token that paindash and its scanner share: where no
// NetworkPolicy is enforced, it is all that stands between a caller and the
// credentials of the registries. It is asked for at each call, so that the
// Secret that holds it changes without a restart of either. Who reads it can
// ask the scanner, and answer in its place.
type Token func() (string, error)

// TokenFile reads the token from a file, such as a mounted Secret.
func TokenFile(path string) Token {
	return func() (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		token := strings.TrimSpace(string(b))
		if len(token) < 32 {
			return "", errors.New("a token has 32 random characters at least")
		}
		return token, nil
	}
}

func (r *Remote) SBOM(ctx context.Context, ref string) ([]byte, error) {
	return r.post(ctx, "/sbom", "text/plain", []byte(ref))
}

func (r *Remote) Match(ctx context.Context, sbom []byte) (Result, error) {
	out, err := r.post(ctx, "/match", "application/json", sbom)
	if err != nil {
		return Result{}, err
	}
	var res Result
	if err := json.Unmarshal(out, &res); err != nil {
		return Result{}, fmt.Errorf("scanner: %w", err)
	}
	return fromScanner(res)
}

// fromScanner keeps of an answer what grype can say. An image that takes the
// scanner over makes it answer anything: the severity goes in prompts as it
// is, and what is known of a vulnerability is shared by every image that has
// it, KEV and EPSS included, which never come from a scan.
func fromScanner(res Result) (Result, error) {
	for i := range res.Matches {
		m := &res.Matches[i]
		v := &m.Vuln
		if !model.ValidVulnID(v.ID) {
			return Result{}, fmt.Errorf("the scanner found %q, which is not the name of a vulnerability", truncate(v.ID, 40))
		}
		v.Aliases = slices.DeleteFunc(v.Aliases, func(id string) bool { return !model.ValidVulnID(id) })
		v.Severity = model.ParseSeverity(string(v.Severity))
		v.KEV, v.KEVAddedAt, v.EPSS, v.EPSSPercentile = nil, nil, nil, nil
		if v.CVSS == nil || !(*v.CVSS >= 0 && *v.CVSS <= 10) || !slices.Contains(model.Scorers, v.CVSSSource) || len(v.CVSSScorer) > 64 {
			v.CVSS, v.CVSSSource, v.CVSSScorer = nil, "", ""
		}
		if u, err := url.Parse(v.URL); err != nil || u.Scheme != "http" && u.Scheme != "https" {
			v.URL = ""
		}
		if len(v.Description) > maxDescription {
			v.Description = strings.ToValidUTF8(v.Description[:maxDescription], "") + "…"
		}
		if !slices.Contains([]string{model.Fixed, model.NotFixed, model.WontFix}, m.FixState) {
			m.FixState = model.FixUnknown
		}
		if !slices.Contains([]string{model.SourceOS, model.SourceBuildInfo, model.SourceManifest, model.SourceHeuristic}, m.Source) {
			m.Source = model.SourceUnknown
		}
		m.NotLinked = m.NotLinked && m.Pkg.Type == goModule // only a Go binary tells what it links
		m.Symbols = boundedSymbols(m.Symbols)
	}
	return res, nil
}

// The functions of a match are shown, and said to other scanners in the
// OpenVEX export: at most these, each a name on one line. The advisories with
// the most functions name a few hundred of them.
const (
	maxSymbols = 2048
	maxSymbol  = 512
)

func boundedSymbols(symbols []string) []string {
	name := func(s string) bool {
		return s != "" && len(s) <= maxSymbol && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
	}
	if len(symbols) <= maxSymbols && !slices.ContainsFunc(symbols, func(s string) bool { return !name(s) }) {
		return symbols
	}
	kept := make([]string, 0, min(len(symbols), maxSymbols))
	for _, s := range symbols {
		if name(s) && len(kept) < maxSymbols {
			kept = append(kept, s)
		}
	}
	return kept
}

func (r *Remote) UpdateDB(ctx context.Context) (time.Time, error) {
	out, err := r.post(ctx, "/db", "", nil)
	if err != nil {
		return time.Time{}, err
	}
	var db struct{ Built time.Time }
	if err := json.Unmarshal(out, &db); err != nil {
		return time.Time{}, fmt.Errorf("scanner: %w", err)
	}
	return db.Built, nil
}

// remoteTimeout is longer than what the scanner gives syft and grype: for a
// scanner that no longer answers. A variable for the tests.
var remoteTimeout = 20 * time.Minute

// post returns what the scanner answers, or its error as it would be without
// the network in between. A scanner that was not reached, that does not show
// the key of the token, or that says itself that it does not work for this
// paindash yet, is ErrUnavailable. One that goes away during a scan is not, as
// the image may be why.
func (r *Remote) post(ctx context.Context, path, contentType string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	var reached atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { reached.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(r.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("scanner: %w", err)
	}
	if req.URL.Scheme != "https" {
		return nil, unavailable{errors.New("PAINDASH_SCANNER_URL: a scanner is asked over https, and what paindash says to it never crosses in clear")}
	}
	keys, err := r.link.of(r.Token)
	if err != nil {
		return nil, unavailable{fmt.Errorf("the token of the scanner, PAINDASH_SCANNER_TOKEN_FILE: %w", err)}
	}
	req.Header.Set("Authorization", "Bearer "+keys.bearer)
	req.Header.Set(rulesHeader, r.Rules)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := keys.client.Do(req)
	if err != nil {
		// Nothing was said to it: the connection is made once the key is checked.
		if other := new(tls.CertificateVerificationError); errors.As(err, &other) {
			return nil, unavailable{fmt.Errorf("the scanner does not hold the token of paindash, or something ends TLS in front of it: both need the same PAINDASH_SCANNER_TOKEN_FILE (%s)", truncate(other.Err.Error(), 200))} // what answers there chooses that text
		}
		if err = fmt.Errorf("scanner: %w", err); !reached.Load() {
			return nil, unavailable{err}
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		switch text := strings.TrimSpace(string(msg)); {
		case resp.StatusCode == http.StatusUnauthorized:
			return nil, unavailable{errors.New("the scanner refuses the token of paindash: both need the same PAINDASH_SCANNER_TOKEN_FILE")}
		case resp.StatusCode == http.StatusConflict:
			return nil, unavailable{r.otherRules(resp)}
		case resp.StatusCode == http.StatusInternalServerError && text != "":
			return nil, errors.New(tail(text, maxScannerError)) // of syft or grype, as when they run here
		case resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get(notReadyHeader) != "":
			return nil, unavailable{fmt.Errorf("scanner: %s: %s", resp.Status, truncate(text, 200))} // starting
		default:
			return nil, fmt.Errorf("scanner: %s: %s", resp.Status, truncate(text, 200))
		}
	}
	if resp.Header.Get(rulesHeader) != r.Rules {
		return nil, unavailable{r.otherRules(resp)}
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("scanner: %w", err)
	}
	if int64(len(out)) > maxAnswer {
		return nil, errTooLarge
	}
	return out, nil
}

func (r *Remote) otherRules(resp *http.Response) error {
	return fmt.Errorf("the scanner has other matching rules (%s, not %s): another version of paindash, or other PAINDASH_UPSTREAM_PACKAGES",
		truncate(resp.Header.Get(rulesHeader), 40), r.Rules)
}

// Server is `paindash scanner`: a Scanner for whoever holds Token, the paindash
// it works for.
type Server struct {
	Scanner Scanner
	// Rules are its matching rules: the ones of its caller too, or it does
	// nothing, before an SBOM that takes minutes to make and whose matches would
	// be refused.
	Rules string
	Token Token
	// Registries are the only ones it pulls from, when there are some (see
	// Allowed): a reference to pull is a way to use the credentials of the
	// registries, which go nowhere else, whoever asks.
	Registries []string
	// Warn, when there is one, is told that the token can no longer be read.
	Warn func(msg string, args ...any)

	link     link
	updating sync.Mutex  // one update of the vulnerability DB at a time
	loaded   atomic.Bool // there is one: without it, every match fails
}

// Load gets the vulnerability DB that a scanner needs before it scans, as long
// as it takes: one that starts alone has maybe none, and its paindash only asks
// for an update from time to time.
func (s *Server) Load(ctx context.Context, warn func(msg string, args ...any)) {
	for {
		_, err := s.updateDB(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}
		warn("vulnerability DB not ready, scans refused", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(loadEvery):
		}
	}
}

// loadEvery is how long Load waits before it tries again. A variable for the
// tests.
var loadEvery = 30 * time.Second

func (s *Server) updateDB(ctx context.Context) (time.Time, error) {
	s.updating.Lock()
	defer s.updating.Unlock()
	built, err := s.Scanner.UpdateDB(ctx)
	if err == nil {
		s.loaded.Store(true)
	}
	return built, err
}

// TLS is how a Server listens: with the key of its token, for the paindash
// that holds it too. Its Handler scans for nobody otherwise.
func (s *Server) TLS() *tls.Config {
	_, _ = s.link.of(s.Token) // the key it shows from then on, should the token no longer be read
	return s.link.server(s.Token, s.Warn)
}

func (s *Server) Handler() http.Handler {
	authorized := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			keys, err := s.link.of(s.Token)
			got, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			// In clear, what paindash says could be said again by who listened.
			if err != nil || r.TLS == nil || !bearer || !keys.said(got) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set(rulesHeader, s.Rules)
			if r.Header.Get(rulesHeader) != s.Rules {
				http.Error(w, "other matching rules", http.StatusConflict)
				return
			}
			next(w, r)
		}
	}
	// Before an SBOM too: it takes minutes to make, for a match that would fail.
	withDB := func(next http.HandlerFunc) http.HandlerFunc {
		return authorized(func(w http.ResponseWriter, r *http.Request) {
			if !s.loaded.Load() {
				w.Header().Set(notReadyHeader, "1")
				http.Error(w, dbNotReady, http.StatusServiceUnavailable)
				return
			}
			next(w, r)
		})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.loaded.Load() {
			http.Error(w, dbNotReady, http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("POST /sbom", withDB(func(w http.ResponseWriter, r *http.Request) {
		b, ok := body(w, r, maxRef)
		if !ok {
			return
		}
		ref := string(b)
		if _, ok := Digest(ref); !ok {
			http.Error(w, "not an image reference with its digest", http.StatusBadRequest)
			return
		}
		if !Allowed(s.Registries, ref) {
			http.Error(w, "not a registry that the scanner pulls from: its PAINDASH_REGISTRY_ALLOW", http.StatusForbidden)
			return
		}
		sbom, err := s.Scanner.SBOM(r.Context(), ref)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(sbom)
	}))
	mux.HandleFunc("POST /match", withDB(func(w http.ResponseWriter, r *http.Request) {
		sbom, ok := body(w, r, maxOutput)
		if !ok {
			return
		}
		res, err := s.Scanner.Match(r.Context(), sbom)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		answer(w, res)
	}))
	mux.HandleFunc("POST /db", authorized(func(w http.ResponseWriter, r *http.Request) {
		built, err := s.updateDB(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		answer(w, struct{ Built time.Time }{built})
	}))
	return mux
}

const dbNotReady = "the vulnerability DB of the scanner is not ready"

// body reads a request of max bytes at most, or answers why not.
func body(w http.ResponseWriter, r *http.Request, max int64) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		http.Error(w, errTooLarge.Error(), http.StatusRequestEntityTooLarge)
	case err != nil:
		http.Error(w, "unreadable request", http.StatusBadRequest)
	case len(bytes.TrimSpace(b)) == 0:
		http.Error(w, "empty request", http.StatusBadRequest)
	default:
		return b, true
	}
	return nil, false
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

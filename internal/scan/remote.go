package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Between paindash and its scanner.
const (
	rulesHeader     = "Paindash-Rules"
	maxRef          = 4 << 10
	maxScannerError = 1 << 10 // syft and grype: the end of what they print, where the cause is
)

// maxAnswer is as much as the scanners may print, and no more. A variable for
// the tests.
var maxAnswer int64 = maxOutput

// Remote is a Scanner in another process, `paindash scanner`: the images are
// pulled and parsed there, away from the database and the secrets of paindash.
// Handler is its other end.
type Remote struct {
	URL   string // of the scanner: http://paindash-scanner:8081
	Token string // what it expects from its callers
	// Rules are the matching rules of paindash. A scanner with other ones is
	// another version of it, or has other settings: its matches would be
	// recorded as made with these.
	Rules  string
	Client *http.Client // nil: http.DefaultClient
}

func (r *Remote) SBOM(ctx context.Context, ref string) ([]byte, error) {
	return r.post(ctx, "/sbom", "text/plain", []byte(ref), nil)
}

func (r *Remote) Match(ctx context.Context, sbom []byte) (Result, error) {
	var rules string
	out, err := r.post(ctx, "/match", "application/json", sbom, &rules)
	if err != nil {
		return Result{}, err
	}
	if rules != r.Rules {
		return Result{}, fmt.Errorf("the scanner has other matching rules (%s, not %s): another version of paindash, or other PAINDASH_UPSTREAM_PACKAGES", truncate(rules, 40), r.Rules)
	}
	var res Result
	if err := json.Unmarshal(out, &res); err != nil {
		return Result{}, fmt.Errorf("scanner: %w", err)
	}
	return res, nil
}

func (r *Remote) UpdateDB(ctx context.Context) (time.Time, error) {
	out, err := r.post(ctx, "/db", "", nil, nil)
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
// the network in between. rules receives its matching rules.
func (r *Remote) post(ctx context.Context, path, contentType string, body []byte, rules *string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(r.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("scanner: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+r.Token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	client := r.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("scanner: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		switch text := strings.TrimSpace(string(msg)); {
		case resp.StatusCode == http.StatusUnauthorized:
			return nil, errors.New("the scanner refuses the token of paindash: both need the same PAINDASH_SCANNER_TOKEN_FILE")
		case resp.StatusCode == http.StatusInternalServerError && text != "":
			return nil, errors.New(tail(text, maxScannerError)) // of syft or grype, as when they run here
		default:
			return nil, fmt.Errorf("scanner: %s: %s", resp.Status, truncate(text, 200))
		}
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("scanner: %w", err)
	}
	if int64(len(out)) > maxAnswer {
		return nil, errTooLarge
	}
	if rules != nil {
		*rules = resp.Header.Get(rulesHeader)
	}
	return out, nil
}

// Handler serves a Scanner to whoever holds token, the paindash it works for:
// a reference to pull is a way to use the credentials of the registries.
// rules are its matching rules, given with each answer.
func Handler(s Scanner, rules, token string) http.Handler {
	want := sha256.Sum256([]byte(token))
	authorized := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			got, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			sum := sha256.Sum256([]byte(got))
			if token == "" || !bearer || subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set(rulesHeader, rules)
			next(w, r)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	mux.HandleFunc("POST /sbom", authorized(func(w http.ResponseWriter, r *http.Request) {
		ref, ok := body(w, r, maxRef)
		if !ok {
			return
		}
		sbom, err := s.SBOM(r.Context(), string(ref))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(sbom)
	}))
	mux.HandleFunc("POST /match", authorized(func(w http.ResponseWriter, r *http.Request) {
		sbom, ok := body(w, r, maxOutput)
		if !ok {
			return
		}
		res, err := s.Match(r.Context(), sbom)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		answer(w, res)
	}))
	mux.HandleFunc("POST /db", authorized(func(w http.ResponseWriter, r *http.Request) {
		built, err := s.UpdateDB(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		answer(w, struct{ Built time.Time }{built})
	}))
	return mux
}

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

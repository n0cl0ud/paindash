package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// fakeScanner is the Scanner behind a Handler.
type fakeScanner struct {
	calls   atomic.Int32
	err     error
	res     Result
	built   time.Time
	started chan struct{} // closed when an SBOM is asked for, which then lasts until its caller gives up
	gaveUp  chan struct{}
}

func (f *fakeScanner) SBOM(ctx context.Context, ref string) ([]byte, error) {
	f.calls.Add(1)
	if f.started != nil {
		close(f.started)
		<-ctx.Done()
		close(f.gaveUp)
		return nil, ctx.Err()
	}
	return []byte(`{"source":"` + ref + `"}`), f.err
}

func (f *fakeScanner) Match(_ context.Context, sbom []byte) (Result, error) {
	f.calls.Add(1)
	res := f.res
	res.Distro = string(sbom)
	return res, f.err
}

func (f *fakeScanner) UpdateDB(context.Context) (time.Time, error) {
	f.calls.Add(1)
	return f.built, f.err
}

const testToken = "a-token-of-the-chart-0123456789abcdef"

func remote(t *testing.T, s Scanner, rules, token string) *Remote {
	t.Helper()
	srv := httptest.NewServer(Handler(s, rules, token))
	t.Cleanup(srv.Close)
	client := srv.Client()
	// A URL with its last slash is still asked once: an SBOM is not sent twice.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Remote{URL: srv.URL + "/", Token: testToken, Rules: "rules-1", Client: client}
}

// fill gives every field of v a value of its own: a field that JSON does not
// carry would come back empty from the scanner, unnoticed.
func fill(t *testing.T, v reflect.Value, n *int) {
	t.Helper()
	*n++
	switch v.Kind() {
	case reflect.String:
		v.SetString(fmt.Sprint("value-", *n))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Float64:
		v.SetFloat(float64(*n) + 0.5)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, v.Elem(), n)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range v.Len() {
			fill(t, v.Index(i), n)
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, *n, 5, time.UTC)))
			return
		}
		for i := range v.NumField() {
			if !v.Field(i).CanSet() {
				t.Fatalf("%s.%s does not cross", v.Type(), v.Type().Field(i).Name)
			}
			fill(t, v.Field(i), n)
		}
	default:
		t.Fatalf("a %s in the result of a scan: does it cross?", v.Kind())
	}
}

func TestRemote(t *testing.T) {
	ctx := context.Background()
	fake := &fakeScanner{built: time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)}
	n := 0
	fill(t, reflect.ValueOf(&fake.res).Elem(), &n)
	r := remote(t, fake, "rules-1", testToken)

	sbom, err := r.SBOM(ctx, "ghcr.io/acme/api@sha256:1111")
	if err != nil || string(sbom) != `{"source":"ghcr.io/acme/api@sha256:1111"}` {
		t.Errorf("sbom: %s, %v", sbom, err)
	}
	res, err := r.Match(ctx, []byte(`{"artifacts":[]}`))
	want := fake.res
	want.Distro = `{"artifacts":[]}` // the SBOM that the scanner got
	if err != nil || !reflect.DeepEqual(res, want) {
		t.Errorf("match: %v\n got %+v\nwant %+v", err, res, want)
	}
	if built, err := r.UpdateDB(ctx); err != nil || !built.Equal(fake.built) {
		t.Errorf("db: %s, %v", built, err)
	}

	// The errors of syft and grype read as when they run here.
	fake.err = errors.New("syft scan: exit status 1: …unauthorized: authentication required")
	if _, err := r.SBOM(ctx, "ghcr.io/acme/api@sha256:1111"); err == nil || err.Error() != fake.err.Error() {
		t.Errorf("sbom: %v", err)
	}
	if _, err := r.Match(ctx, []byte(`{}`)); err == nil || err.Error() != fake.err.Error() {
		t.Errorf("match: %v", err)
	}
	if _, err := r.UpdateDB(ctx); err == nil || err.Error() != fake.err.Error() {
		t.Errorf("db: %v", err)
	}
	// Whatever a scanner gone wrong answers, the end of it is kept.
	fake.err = errors.New(strings.Repeat("x", 5000) + "the cause")
	if _, err := r.UpdateDB(ctx); err == nil || len(err.Error()) > maxScannerError+len("…") || !strings.HasSuffix(err.Error(), "the cause") {
		t.Errorf("long error: %d bytes", len(err.Error()))
	}
}

func TestRemoteToken(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct{ server, client string }{
		"another token":       {testToken, "another-token-0123456789abcdef-0123"},
		"no token":            {testToken, ""},
		"its start":           {testToken, testToken[:len(testToken)-1]},
		"a scanner without":   {"", ""},
		"a scanner without 2": {"", testToken},
	} {
		fake := &fakeScanner{}
		r := remote(t, fake, "rules-1", tc.server)
		r.Token = tc.client
		_, errSBOM := r.SBOM(ctx, "ghcr.io/acme/api@sha256:1111")
		_, errMatch := r.Match(ctx, []byte(`{}`))
		_, errDB := r.UpdateDB(ctx)
		for _, err := range []error{errSBOM, errMatch, errDB} {
			if err == nil || !strings.Contains(err.Error(), "PAINDASH_SCANNER_TOKEN_FILE") {
				t.Errorf("%s: %v", name, err)
			}
		}
		if n := fake.calls.Load(); n != 0 {
			t.Errorf("%s: the scanner ran %d times", name, n)
		}
	}
	// Not through the header of another scheme, nor without one.
	fake := &fakeScanner{}
	srv := httptest.NewServer(Handler(fake, "rules-1", testToken))
	defer srv.Close()
	for _, authorization := range []string{"Basic " + testToken, testToken, "bearer " + testToken} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/db", nil)
		req.Header.Set("Authorization", authorization)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || fake.calls.Load() != 0 {
			t.Errorf("%q: %s, %d calls", authorization, resp.Status, fake.calls.Load())
		}
	}
	// A scanner without a token has no caller, whatever HTTP lets through.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/db", nil)
	req.Header.Set("Authorization", "Bearer ")
	Handler(fake, "rules-1", "").ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || fake.calls.Load() != 0 {
		t.Errorf("no token on either side: %d, %d calls", rec.Code, fake.calls.Load())
	}
	// The probes of the kubelet have no token.
	resp, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz: %s", resp.Status)
	}
}

func TestRemoteOtherRules(t *testing.T) {
	fake := &fakeScanner{res: Result{Matches: []model.Match{{FixState: "fixed"}}}}
	r := remote(t, fake, "rules-2", testToken)
	res, err := r.Match(context.Background(), []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "rules-2, not rules-1") || len(res.Matches) != 0 {
		t.Errorf("%v, %d matches", err, len(res.Matches))
	}
}

func TestRemoteLimits(t *testing.T) {
	ctx := context.Background()
	fake := &fakeScanner{}
	r := remote(t, fake, "rules-1", testToken)
	if _, err := r.SBOM(ctx, strings.Repeat("a", maxRef+1)); err == nil || !strings.Contains(err.Error(), "413") {
		t.Errorf("a long reference: %v", err)
	}
	for _, ref := range []string{"", " \n"} {
		if _, err := r.SBOM(ctx, ref); err == nil || !strings.Contains(err.Error(), "400") {
			t.Errorf("reference %q: %v", ref, err)
		}
	}
	if n := fake.calls.Load(); n != 0 {
		t.Errorf("the scanner ran %d times", n)
	}
	// An answer larger than what the scanners may print is not read to its end.
	defer func(n int64) { maxAnswer = n }(maxAnswer)
	maxAnswer = int64(len(`{"source":"ghcr.io/acme/api@sha256:1111"}`))
	if _, err := r.SBOM(ctx, "ghcr.io/acme/api@sha256:1111"); err != nil {
		t.Errorf("an answer of the largest size: %v", err)
	}
	maxAnswer--
	if _, err := r.SBOM(ctx, "ghcr.io/acme/api@sha256:1111"); !errors.Is(err, errTooLarge) {
		t.Errorf("a larger answer: %v", err)
	}

	rec := httptest.NewRecorder()
	if _, ok := body(rec, httptest.NewRequest(http.MethodPost, "/match", bytes.NewReader(make([]byte, 9))), 8); ok || rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a large request: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	if b, ok := body(rec, httptest.NewRequest(http.MethodPost, "/match", strings.NewReader("12345678")), 8); !ok || string(b) != "12345678" {
		t.Errorf("a request of the largest size: %d", rec.Code)
	}
}

// The scan stops with the paindash that asked for it.
func TestRemoteGivesUp(t *testing.T) {
	fake := &fakeScanner{started: make(chan struct{}), gaveUp: make(chan struct{})}
	r := remote(t, fake, "rules-1", testToken)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := r.SBOM(ctx, "ghcr.io/acme/api@sha256:1111")
		done <- err
	}()
	select {
	case <-fake.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the scan did not start")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("paindash: %v", err)
	}
	select {
	case <-fake.gaveUp:
	case <-time.After(10 * time.Second):
		t.Error("the scanner went on")
	}
}

// A scanner that no longer answers does not hold its caller forever.
func TestRemoteNoAnswer(t *testing.T) {
	defer func(d time.Duration) { remoteTimeout = d }(remoteTimeout)
	remoteTimeout = 100 * time.Millisecond
	fake := &fakeScanner{started: make(chan struct{}), gaveUp: make(chan struct{})}
	r := remote(t, fake, "rules-1", testToken)
	if _, err := r.SBOM(context.Background(), "ghcr.io/acme/api@sha256:1111"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("paindash: %v", err)
	}
	select {
	case <-fake.gaveUp:
	case <-time.After(10 * time.Second):
		t.Error("the scanner went on")
	}
}

func TestRemoteUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	r := &Remote{URL: srv.URL, Token: testToken, Client: srv.Client()}
	if _, err := r.UpdateDB(context.Background()); err == nil || !strings.Contains(err.Error(), "scanner: 404") {
		t.Errorf("another server: %v", err)
	}
	srv.Close()
	if _, err := r.UpdateDB(context.Background()); err == nil || !strings.HasPrefix(err.Error(), "scanner: ") {
		t.Errorf("no server: %v", err)
	}
}

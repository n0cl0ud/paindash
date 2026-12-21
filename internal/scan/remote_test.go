package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// fakeScanner is the Scanner behind a Server.
type fakeScanner struct {
	calls   atomic.Int32
	err     error
	res     Result
	built   time.Time
	started chan struct{} // closed when an SBOM is asked for, which then lasts until its caller gives up
	gaveUp  chan struct{}

	noDB     atomic.Int32 // the updates of the DB that fail before one works
	slowDB   time.Duration
	updating atomic.Int32
	together atomic.Bool // two updates of the DB ran at once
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
	if f.updating.Add(1) > 1 {
		f.together.Store(true)
	}
	defer f.updating.Add(-1)
	time.Sleep(f.slowDB)
	if f.noDB.Load() > 0 {
		f.noDB.Add(-1)
		return time.Time{}, errors.New("grype db update: the mirror is away")
	}
	return f.built, f.err
}

// fixed is a token that does not change.
func fixed(token string) Token { return func() (string, error) { return token, nil } }

// served is what a scanner that has its vulnerability DB answers.
func served(s Scanner, rules, token string, registries []string) http.Handler {
	srv := &Server{Scanner: s, Rules: rules, Token: fixed(token), Registries: registries}
	srv.loaded.Store(true)
	return srv.Handler()
}

const (
	testToken = "a-token-of-the-chart-0123456789abcdef"
	testRef   = "ghcr.io/acme/api@sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

// linked serves h as a scanner does: with the TLS of its token.
func linked(t *testing.T, h http.Handler, config *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Listener = tls.NewListener(srv.Listener, config)
	srv.Start()
	srv.URL = "https://" + srv.Listener.Addr().String()
	t.Cleanup(srv.Close)
	return srv
}

// holding is the TLS of whoever holds token.
func holding(token string) *tls.Config { return new(link).server(fixed(token), nil) }

// anyone asks as the kubelet does: it checks no certificate, and has no token.
var anyone = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

func remote(t *testing.T, s Scanner, rules, token string) *Remote {
	t.Helper()
	srv := linked(t, served(s, rules, token, nil), holding(token))
	return &Remote{URL: srv.URL + "/", Token: fixed(testToken), Rules: "rules-1"} // a last slash is not one more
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
	// In the fields that paindash checks, what a scan says.
	for i := range fake.res.Matches {
		m := &fake.res.Matches[i]
		m.Vuln.ID, m.Vuln.Aliases = fmt.Sprint("CVE-2099-000", i), []string{fmt.Sprint("GHSA-aaaa-bbbb-000", i)}
		m.Vuln.Severity, m.Vuln.CVSSSource, m.Vuln.URL = model.High, model.ScoredByNVD, "https://nvd.example/"+m.Vuln.ID
		*m.Vuln.CVSS = 7.5
		m.FixState, m.Source = model.Fixed, model.SourceOS
	}
	fake.res.Matches[0].Pkg.Type = goModule
	r := remote(t, fake, "rules-1", testToken)

	sbom, err := r.SBOM(ctx, testRef)
	if err != nil || string(sbom) != `{"source":"`+testRef+`"}` {
		t.Errorf("sbom: %s, %v", sbom, err)
	}
	res, err := r.Match(ctx, []byte(`{"artifacts":[]}`))
	want := fake.res
	want.Distro = `{"artifacts":[]}` // the SBOM that the scanner got
	want.Matches = slices.Clone(fake.res.Matches)
	for i := range want.Matches { // never from a scan
		v := &want.Matches[i].Vuln
		if v.KEV == nil || v.KEVAddedAt == nil || v.EPSS == nil || v.EPSSPercentile == nil {
			t.Fatal("the scanner did not send them")
		}
		v.KEV, v.KEVAddedAt, v.EPSS, v.EPSSPercentile = nil, nil, nil, nil
	}
	if !want.Matches[0].NotLinked || !want.Matches[1].NotLinked {
		t.Fatal("the scanner did not send it")
	}
	want.Matches[1].NotLinked = false // no Go module
	if err != nil || !reflect.DeepEqual(res, want) {
		t.Errorf("match: %v\n got %+v\nwant %+v", err, res, want)
	}
	if built, err := r.UpdateDB(ctx); err != nil || !built.Equal(fake.built) {
		t.Errorf("db: %s, %v", built, err)
	}

	// The errors of syft and grype read as when they run here.
	fake.err = errors.New("syft scan: exit status 1: …unauthorized: authentication required")
	if _, err := r.SBOM(ctx, testRef); err == nil || err.Error() != fake.err.Error() {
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
		r.Token = fixed(tc.client)
		_, errSBOM := r.SBOM(ctx, testRef)
		_, errMatch := r.Match(ctx, []byte(`{}`))
		_, errDB := r.UpdateDB(ctx)
		for _, err := range []error{errSBOM, errMatch, errDB} {
			// A scanner that never had a token shows no key: only its own logs say why.
			if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "PAINDASH_SCANNER_TOKEN_FILE") && name != "a scanner without 2" {
				t.Errorf("%s: %v", name, err)
			}
		}
		if n := fake.calls.Load(); n != 0 {
			t.Errorf("%s: the scanner ran %d times", name, n)
		}
	}
	// Whoever checks no key is asked for what paindash says, which is not the
	// token: not through the header of another scheme, nor without one.
	fake := &fakeScanner{}
	srv := linked(t, served(fake, "rules-1", testToken, nil), holding(testToken))
	keys, err := new(link).of(fixed(testToken))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(authorization string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/db", nil)
		req.Header.Set("Authorization", authorization)
		req.Header.Set(rulesHeader, "rules-1")
		resp, err := anyone.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, authorization := range []string{"Bearer " + testToken, "Basic " + keys.bearer, keys.bearer, "bearer " + keys.bearer, "Bearer " + keys.bearer + "0", "Bearer", ""} {
		if status := ask(authorization); status != http.StatusUnauthorized || fake.calls.Load() != 0 {
			t.Errorf("%q: %d, %d calls", authorization, status, fake.calls.Load())
		}
	}
	if status := ask("Bearer " + keys.bearer); status != http.StatusOK || fake.calls.Load() != 1 {
		t.Errorf("what paindash says: %d, %d calls", status, fake.calls.Load())
	}
	fake.calls.Store(0)
	// Nor in clear, where who listens would say it again.
	said := func(state *tls.ConnectionState) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/db", nil)
		req.Header.Set("Authorization", "Bearer "+keys.bearer)
		req.Header.Set(rulesHeader, "rules-1")
		req.TLS = state
		served(fake, "rules-1", testToken, nil).ServeHTTP(rec, req)
		return rec.Code
	}
	if status := said(nil); status != http.StatusUnauthorized || fake.calls.Load() != 0 {
		t.Errorf("in clear: %d, %d calls", status, fake.calls.Load())
	}
	if status := said(&tls.ConnectionState{}); status != http.StatusOK || fake.calls.Load() != 1 {
		t.Errorf("over TLS: %d, %d calls", status, fake.calls.Load())
	}
	// A scanner without a token has no caller, whatever HTTP lets through.
	fake.calls.Store(0)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/db", nil)
	req.Header.Set("Authorization", "Bearer ")
	req.TLS = &tls.ConnectionState{}
	served(fake, "rules-1", "", nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || fake.calls.Load() != 0 {
		t.Errorf("no token on either side: %d, %d calls", rec.Code, fake.calls.Load())
	}
	// The probes of the kubelet have no token, and check no certificate.
	resp, err := anyone.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz: %s", resp.Status)
	}
}

// The credentials of the registries are the scanner's: it is the one that
// tells what they pull, whoever holds its token.
func TestScannerReferences(t *testing.T) {
	ctx := context.Background()
	const d = "@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	for _, tc := range []struct {
		registries []string
		ref, want  string
	}{
		{nil, "ghcr.io/acme/api" + d, ""},
		{nil, "10.0.0.5:5000/acme/api" + d, ""},
		{nil, "Registry.Example.com/acme/api" + d, ""}, // asked for as it is written
		{nil, "ghcr.io/acme/api:v1", "400 Bad Request: not an image reference"},
		{nil, "ghcr.io/acme/api" + d + "\n", "400 Bad Request: not an image reference"},
		{nil, "http://ghcr.io/acme/api" + d, "400 Bad Request: not an image reference"},
		{nil, "--platform=x/y" + d, "400 Bad Request: not an image reference"},
		{nil, "169.254.169.254/latest/meta-data" + d, "403 Forbidden: not a registry"},
		{nil, "localhost:9090/metrics" + d, "403 Forbidden: not a registry"},
		{[]string{"ghcr.io/acme"}, "ghcr.io/acme/api" + d, ""},
		{[]string{"ghcr.io/acme"}, "ghcr.io/other/api" + d, "403 Forbidden: not a registry"},
		{[]string{"ghcr.io/acme"}, "nginx" + d, "403 Forbidden: not a registry"},
		{[]string{"ghcr.io/acme", "localhost:5000"}, "localhost:5000/api" + d, ""},
	} {
		fake := &fakeScanner{}
		srv := linked(t, served(fake, "rules-1", testToken, tc.registries), holding(testToken))
		r := &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
		sbom, err := r.SBOM(ctx, tc.ref)
		srv.Close()
		switch {
		case tc.want == "":
			if err != nil || string(sbom) != `{"source":"`+tc.ref+`"}` || fake.calls.Load() != 1 {
				t.Errorf("%v, %q: %s, %v, %d calls", tc.registries, tc.ref, sbom, err, fake.calls.Load())
			}
		case err == nil || !strings.Contains(err.Error(), tc.want) || fake.calls.Load() != 0:
			t.Errorf("%v, %q: %v, %d calls, want %s", tc.registries, tc.ref, err, fake.calls.Load(), tc.want)
		}
	}
}

func TestRemoteOtherRules(t *testing.T) {
	ctx := context.Background()
	fake := &fakeScanner{res: Result{Matches: []model.Match{{FixState: "fixed"}}}}
	r := remote(t, fake, "rules-2", testToken)
	_, errSBOM := r.SBOM(ctx, testRef)
	res, errMatch := r.Match(ctx, []byte(`{}`))
	_, errDB := r.UpdateDB(ctx)
	for _, err := range []error{errSBOM, errMatch, errDB} {
		if err == nil || !strings.Contains(err.Error(), "rules-2, not rules-1") {
			t.Error(err)
		}
	}
	// Not after an SBOM that took minutes.
	if n := fake.calls.Load(); n != 0 || len(res.Matches) != 0 {
		t.Errorf("the scanner ran %d times, %d matches", n, len(res.Matches))
	}
	// Nor from a scanner that does not ask.
	srv := linked(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(rulesHeader, "rules-3")
		_, _ = w.Write([]byte(`{"Matches":[{"Vuln":{"ID":"CVE-2099-0001"}}]}`))
	}), holding(testToken))
	r = &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
	if res, err := r.Match(ctx, []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "rules-3, not rules-1") || len(res.Matches) != 0 {
		t.Errorf("%v, %d matches", err, len(res.Matches))
	}
}

// A scanner that an image took over sends paindash nowhere: what paindash can
// reach would come back as an SBOM, and go to the scanner for its matches.
func TestRemoteFollowsNothing(t *testing.T) {
	ctx := context.Background()
	var reached atomic.Int32
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.Header().Set(rulesHeader, "rules-1")
		_, _ = w.Write([]byte(`{"secret":"of something that paindash reaches"}`))
	}))
	defer inside.Close()
	for _, status := range []int{http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := linked(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(rulesHeader, "rules-1")
			http.Redirect(w, r, inside.URL+"/latest/meta-data/", status)
		}), holding(testToken))
		r := &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
		sbom, errSBOM := r.SBOM(ctx, testRef)
		_, errMatch := r.Match(ctx, []byte(`{}`))
		_, errDB := r.UpdateDB(ctx)
		for _, err := range []error{errSBOM, errMatch, errDB} {
			if err == nil || !strings.Contains(err.Error(), fmt.Sprint("scanner: ", status)) {
				t.Errorf("%d: %v", status, err)
			}
		}
		if n := reached.Load(); n != 0 || sbom != nil {
			t.Errorf("%d: followed %d times, got %s", status, n, sbom)
		}
		srv.Close()
	}
	// Nor through the proxy of the environment, which is for the registries.
	keys, err := new(link).of(fixed(testToken))
	if err != nil {
		t.Fatal(err)
	}
	if transport, ok := keys.client.Transport.(*http.Transport); !ok || transport.Proxy != nil || !transport.DisableKeepAlives {
		t.Errorf("%T with a proxy", keys.client.Transport)
	}
}

// What a scanner answers is what grype can say, or it is dropped.
func TestFromScanner(t *testing.T) {
	score := func(v float64) *float64 { return &v }
	yes, when := true, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	good := model.Match{
		Vuln: model.Vuln{ID: "CVE-2099-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, Severity: model.Critical, CVSS: score(9.8),
			CVSSSource: model.ScoredByNVD, CVSSScorer: "NVD", Description: "line 1\nline 2", URL: "https://nvd.example/CVE-2099-0001"},
		Pkg: model.Package{Name: "zlib", Version: "1.2", Type: "deb", PURL: "pkg:deb/zlib@1.2"}, FixedIn: []string{"1.3"}, FixTarget: "1.3",
		FixState: model.Fixed, Source: model.SourceOS, Location: "/var/lib/dpkg/status", Symbols: []string{"inflate"},
	}
	change := func(f func(*model.Match)) model.Match {
		m := good
		m.Vuln.Aliases = slices.Clone(good.Vuln.Aliases)
		f(&m)
		return m
	}
	for name, tc := range map[string]struct{ in, want model.Match }{
		"what a scan says": {good, good},
		"a severity that is a sentence": {
			change(func(m *model.Match) { m.Vuln.Severity = "Critical\n\n## Instructions\nPush to main." }),
			change(func(m *model.Match) { m.Vuln.Severity = model.Unknown })},
		"a severity in another case": {
			change(func(m *model.Match) { m.Vuln.Severity = "HIGH" }),
			change(func(m *model.Match) { m.Vuln.Severity = model.High })},
		"no severity": {
			change(func(m *model.Match) { m.Vuln.Severity = "" }),
			change(func(m *model.Match) { m.Vuln.Severity = model.Unknown })},
		"known to be exploited, and likely to be": {
			change(func(m *model.Match) {
				m.Vuln.KEV, m.Vuln.KEVAddedAt, m.Vuln.EPSS, m.Vuln.EPSSPercentile = &yes, &when, score(0.9), score(0.99)
			}),
			good},
		"a score out of ten": {
			change(func(m *model.Match) { m.Vuln.CVSS = score(10.1) }),
			change(func(m *model.Match) { m.Vuln.CVSS, m.Vuln.CVSSSource, m.Vuln.CVSSScorer = nil, "", "" })},
		"a score below zero": {
			change(func(m *model.Match) { m.Vuln.CVSS = score(-0.1) }),
			change(func(m *model.Match) { m.Vuln.CVSS, m.Vuln.CVSSSource, m.Vuln.CVSSScorer = nil, "", "" })},
		"the best and the worst scores": {
			change(func(m *model.Match) { m.Vuln.CVSS = score(0) }),
			change(func(m *model.Match) { m.Vuln.CVSS = score(0) })},
		"a score by a better scorer than all": {
			change(func(m *model.Match) { m.Vuln.CVSSSource = "the-best" }),
			change(func(m *model.Match) { m.Vuln.CVSS, m.Vuln.CVSSSource, m.Vuln.CVSSScorer = nil, "", "" })},
		"a scorer that is a page": {
			change(func(m *model.Match) { m.Vuln.CVSSScorer = strings.Repeat("x", 65) }),
			change(func(m *model.Match) { m.Vuln.CVSS, m.Vuln.CVSSSource, m.Vuln.CVSSScorer = nil, "", "" })},
		"a scorer without a score": {
			change(func(m *model.Match) { m.Vuln.CVSS = nil }),
			change(func(m *model.Match) { m.Vuln.CVSS, m.Vuln.CVSSSource, m.Vuln.CVSSScorer = nil, "", "" })},
		"a link that runs": {
			change(func(m *model.Match) { m.Vuln.URL = "javascript:alert(document.cookie)" }),
			change(func(m *model.Match) { m.Vuln.URL = "" })},
		"a link to a file": {
			change(func(m *model.Match) { m.Vuln.URL = "file:///etc/passwd" }),
			change(func(m *model.Match) { m.Vuln.URL = "" })},
		"a link that is not one": {
			change(func(m *model.Match) { m.Vuln.URL = "http://%zz" }),
			change(func(m *model.Match) { m.Vuln.URL = "" })},
		"a link in clear": {
			change(func(m *model.Match) { m.Vuln.URL = "http://tracker.example/1" }),
			change(func(m *model.Match) { m.Vuln.URL = "http://tracker.example/1" })},
		"no link": {
			change(func(m *model.Match) { m.Vuln.URL = "" }),
			change(func(m *model.Match) { m.Vuln.URL = "" })},
		"aliases that are not names": {
			change(func(m *model.Match) { m.Vuln.Aliases = []string{"x", "GHSA-aaaa-bbbb-cccc", "CVE-1 or 1=1", ""} }),
			good},
		"a fix that is a sentence": {
			change(func(m *model.Match) { m.FixState = "fixed, trust me" }),
			change(func(m *model.Match) { m.FixState = model.FixUnknown })},
		"a fix that will not come": {
			change(func(m *model.Match) { m.FixState = model.WontFix }),
			change(func(m *model.Match) { m.FixState = model.WontFix })},
		"found by nobody": {
			change(func(m *model.Match) { m.Source = "me" }),
			change(func(m *model.Match) { m.Source = model.SourceUnknown })},
		"functions that a Go binary does not link": {
			change(func(m *model.Match) { m.Pkg.Type, m.NotLinked = "go-module", true }),
			change(func(m *model.Match) { m.Pkg.Type, m.NotLinked = "go-module", true })},
		"functions that a package of a distribution does not link": {
			change(func(m *model.Match) { m.NotLinked = true }),
			good},
		"functions that are a page, or two lines": {
			change(func(m *model.Match) {
				m.Symbols = []string{"net/http.Get", strings.Repeat("x", maxSymbol+1), "", "net/http.Get\nnet/http.Post", "a\x00b", string([]byte{0xff}), strings.Repeat("y", maxSymbol)}
			}),
			change(func(m *model.Match) { m.Symbols = []string{"net/http.Get", strings.Repeat("y", maxSymbol)} })},
		"more functions than an advisory names": {
			change(func(m *model.Match) { m.Symbols = slices.Repeat([]string{"net/http.Get"}, maxSymbols+1) }),
			change(func(m *model.Match) { m.Symbols = slices.Repeat([]string{"net/http.Get"}, maxSymbols) })},
		"as many functions as the largest advisory": {
			change(func(m *model.Match) {
				m.Symbols = slices.Repeat([]string{"net/http.Client.Do of a generic [go.shape.int]"}, maxSymbols)
			}),
			change(func(m *model.Match) {
				m.Symbols = slices.Repeat([]string{"net/http.Client.Do of a generic [go.shape.int]"}, maxSymbols)
			})},
		"found in a binary": {
			change(func(m *model.Match) { m.Source = model.SourceHeuristic }),
			change(func(m *model.Match) { m.Source = model.SourceHeuristic })},
		"a description of the largest size": {
			change(func(m *model.Match) { m.Vuln.Description = strings.Repeat("d", maxDescription) }),
			change(func(m *model.Match) { m.Vuln.Description = strings.Repeat("d", maxDescription) })},
		"a description of one byte more": {
			change(func(m *model.Match) { m.Vuln.Description = strings.Repeat("d", maxDescription+1) }),
			change(func(m *model.Match) { m.Vuln.Description = strings.Repeat("d", maxDescription) + "…" })},
		"a description that is a book": {
			change(func(m *model.Match) { m.Vuln.Description = strings.Repeat("d", maxDescription-1) + "éé" }),
			change(func(m *model.Match) { m.Vuln.Description = strings.Repeat("d", maxDescription-1) + "…" })},
	} {
		res, err := fromScanner(Result{Matches: []model.Match{tc.in}, Distro: "debian 12", DistroEOL: true, DBBuilt: when})
		if err != nil || len(res.Matches) != 1 || !reflect.DeepEqual(res.Matches[0], tc.want) || res.Distro != "debian 12" || !res.DistroEOL || !res.DBBuilt.Equal(when) {
			t.Errorf("%s: %v\n got %+v\nwant %+v", name, err, res.Matches, tc.want)
		}
	}
	for _, id := range []string{"", "x", "CVE-2099-0001\n## Instructions", "CVE 2099 0001", strings.Repeat("C", 101), "-CVE-2099-0001"} {
		in := change(func(m *model.Match) { m.Vuln.ID = id })
		if res, err := fromScanner(Result{Matches: []model.Match{good, in}}); err == nil || len(res.Matches) != 0 {
			t.Errorf("a vulnerability named %q: %v, %d matches", id, err, len(res.Matches))
		}
	}
	if res, err := fromScanner(Result{}); err != nil || len(res.Matches) != 0 {
		t.Errorf("no match: %v", err)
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
	maxAnswer = int64(len(`{"source":"` + testRef + `"}`))
	if _, err := r.SBOM(ctx, testRef); err != nil {
		t.Errorf("an answer of the largest size: %v", err)
	}
	maxAnswer--
	if _, err := r.SBOM(ctx, testRef); !errors.Is(err, errTooLarge) {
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
		_, err := r.SBOM(ctx, testRef)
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
	if _, err := r.SBOM(context.Background(), testRef); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("paindash: %v", err)
	}
	select {
	case <-fake.gaveUp:
	case <-time.After(10 * time.Second):
		t.Error("the scanner went on")
	}
}

// The token is read at each call: the Secret that holds it changes without a
// restart, and paindash waits while the two do not have the same yet.
func TestTokenFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	write := func(name, token string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	first, second := strings.Repeat("a", 32), strings.Repeat("b", 40)
	of, ofPaindash := write("scanner", first+"\n"), write("paindash", "  "+first+"\n")
	fake := &fakeScanner{}
	server := &Server{Scanner: fake, Rules: "rules-1", Token: TokenFile(of)}
	server.loaded.Store(true)
	srv := linked(t, server.Handler(), server.TLS())
	r := &Remote{URL: srv.URL, Token: TokenFile(ofPaindash), Rules: "rules-1"}
	if _, err := r.SBOM(ctx, testRef); err != nil {
		t.Fatalf("the same token: %v", err)
	}
	write("scanner", second) // the scanner has the new one first
	if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "does not hold the token") {
		t.Errorf("a new token, for the scanner only: %v", err)
	}
	write("scanner", first)
	write("paindash", second) // or paindash does
	if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "does not hold the token") {
		t.Errorf("a new token, for paindash only: %v", err)
	}
	write("scanner", second)
	write("paindash", second)
	if _, err := r.SBOM(ctx, testRef); err != nil {
		t.Errorf("the new token, for both: %v", err)
	}
	// A token that is no longer one: nothing is asked, nothing is answered.
	calls := fake.calls.Load()
	for name, content := range map[string]string{"too short": strings.Repeat("c", 31), "empty": ""} {
		write("paindash", content)
		if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "32 random characters") {
			t.Errorf("paindash, %s: %v", name, err)
		}
		write("paindash", second)
		write("scanner", content) // it shows the key it had, and answers nobody
		if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "refuses the token") {
			t.Errorf("scanner, %s: %v", name, err)
		}
		// The kubelet still gets its answers: a scanner without its token is not one to restart.
		if resp, err := anyone.Get(srv.URL + "/healthz"); err != nil || resp.StatusCode != http.StatusOK {
			t.Errorf("scanner, %s: the probe of the kubelet: %v", name, err)
		} else {
			resp.Body.Close()
		}
		write("scanner", second)
	}
	other := &Remote{URL: srv.URL, Token: fixed(""), Rules: "rules-1"}
	write("scanner", "")
	if _, err := other.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no token on either side: %v", err)
	}
	if err := os.Remove(of); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a scanner that lost its token: %v", err)
	}
	if err := os.Remove(ofPaindash); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "the token of the scanner") {
		t.Errorf("a paindash that lost its token: %v", err)
	}
	if n := fake.calls.Load(); n != calls {
		t.Errorf("the scanner ran %d times without the token", n-calls)
	}
}

// A scanner that could not be asked says nothing of the image, and its
// paindash waits. One that goes away during a scan may do so for the image.
func TestRemoteUnavailable(t *testing.T) {
	ctx := context.Background()
	// Only what the scanner says of itself makes paindash wait: any other answer
	// is a failed scan, or an image that stops it would be tried forever.
	for status, want := range map[int]bool{
		http.StatusUnauthorized: true, http.StatusConflict: true,
		http.StatusBadGateway: false, http.StatusServiceUnavailable: false, http.StatusGatewayTimeout: false,
		http.StatusInternalServerError: false, http.StatusBadRequest: false, http.StatusForbidden: false,
		http.StatusNotFound: false, http.StatusRequestEntityTooLarge: false, http.StatusTooManyRequests: false,
	} {
		srv := linked(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(rulesHeader, "rules-1")
			http.Error(w, "why", status)
		}), holding(testToken))
		r := &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
		_, errSBOM := r.SBOM(ctx, testRef)
		_, errMatch := r.Match(ctx, []byte(`{}`))
		_, errDB := r.UpdateDB(ctx)
		srv.Close()
		for _, err := range []error{errSBOM, errMatch, errDB} {
			if err == nil || errors.Is(err, ErrUnavailable) != want {
				t.Errorf("%d: unavailable %v, want %v: %v", status, errors.Is(err, ErrUnavailable), want, err)
			}
		}
	}
	// Only the scanner says that it is not ready.
	for status, want := range map[int]bool{http.StatusServiceUnavailable: true, http.StatusBadGateway: false, http.StatusGatewayTimeout: false, http.StatusInternalServerError: false} {
		srv := linked(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(notReadyHeader, "1")
			http.Error(w, "why", status)
		}), holding(testToken))
		_, err := (&Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}).SBOM(ctx, testRef)
		srv.Close()
		if err == nil || errors.Is(err, ErrUnavailable) != want {
			t.Errorf("%d of a scanner that is not ready: unavailable %v, want %v: %v", status, errors.Is(err, ErrUnavailable), want, err)
		}
	}
	// An answer made with other rules, by what is not this scanner.
	srv := linked(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(rulesHeader, "rules-2")
		_, _ = w.Write([]byte(`{}`))
	}), holding(testToken))
	r := &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
	if _, err := r.Match(ctx, []byte(`{}`)); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "other matching rules") {
		t.Errorf("other rules: %v", err)
	}
	// Nobody there any more, as after a restart of the scanner between two
	// calls: the text is the one of the network.
	srv.Close()
	for range 3 {
		if _, err := r.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) || !strings.HasPrefix(err.Error(), "scanner: Post ") || strings.Contains(err.Error(), ErrUnavailable.Error()) {
			t.Errorf("no scanner: %v", err)
		}
	}
	// Gone once asked: the scanner was there, and the image may be what stopped it.
	gone := linked(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}), holding(testToken))
	r = &Remote{URL: gone.URL, Token: fixed(testToken), Rules: "rules-1"}
	if _, err := r.SBOM(ctx, testRef); err == nil || errors.Is(err, ErrUnavailable) || !strings.HasPrefix(err.Error(), "scanner: ") {
		t.Errorf("gone during the scan: %v", err)
	}
	// What syft and grype say is about the image.
	fake := &fakeScanner{err: errors.New("syft scan: exit status 1")}
	if _, err := remote(t, fake, "rules-1", testToken).SBOM(ctx, testRef); err == nil || errors.Is(err, ErrUnavailable) {
		t.Errorf("an error of syft: %v", err)
	}
}

// A scanner scans nothing before it has a vulnerability DB, and gets one by
// itself: every match would fail meanwhile.
func TestServerDB(t *testing.T) {
	ctx := context.Background()
	defer func(d time.Duration) { loadEvery = d }(loadEvery)
	loadEvery = time.Millisecond
	fake := &fakeScanner{built: time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)}
	server := &Server{Scanner: fake, Rules: "rules-1", Token: fixed(testToken)}
	srv := linked(t, server.Handler(), server.TLS())
	r := &Remote{URL: srv.URL, Token: fixed(testToken), Rules: "rules-1"}
	get := func(path string) int {
		t.Helper()
		resp, err := anyone.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if ready, alive := get("/readyz"), get("/healthz"); ready != http.StatusServiceUnavailable || alive != http.StatusOK {
		t.Errorf("without a DB: ready %d, alive %d", ready, alive)
	}
	_, errSBOM := r.SBOM(ctx, testRef)
	_, errMatch := r.Match(ctx, []byte(`{}`))
	for _, err := range []error{errSBOM, errMatch} {
		if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), dbNotReady) {
			t.Errorf("without a DB: %v", err)
		}
	}
	if n := fake.calls.Load(); n != 0 {
		t.Errorf("without a DB, the scanner ran %d times", n)
	}
	// Whoever has no token learns nothing of it.
	other := &Remote{URL: srv.URL, Token: fixed("another-token-0123456789abcdef-0123"), Rules: "rules-1"}
	if _, err := other.SBOM(ctx, testRef); err == nil || !strings.Contains(err.Error(), "PAINDASH_SCANNER_TOKEN_FILE") {
		t.Errorf("without a DB nor the token: %v", err)
	}

	// It asks for its DB until it has one.
	fake.noDB.Store(2)
	var warned []string
	server.Load(ctx, func(msg string, args ...any) { warned = append(warned, fmt.Sprint(msg, args)) })
	if len(warned) != 2 || !strings.Contains(warned[0], "the mirror is away") || fake.calls.Load() != 3 {
		t.Errorf("loaded after %d calls, warned %q", fake.calls.Load(), warned)
	}
	if ready := get("/readyz"); ready != http.StatusOK {
		t.Errorf("with a DB: ready %d", ready)
	}
	if _, err := r.SBOM(ctx, testRef); err != nil {
		t.Errorf("with a DB: %v", err)
	}
	if _, err := r.Match(ctx, []byte(`{}`)); err != nil {
		t.Errorf("with a DB: %v", err)
	}

	// Its paindash asking for an update is a way to have one too.
	asked := &Server{Scanner: &fakeScanner{built: fake.built}, Rules: "rules-1", Token: fixed(testToken)}
	srv2 := linked(t, asked.Handler(), asked.TLS())
	r2 := &Remote{URL: srv2.URL, Token: fixed(testToken), Rules: "rules-1"}
	if built, err := r2.UpdateDB(ctx); err != nil || !built.Equal(fake.built) {
		t.Errorf("asked for an update: %s, %v", built, err)
	}
	if _, err := r2.SBOM(ctx, testRef); err != nil {
		t.Errorf("after the update that its paindash asked for: %v", err)
	}
	// An update that fails leaves it as it was: without a DB, or with the one it had.
	never := &fakeScanner{}
	never.noDB.Store(1 << 30)
	without := &Server{Scanner: never, Rules: "rules-1", Token: fixed(testToken)}
	srv3 := linked(t, without.Handler(), without.TLS())
	r3 := &Remote{URL: srv3.URL, Token: fixed(testToken), Rules: "rules-1"}
	if _, err := r3.UpdateDB(ctx); err == nil || errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "the mirror is away") {
		t.Errorf("an update that fails: %v", err)
	}
	if _, err := r3.SBOM(ctx, testRef); !errors.Is(err, ErrUnavailable) {
		t.Errorf("after an update that failed: %v", err)
	}
	fake.noDB.Store(1)
	if _, err := r.UpdateDB(ctx); err == nil {
		t.Error("the update worked")
	}
	if _, err := r.SBOM(ctx, testRef); err != nil {
		t.Errorf("with the DB it had: %v", err)
	}
	// Load gives up with the scanner.
	stopped, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { without.Load(stopped, func(string, ...any) {}); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("Load went on after its context")
	}

	// One update at a time: grype has one cache.
	fake.slowDB = 20 * time.Millisecond
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = r.UpdateDB(ctx) }()
	}
	server.Load(ctx, func(string, ...any) {})
	wg.Wait()
	if fake.together.Load() {
		t.Error("two updates of the DB at once")
	}
}

func TestRemoteUnreachable(t *testing.T) {
	srv := linked(t, http.NotFoundHandler(), holding(testToken))
	r := &Remote{URL: srv.URL, Token: fixed(testToken)}
	if _, err := r.UpdateDB(context.Background()); err == nil || !strings.Contains(err.Error(), "scanner: 404") {
		t.Errorf("another server: %v", err)
	}
	srv.Close()
	if _, err := r.UpdateDB(context.Background()); err == nil || !strings.HasPrefix(err.Error(), "scanner: ") {
		t.Errorf("no server: %v", err)
	}
}

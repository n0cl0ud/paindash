package pipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/enrich"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/view"
)

type feed struct {
	kev   func(w http.ResponseWriter)
	epss  func(w http.ResponseWriter, cves []string)
	asked [][]string // CVEs of each EPSS request
}

func (f *feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/kev" {
		f.kev(w)
		return
	}
	cves := strings.Split(r.URL.Query().Get("cve"), ",")
	f.asked = append(f.asked, cves)
	f.epss(w, cves)
}

// catalog writes a KEV catalog of n entries from CVE-2099-0001 on, without the
// ones left out.
func catalog(w http.ResponseWriter, n int, without ...int) {
	var vs []map[string]string
	for i := 1; i <= n; i++ {
		if !slices.Contains(without, i) {
			vs = append(vs, map[string]string{"cveID": cveID(i), "dateAdded": "2099-01-02"})
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"count": len(vs), "vulnerabilities": vs})
}

func cveID(i int) string { return fmt.Sprintf("CVE-2099-%04d", i) }

func scores(w http.ResponseWriter, cves []string) {
	var data []map[string]string
	for _, id := range cves {
		data = append(data, map[string]string{"cve": id, "epss": "0.5", "percentile": "0.9"})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func newEnricher(t *testing.T) (*bench, *Enricher, *feed) {
	t.Helper()
	b, f := newBench(t), &feed{epss: scores}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return b, &Enricher{Client: &enrich.Client{KEVURL: srv.URL + "/kev", EPSSURL: srv.URL + "/epss"},
		Store: b.Store, Hub: b.Hub, Emit: b.Emit, Log: b.Log, EPSSEvery: 24 * time.Hour}, f
}

// found stores an image with the vulnerabilities 1 to n.
func (b *bench) found(n int) {
	b.t.Helper()
	b.run("api")
	var ms []model.Match
	for i := 1; i <= n; i++ {
		ms = append(ms, match(cveID(i)))
	}
	if _, err := b.Store.SaveMatches(b.ctx, "sha256:api", nil, model.ScanResult{Matches: ms, DBBuilt: time.Now()}); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) flagged() (ids []string) {
	b.t.Helper()
	ds, err := b.Store.Dataset(b.ctx)
	if err != nil {
		b.t.Fatal(err)
	}
	for id, v := range ds.Vulns {
		if *v.KEV {
			ids = append(ids, strings.TrimPrefix(id, "CVE-2099-000"))
			if v.KEVAddedAt == nil || v.KEVAddedAt.Year() != 2099 {
				b.t.Errorf("%s added to the catalog on %v", id, v.KEVAddedAt)
			}
		} else if v.KEVAddedAt != nil {
			b.t.Errorf("%s is not in the catalog, but since %v", id, v.KEVAddedAt)
		}
	}
	slices.Sort(ids)
	return ids
}

// With a new DB, or the matching rules of a new version, an image is found to
// have a vulnerability that it does not link: known to be exploited as soon as
// it is listed, when the catalog has it, and without an event, since nothing
// to fix moved.
func TestRematchNotLinked(t *testing.T) {
	b, e, f := newEnricher(t)
	b.Enricher = e
	if err := b.Store.SetState(b.ctx, store.StateKEVSize, "40"); err != nil {
		t.Fatal(err)
	}
	f.kev = func(w http.ResponseWriter) { catalog(w, 40) }
	if err := e.refreshKEV(b.ctx); err != nil {
		t.Fatal(err)
	}
	b.refresh(false)
	b.run("api")
	b.scanner.match = func(string) ([]model.Match, error) { return []model.Match{match(cveID(1))}, nil }
	for b.scanNext() {
	}
	if got := strings.Join(b.flagged(), " "); got != "1" {
		t.Fatalf("after the scan: flagged %s", got)
	}
	notLinked := match(cveID(2))
	notLinked.Pkg = model.Package{Name: "golang.org/x/net", Version: "v0.10.0", Type: "go-module", PURL: "pkg:golang/golang.org/x/net@v0.10.0"}
	notLinked.NotLinked, notLinked.Symbols = true, []string{"golang.org/x/net/html.Render"}
	b.scanner.match = func(string) ([]model.Match, error) { return []model.Match{match(cveID(1)), notLinked}, nil }
	b.scanner.built = b.scanner.built.Add(24 * time.Hour)
	b.refresh(false)

	if got := strings.Join(b.flagged(), " "); got != "1 2" {
		t.Errorf("after the new DB: flagged %s, want the one that is not linked too", got)
	}
	ds, err := b.Store.Dataset(b.ctx)
	if err != nil {
		t.Fatal(err)
	}
	sum := view.Summary(ds, "prod", view.Findings(ds, "prod"))
	if len(ds.NotLinked["sha256:api"]) != 1 || sum.KEV != 1 || sum.NotLinked != 1 || len(view.HistoryFacts(ds, "prod")) != 1 {
		t.Errorf("not linked: %v, summary %+v", ds.NotLinked["sha256:api"], sum)
	}
	if nl := view.NotLinked(ds, "prod"); len(nl) != 1 || !nl[0].KEV {
		t.Errorf("listed on request: %+v", nl)
	}
	// And its score is asked for with the others.
	if err := e.flushEPSS(b.ctx); err != nil {
		t.Fatal(err)
	}
	if ds, err = b.Store.Dataset(b.ctx); err != nil || ds.Vulns[cveID(2)].EPSS == nil {
		t.Errorf("EPSS of the one that is not linked: %v, asked for %v, %v", ds.Vulns[cveID(2)].EPSS, f.asked, err)
	}
	if n := b.events("added to the KEV catalog") + b.events("New CVEs published") + b.events("no longer apply"); n != 0 || b.events("Vulnerability DB updated") != 1 {
		t.Errorf("%d events about vulnerabilities, %d about the DB", n, b.events("Vulnerability DB updated"))
	}
	// It enters the catalog later: no news either, for what nothing links.
	b.exec(`UPDATE vulns SET kev = false, kev_added = NULL WHERE id = $1`, cveID(2))
	if err := e.refreshKEV(b.ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(b.flagged(), " "); got != "1 2" || b.events("added to the KEV catalog") != 0 {
		t.Errorf("after the catalog: flagged %s, %d events", got, b.events("added to the KEV catalog"))
	}
}

// The flags follow the catalog both ways, but never a broken one.
func TestKEVFollowsTheCatalog(t *testing.T) {
	b, e, f := newEnricher(t)
	b.found(4)
	if err := b.Store.SetState(b.ctx, store.StateKEVSize, "40"); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		what string
		kev  func(http.ResponseWriter)
		ok   bool
		want string
	}{
		{"first load", func(w http.ResponseWriter) { catalog(w, 40, 4) }, true, "1 2 3"},
		{"one dropped, one added", func(w http.ResponseWriter) { catalog(w, 41, 2, 6) }, true, "1 3 4"},
		{"empty", func(w http.ResponseWriter) { catalog(w, 0) }, false, "1 3 4"},
		{"cut short", func(w http.ResponseWriter) {
			fmt.Fprint(w, `{"count": 40, "vulnerabilities": [{"cveID": "CVE-2099-0002", "dateAdded": "2099-01-02"}]}`)
		}, false, "1 3 4"},
		{"not JSON", func(w http.ResponseWriter) { fmt.Fprint(w, "<html>maintenance</html>") }, false, "1 3 4"},
		{"half of it: only what it adds", func(w http.ResponseWriter) { catalog(w, 20, 1, 3) }, true, "1 2 3 4"},
		{"whole again", func(w http.ResponseWriter) { catalog(w, 41, 2, 6) }, true, "1 3 4"},
	} {
		f.kev = step.kev
		if err := e.refreshKEV(b.ctx); (err == nil) != step.ok {
			t.Errorf("%s: %v", step.what, err)
		}
		if got := strings.Join(b.flagged(), " "); got != step.want {
			t.Errorf("%s: flagged %s, want %s", step.what, got, step.want)
		}
	}
	if n := b.events("added to the KEV catalog"); n != 2 { // 4, then 2; the first load is not news
		t.Errorf("%d events", n)
	}
	// What the half catalog lacked still flags the scans that follow.
	f.kev = func(w http.ResponseWriter) { catalog(w, 20, 1) }
	if err := e.refreshKEV(b.ctx); err != nil {
		t.Fatal(err)
	}
	b.exec(`UPDATE vulns SET kev = false, kev_added = NULL`)
	e.Apply(b.ctx, []string{cveID(1), cveID(2)})
	if got := strings.Join(b.flagged(), " "); got != "1 2" {
		t.Errorf("after a scan: %s", got)
	}
}

// Without a previous size, a small catalog clears nothing.
func TestFirstKEVCatalog(t *testing.T) {
	b, e, f := newEnricher(t)
	b.found(2)
	b.exec(`UPDATE vulns SET kev = true, kev_added = '2099-01-01'`)
	f.kev = func(w http.ResponseWriter) { catalog(w, 100, 2) }
	if err := e.refreshKEV(b.ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(b.flagged(), " "); got != "1 2" {
		t.Errorf("small: %s", got)
	}
	f.kev = func(w http.ResponseWriter) { catalog(w, 1900, 2) }
	if err := e.refreshKEV(b.ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(b.flagged(), " "); got != "1" {
		t.Errorf("whole: %s", got)
	}
	f.kev = func(w http.ResponseWriter) { catalog(w, 1600, 1, 2) } // more than minKEV, less than the last one
	if err := e.refreshKEV(b.ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(b.flagged(), " "); got != "1" {
		t.Errorf("shrunk: %s", got)
	}
	if cleared, err := b.Store.ClearKEV(b.ctx, map[string]time.Time{cveID(1): {}}); err != nil || len(cleared) != 0 {
		t.Errorf("cleared %v, %v", cleared, err)
	}
}

func TestOversizedAnswer(t *testing.T) {
	b, e, f := newEnricher(t)
	f.kev = func(w http.ResponseWriter) { catalog(w, 40) }
	e.Client.MaxBody = 100
	if _, err := e.Client.KEV(b.ctx); err == nil || !strings.Contains(err.Error(), "more than 100 bytes") {
		t.Errorf("%v", err)
	}
}

// Scores are asked together. The batch that fails is asked again later, not the
// ones before it.
func TestEPSSResumes(t *testing.T) {
	b, e, f := newEnricher(t)
	b.found(250)
	if err := e.queueAll(b.ctx); err != nil {
		t.Fatal(err)
	}
	f.epss = func(w http.ResponseWriter, cves []string) {
		if len(f.asked) == 2 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		scores(w, cves)
	}
	err := e.flushEPSS(b.ctx)
	var se *enrich.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusTooManyRequests || se.RetryAfter != 2*time.Minute {
		t.Fatalf("%v", err)
	}
	if last, _ := b.Store.StateTime(b.ctx, store.StateEPSSRefreshed); !last.IsZero() {
		t.Error("refreshed, with two batches left")
	}
	if err := e.flushEPSS(b.ctx); err != nil {
		t.Fatal(err)
	}
	var asked []string
	for _, cves := range f.asked {
		asked = append(asked, fmt.Sprintf("%d from %s", len(cves), cves[0]))
	}
	if want := []string{"100 from CVE-2099-0001", "100 from CVE-2099-0101", "100 from CVE-2099-0101", "50 from CVE-2099-0201"}; !slices.Equal(asked, want) {
		t.Errorf("asked %q, want %q", asked, want)
	}
	if left, err := b.Store.WithoutEPSS(b.ctx, []string{cveID(1), cveID(150), cveID(250)}); err != nil || len(left) != 0 {
		t.Errorf("without a score: %v %v", left, err)
	}

	// Not again before a day, even after a restart; a scan only asks for what is new.
	f.asked = nil
	e.queue, e.refreshing = nil, false
	b.exec(`UPDATE vulns SET epss = NULL WHERE id = $1`, cveID(7))
	e.Apply(b.ctx, []string{cveID(6), cveID(7), "GHSA-aaaa-bbbb-cccc"})
	if err := errors.Join(e.queueAll(b.ctx), e.flushEPSS(b.ctx)); err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 1 || !slices.Equal(f.asked[0], []string{cveID(7)}) {
		t.Errorf("after a scan: asked %v", f.asked)
	}
}

func TestBackoff(t *testing.T) {
	down := &enrich.StatusError{Code: 503}
	for failures, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour} {
		if got := backoff(time.Minute, failures, down); got != want {
			t.Errorf("after %d failures: %s, want %s", failures+1, got, want)
		}
	}
	if got := backoff(time.Minute, 500, errors.New("no route")); got != time.Hour {
		t.Errorf("after many: %s", got)
	}
	for after, want := range map[time.Duration]time.Duration{time.Second: time.Minute, 2 * time.Hour: 2 * time.Hour, 900 * time.Hour: 24 * time.Hour} {
		if got := backoff(time.Minute, 0, fmt.Errorf("epss: %w", &enrich.StatusError{Code: 429, RetryAfter: after})); got != want {
			t.Errorf("asked to wait %s: %s, want %s", after, got, want)
		}
	}
}

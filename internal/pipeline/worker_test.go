package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/scan"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/store/storetest"
	"github.com/n0cl0ud/paindash/internal/view"
)

// stubScanner answers with the matches a test gives for each image.
type stubScanner struct {
	built time.Time
	sbom  func(ref string) ([]byte, error) // the ref by default
	match func(sbom string) ([]model.Match, error)
	db    error       // of the update of the vulnerability DB
	noDB  atomic.Bool // the same, for a test that changes it while the worker runs
}

func (s *stubScanner) SBOM(_ context.Context, ref string) ([]byte, error) {
	if s.sbom != nil {
		return s.sbom(ref)
	}
	return []byte(ref), nil
}

func (s *stubScanner) Match(_ context.Context, sbom []byte) (scan.Result, error) {
	m, err := s.match(string(sbom))
	return scan.Result{Matches: m, DBBuilt: s.built}, err
}

func (s *stubScanner) UpdateDB(context.Context) (time.Time, error) {
	if s.noDB.Load() {
		return time.Time{}, errors.New("grype db update: the mirror is away")
	}
	return s.built, s.db
}

type bench struct {
	*Worker
	t       *testing.T
	ctx     context.Context
	db      *pgx.Conn
	scanner *stubScanner
}

func newBench(t *testing.T) *bench {
	t.Helper()
	ctx := context.Background()
	url := storetest.URL(t)
	st, err := store.Open(ctx, url, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(ctx) })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hub := live.NewHub()
	sc := &stubScanner{built: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), match: func(string) ([]model.Match, error) { return nil, nil }}
	return &bench{t: t, ctx: ctx, db: db, scanner: sc, Worker: &Worker{
		Scanner: sc, Store: st, Hub: hub, Emit: &Emitter{Store: st, Hub: hub, Log: log}, Log: log, MaxAttempts: 3, PriorityEnv: "prod",
	}}
}

// run deploys one container per name, whose image is called like it.
func (b *bench) run(names ...string) {
	b.t.Helper()
	var cs []model.Container
	for _, n := range names {
		cs = append(cs, container(n))
	}
	if err := b.Store.ApplyInventory(b.ctx, store.InventoryChange{Added: cs}); err != nil {
		b.t.Fatal(err)
	}
}

func container(name string) model.Container {
	return model.Container{Env: "prod", Container: "app", Image: name + ":1", Ref: name, Digest: "sha256:" + name,
		WorkloadRef: model.WorkloadRef{Cluster: "prod-1", Namespace: "shop", Kind: "Deployment", Name: name}}
}

// scanNext scans the next image of the queue, as scanLoop does.
func (b *bench) scanNext() bool {
	digest, ref, quiet, ok := b.claim(b.ctx)
	if ok {
		b.scanImage(b.ctx, digest, ref, quiet)
		b.unclaim(digest)
	}
	return ok
}

// image returns the status of an image and the DB it was matched against.
func (b *bench) image(name string) (status string, built time.Time) {
	b.t.Helper()
	var t *time.Time
	if err := b.db.QueryRow(b.ctx, `SELECT status, db_built_at FROM images WHERE digest = $1`, "sha256:"+name).Scan(&status, &t); err != nil {
		b.t.Fatal(err)
	}
	if t != nil {
		built = t.UTC()
	}
	return status, built
}

func (b *bench) exec(sql string, args ...any) {
	b.t.Helper()
	if _, err := b.db.Exec(b.ctx, sql, args...); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) refresh(rules bool) {
	b.t.Helper()
	if err := b.refreshDB(b.ctx, rules); err != nil {
		b.t.Fatal(err)
	}
}

// events counts the live events whose title contains s.
func (b *bench) events(s string) (n int) {
	b.t.Helper()
	evs, err := b.Store.Events(b.ctx, "prod", 500)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, ev := range evs {
		if strings.Contains(ev.Title, s) {
			n++
		}
	}
	return n
}

func match(id string) model.Match {
	return model.Match{Vuln: model.Vuln{ID: id, Severity: model.High}, Pkg: model.Package{Name: "openssl", Version: "1", Type: "deb", PURL: "pkg:deb/debian/openssl@1"}}
}

// A scanner that is away is no failure of the images: they wait for it, as
// many times as it takes, and the scans are said to be on hold.
func TestScannerAway(t *testing.T) {
	defer func(d time.Duration) { holdEvery = d }(holdEvery)
	holdEvery = time.Millisecond
	b := newBench(t)
	b.run("api", "web")
	away := fmt.Errorf("scanner: Post: connection refused%w", unavailable{})
	asked := 0
	b.scanner.sbom = func(string) ([]byte, error) { asked++; return nil, away }
	for range 2 * b.MaxAttempts {
		b.exec(`UPDATE images SET retry_at = now()`)
		if !b.scanNext() {
			t.Fatal("nothing to scan")
		}
		if !b.OnHold() {
			t.Fatal("not on hold")
		}
	}
	for _, name := range []string{"api", "web"} {
		var attempts int
		var failure *string
		if err := b.db.QueryRow(b.ctx, `SELECT attempts, error FROM images WHERE digest = $1`, "sha256:"+name).Scan(&attempts, &failure); err != nil {
			t.Fatal(err)
		}
		if st, _ := b.image(name); st != "pending" || attempts != 0 || failure != nil {
			t.Errorf("%s: %s after %d attempts, error %v", name, st, attempts, failure)
		}
	}
	if asked != 2*b.MaxAttempts || b.events("failed") != 0 {
		t.Errorf("asked %d times, %d failures announced", asked, b.events("failed"))
	}

	// An error of the scanner about the image is one: the scans go on.
	b.exec(`UPDATE images SET retry_at = now()`)
	b.scanner.sbom = func(string) ([]byte, error) { return nil, errors.New("syft: manifest unknown") }
	b.scanNext()
	if b.OnHold() {
		t.Error("on hold after an answer of the scanner")
	}
	b.scanner.sbom = nil
	b.exec(`UPDATE images SET retry_at = now()`)
	for b.scanNext() {
	}
	for _, name := range []string{"api", "web"} {
		if st, _ := b.image(name); st != "scanned" {
			t.Errorf("%s once the scanner is back: %s", name, st)
		}
	}

	// The same for the vulnerability DB and the rematch: what is left waits for the next check.
	b.scanner.db = away
	if err := b.refreshDB(b.ctx, false); !errors.Is(err, scan.ErrUnavailable) || !b.OnHold() {
		t.Errorf("an update without a scanner: %v, on hold: %v", err, b.OnHold())
	}
	// An update that fails otherwise tells nothing: a scanner without a DB refuses the scans, and still tries.
	b.scanner.db = errors.New("grype db update: the mirror is away")
	if err := b.refreshDB(b.ctx, false); err == nil || !b.OnHold() {
		t.Errorf("an update that fails, with scans still refused: %v, on hold: %v", err, b.OnHold())
	}
	b.scanner.db = nil
	b.refresh(false)
	if b.OnHold() {
		t.Error("on hold after an update")
	}
	b.scanner.db = errors.New("grype db update: the mirror is away")
	if err := b.refreshDB(b.ctx, false); err == nil || b.OnHold() {
		t.Errorf("an update that fails, with scans that work: %v, on hold: %v", err, b.OnHold())
	}
	b.scanner.db = nil
	b.scanner.built = b.scanner.built.Add(24 * time.Hour)
	matched := 0
	b.scanner.match = func(string) ([]model.Match, error) { matched++; return nil, away }
	b.refresh(false)
	if matched != 1 || !b.OnHold() {
		t.Errorf("a rematch without a scanner: asked %d times, on hold: %v", matched, b.OnHold())
	}
	b.scanner.match = func(string) ([]model.Match, error) { matched++; return []model.Match{match("CVE-2099-0003")}, nil }
	b.refresh(false)
	if matched != 3 || b.OnHold() {
		t.Errorf("the next check: asked %d times, on hold: %v", matched, b.OnHold())
	}
	for _, name := range []string{"api", "web"} {
		if _, built := b.image(name); !built.Equal(b.scanner.built) {
			t.Errorf("%s: matched against the DB of %s", name, built)
		}
	}
}

// Without a scanner to ask, the SBOMs to make again wait with the rest.
func TestOutdatedSBOMsAway(t *testing.T) {
	b := newBench(t)
	b.refresh(false)
	b.scanner.sbom = func(string) ([]byte, error) {
		return []byte(`{"artifacts":[{"id":"1","foundBy":"go-module-binary-cataloger"}]}`), nil
	}
	b.run("api", "web")
	for b.scanNext() {
	}
	b.exec(`UPDATE images SET sbom_version = 1`)
	asked := 0
	b.scanner.sbom = func(string) ([]byte, error) { asked++; return nil, fmt.Errorf("scanner: Post%w", unavailable{}) }
	if b.refreshSBOM(b.ctx) || !b.OnHold() || asked != 1 {
		t.Errorf("went on without a scanner: asked %d times, on hold: %v", asked, b.OnHold())
	}
	for _, name := range []string{"api", "web"} {
		if st, _ := b.image(name); st != "scanned" {
			t.Errorf("%s meanwhile: %s", name, st)
		}
	}
	// The one that was asked for is not put off for hours, as after a scan that failed.
	var late int
	if err := b.db.QueryRow(b.ctx, `SELECT count(*) FROM images WHERE retry_at > now() + interval '1 minute'`).Scan(&late); err != nil || late != 0 {
		t.Errorf("%d images put off for more than a minute, %v", late, err)
	}
}

// The scans wait for a first vulnerability DB, and say so; then the checks
// come sooner while there is no scanner to ask.
func TestOnHold(t *testing.T) {
	defer func(d time.Duration) { holdEvery = d }(holdEvery)
	holdEvery = time.Millisecond
	b := newBench(t)
	b.RematchEvery = time.Hour
	b.scanner.noDB.Store(true)
	ctx, cancel := context.WithCancel(b.ctx)
	done := make(chan struct{})
	go func() { b.Run(ctx); close(done) }()
	until := func(onHold bool) {
		t.Helper()
		for range 2000 {
			if b.OnHold() == onHold {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("on hold: %v, want %v", b.OnHold(), onHold)
	}
	until(true)
	for range 20 { // it stays so, try after try
		if !b.OnHold() {
			t.Fatal("no longer on hold, and still without a DB")
		}
		time.Sleep(time.Millisecond)
	}
	b.scanner.noDB.Store(false)
	until(false)
	cancel()
	<-done

	if got := b.checkEvery(); got != time.Hour {
		t.Errorf("the next check, with a scanner: in %s", got)
	}
	b.away(fmt.Errorf("scanner: Post%w", unavailable{}))
	if got := b.checkEvery(); got != holdEvery {
		t.Errorf("the next check, without a scanner: in %s", got)
	}
	b.RematchEvery = time.Microsecond // the demo checks more often than that
	if got := b.checkEvery(); got != time.Microsecond {
		t.Errorf("the next check of a demo: in %s", got)
	}
}

// unavailable is what scan.Remote answers when its scanner could not be asked.
type unavailable struct{}

func (unavailable) Error() string        { return "" }
func (unavailable) Is(target error) bool { return target == scan.ErrUnavailable }

// An image whose results cannot be saved goes back in the queue.
func TestScanNotSaved(t *testing.T) {
	b := newBench(t)
	b.run("api")
	b.scanner.match = func(string) ([]model.Match, error) {
		m := match("CVE-2099-0001")
		m.Location = "\x00" // PostgreSQL refuses it: the save fails
		return []model.Match{m}, nil
	}
	b.scanNext()
	if st, _ := b.image("api"); st != "pending" {
		t.Fatalf("after a failed save: %s, want pending", st)
	}
	ds, err := b.Store.Dataset(b.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if e := ds.ImageErrors["sha256:api"]; e.Attempts != 1 || !strings.Contains(e.Error, "could not be saved") {
		t.Errorf("error shown: %+v", e)
	}

	b.scanner.match = func(string) ([]model.Match, error) { return []model.Match{match("CVE-2099-0001")}, nil }
	if b.scanNext() {
		t.Error("retried without waiting")
	}
	b.exec(`UPDATE images SET retry_at = now()`)
	b.scanNext()
	if st, built := b.image("api"); st != "scanned" || !built.Equal(b.scanner.built) {
		t.Errorf("after the retry: %s, %s", st, built)
	}
}

// An image marked as being scanned that no loop scans (its outcome could not
// even be recorded) goes back in the queue; the ones being scanned stay.
func TestRequeueLost(t *testing.T) {
	b := newBench(t)
	b.run("api", "web")
	first, _, _, _ := b.claim(b.ctx)
	second, _, _, _ := b.claim(b.ctx)
	b.unclaim(second)
	b.requeueLost(b.ctx)
	got := map[string]string{}
	for _, n := range []string{"api", "web"} {
		got["sha256:"+n], _ = b.image(n)
	}
	if got[first] != "scanning" || got[second] != "pending" {
		t.Errorf("%s still scanned, %s lost: %v", first, second, got)
	}
}

// An image whose rematch fails is rematched at the next check, without a new
// DB; so is an image that did not run during the update.
func TestRematchLeftovers(t *testing.T) {
	b := newBench(t)
	b.refresh(false)
	b.run("api", "web", "job")
	for b.scanNext() {
	}
	before := b.scanner.built
	if err := b.Store.ApplyInventory(b.ctx, store.InventoryChange{Removed: []model.Container{container("job")}}); err != nil {
		t.Fatal(err)
	}

	b.scanner.built = before.Add(24 * time.Hour)
	b.scanner.match = func(ref string) ([]model.Match, error) {
		if ref == "web" {
			return nil, errors.New("grype was killed")
		}
		return []model.Match{match("CVE-2099-0002")}, nil
	}
	b.refresh(false)
	for name, want := range map[string]time.Time{"api": b.scanner.built, "web": before, "job": before} {
		if _, built := b.image(name); !built.Equal(want) {
			t.Errorf("%s after the update: matched against %s, want %s", name, built, want)
		}
	}

	b.run("job")
	rematched := []string{}
	b.scanner.match = func(ref string) ([]model.Match, error) {
		rematched = append(rematched, ref)
		return []model.Match{match("CVE-2099-0002")}, nil
	}
	b.refresh(false)
	if len(rematched) != 2 {
		t.Errorf("rematched at the next check: %v, want web and job", rematched)
	}
	for _, name := range []string{"web", "job"} {
		if _, built := b.image(name); !built.Equal(b.scanner.built) {
			t.Errorf("%s left behind: %s", name, built)
		}
	}
	b.refresh(false)
	if len(rematched) != 2 {
		t.Errorf("rematched again without a reason: %v", rematched)
	}
	if n := b.events("Vulnerability DB updated"); n != 1 {
		t.Errorf("%d DB update events, want 1", n)
	}
	if n := b.events("New CVEs published"); n != 2 {
		t.Errorf("%d events about new CVEs, want one per check that found some", n)
	}
}

// A vulnerability gone from one image but not from the others still applies.
func TestNoLongerApply(t *testing.T) {
	b := newBench(t)
	b.refresh(false)
	b.run("api", "web")
	b.scanner.match = func(string) ([]model.Match, error) {
		return []model.Match{match("CVE-2099-0001"), match("CVE-2099-0002"), match("CVE-2099-0003")}, nil
	}
	for b.scanNext() {
	}
	update := func(left map[string][]model.Match) {
		b.scanner.built = b.scanner.built.Add(24 * time.Hour)
		b.scanner.match = func(ref string) ([]model.Match, error) { return left[ref], nil }
		b.refresh(false)
	}
	update(map[string][]model.Match{"api": {match("CVE-2099-0002")}, "web": {match("CVE-2099-0001"), match("CVE-2099-0002")}})
	if b.events("1 vulnerability no longer apply") != 1 { // CVE-2099-0003
		t.Error("the one that no image has anymore")
	}
	update(map[string][]model.Match{"api": {match("CVE-2099-0002")}, "web": {match("CVE-2099-0001")}})
	if n := b.events("no longer apply"); n != 1 {
		t.Errorf("%d events, want none for the one that api still has", n-1)
	}
}

// New matching rules rematch every image once, and again the ones that failed.
func TestNewMatchRules(t *testing.T) {
	b := newBench(t)
	b.refresh(false)
	b.run("api", "web")
	for b.scanNext() {
	}
	rules := func(version string) bool {
		changed, err := b.Store.SetMatchRules(b.ctx, version)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	if !rules("1") || rules("1") || !rules("2") {
		t.Fatal("a change of rules is seen once")
	}
	calls := 0
	b.scanner.match = func(ref string) ([]model.Match, error) {
		if calls++; ref == "web" && calls <= 2 {
			return nil, errors.New("grype was killed")
		}
		return nil, nil
	}
	b.refresh(true)
	if calls != 2 || b.events("Matching rules updated: 1 image rematched") != 1 {
		t.Errorf("%d images matched with the new rules", calls)
	}
	b.refresh(false)
	if _, built := b.image("web"); calls != 3 || !built.Equal(b.scanner.built) {
		t.Errorf("the failed one: %d matches, DB %s", calls, built)
	}
}

// Two distributions rate the same CVE differently. While a new DB that changes
// nothing is matched image after image, no number moves, and no history point
// is written.
func TestRematchKeepsNumbers(t *testing.T) {
	b := newBench(t)
	b.refresh(false)
	b.run("debian", "ubuntu", "redhat")
	ratings := map[string]model.Severity{"debian": model.Low, "ubuntu": model.Critical, "redhat": model.High}
	b.scanner.match = func(ref string) ([]model.Match, error) {
		m := match("CVE-2099-0001")
		m.Vuln.Severity, m.FixedIn = ratings[ref], []string{"2"}
		return []model.Match{m}, nil
	}
	for b.scanNext() {
	}
	numbers := func() (model.Summary, []model.HistoryFact) {
		t.Helper()
		ds, err := b.Store.Dataset(b.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return view.Summary(ds, "prod", view.Findings(ds, "prod")), view.HistoryFacts(ds, "prod")
	}
	before, facts := numbers()
	if before.CriticalFixable != 1 || len(facts) != 3 {
		t.Fatalf("before: %+v, %d facts", before, len(facts))
	}
	inner, steps := b.scanner.match, 0
	b.scanner.match = func(ref string) ([]model.Match, error) {
		steps++
		if sum, fs := numbers(); !reflect.DeepEqual(sum, before) || !reflect.DeepEqual(fs, facts) {
			t.Errorf("before matching %s: %+v, was %+v", ref, sum, before)
		}
		return inner(ref)
	}
	b.scanner.built = b.scanner.built.Add(24 * time.Hour)
	b.refresh(false)
	if after, fs := numbers(); steps != 3 || !reflect.DeepEqual(after, before) || !reflect.DeepEqual(fs, facts) {
		t.Errorf("after %d images: %+v, was %+v", steps, after, before)
	}
}

// After an upgrade, the images with Go binaries are scanned again, once, and
// nothing shows but what it changes: they stay scanned meanwhile, and keep what
// they have when the scan fails.
func TestOutdatedSBOMs(t *testing.T) {
	b := newBench(t)
	b.refresh(false)
	goBinary := func(v string) string {
		return `{"artifacts":[{"id":"1","foundBy":"go-module-binary-cataloger"}],"v":"` + v + `"}`
	}
	old := map[string]string{"api": goBinary("api"), "gone": goBinary("gone"), "web": `{"artifacts":[{"id":"1","foundBy":"dpkg-db-cataloger"}]}`}
	b.scanner.sbom = func(ref string) ([]byte, error) { return []byte(old[ref]), nil }
	b.scanner.match = func(sbom string) ([]model.Match, error) {
		switch {
		case strings.Contains(sbom, "new"):
			return []model.Match{match("CVE-2099-0001")}, nil
		case strings.Contains(sbom, "api"): // the second one is not linked: the new SBOM tells
			return []model.Match{match("CVE-2099-0001"), match("CVE-2099-0002")}, nil
		}
		return []model.Match{match("CVE-2099-0001"), match("CVE-2099-0003")}, nil
	}
	b.run("api", "gone", "web")
	for b.scanNext() {
	}
	if b.refreshSBOM(b.ctx) {
		t.Fatal("a fresh install has nothing to scan again")
	}
	b.exec(`UPDATE images SET sbom_version = 1`)
	before := b.events("")

	var scanned []string
	b.scanner.sbom = func(ref string) ([]byte, error) {
		scanned = append(scanned, ref)
		if st, _ := b.image(ref); st != "scanned" {
			t.Errorf("%s shows as %s meanwhile", ref, st)
		}
		if ref == "gone" {
			return nil, errors.New("manifest unknown")
		}
		return []byte(goBinary("new")), nil
	}
	rounds := 0
	for b.refreshSBOM(b.ctx) {
		if rounds++; rounds > 10 {
			t.Fatal("never ends")
		}
	}
	if slices.Sort(scanned); !slices.Equal(scanned, []string{"api", "gone"}) {
		t.Errorf("scanned again: %v", scanned)
	}
	ds, err := b.Store.Dataset(b.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{"api": 1, "gone": 2, "web": 2} {
		if n := len(ds.Findings["sha256:"+name]); n != want {
			t.Errorf("%s has %d findings, want %d", name, n, want)
		}
		if st, _ := b.image(name); st != "scanned" {
			t.Errorf("%s: %s", name, st)
		}
	}
	if len(ds.ImageErrors) != 0 {
		t.Errorf("errors shown: %v", ds.ImageErrors)
	}
	if sbom, err := b.Store.SBOM(b.ctx, "sha256:api"); err != nil || string(sbom) != goBinary("new") {
		t.Errorf("stored sbom: %s %v", sbom, err)
	}
	if n := b.events("") - before; n != 2 || b.events("the functions they link: 1 vulnerability no longer apply") != 1 || b.events("the functions they link: 1 image") != 1 {
		t.Errorf("%d events, want what changed and the end", n)
	}

	// The failed one is tried again later, the others never.
	scanned = nil
	if b.refreshSBOM(b.ctx) {
		t.Error("tried again right away")
	}
	b.exec(`UPDATE images SET retry_at = now()`)
	for b.refreshSBOM(b.ctx) {
		b.exec(`UPDATE images SET retry_at = now() + interval '1 hour'`)
	}
	if !slices.Equal(scanned, []string{"gone"}) {
		t.Errorf("later: %v", scanned)
	}
	if n := b.events("") - before; n != 2 {
		t.Errorf("%d events in the end, want no more than the first time", n)
	}
}

// An image is either scanned again or rematched, not both at once: the last one
// to finish would put back the findings of the other SBOM.
func TestRefreshAndRematch(t *testing.T) {
	b := newBench(t)
	b.refresh(false)
	sbom := func(v string) []byte {
		return []byte(`{"artifacts":[{"foundBy":"go-module-binary-cataloger"}],"v":"` + v + `"}`)
	}
	b.scanner.sbom = func(string) ([]byte, error) { return sbom("old"), nil }
	b.run("api")
	b.scanNext()
	b.exec(`UPDATE images SET sbom_version = 1`)

	var matched []string
	b.scanner.match = func(s string) ([]model.Match, error) {
		matched = append(matched, s)
		return nil, nil
	}
	b.scanner.sbom = func(string) ([]byte, error) { // a new DB while the image is pulled
		b.scanner.built = b.scanner.built.Add(24 * time.Hour)
		b.refresh(false)
		return sbom("new"), nil
	}
	b.refreshSBOM(b.ctx)
	if want := []string{string(sbom("new"))}; !slices.Equal(matched, want) {
		t.Errorf("matched %v, want %v", matched, want)
	}

	// The other way round: left alone while it is rematched.
	b.exec(`UPDATE images SET sbom_version = 1`)
	b.scanner.built = b.scanner.built.Add(24 * time.Hour)
	b.scanner.match = func(string) ([]model.Match, error) {
		if b.refreshSBOM(b.ctx) {
			t.Error("scanned again during its rematch")
		}
		return nil, nil
	}
	b.refresh(false)
	b.scanner.match = func(string) ([]model.Match, error) { return nil, nil }
	b.scanner.sbom = func(string) ([]byte, error) { return sbom("new"), nil }
	if !b.refreshSBOM(b.ctx) {
		t.Error("forgotten after its rematch")
	}
}

// Without a DB build time in grype's output, an image counts as matched
// against the DB in use, not as a leftover at every check.
func TestUnknownBuild(t *testing.T) {
	b := newBench(t)
	b.refresh(false)
	b.run("api")
	built := b.scanner.built
	b.scanner.built = time.Time{}
	b.scanNext()
	if _, got := b.image("api"); !got.Equal(built) {
		t.Errorf("matched against %s, want %s", got, built)
	}
}

// The packages of an image are listed after its scan, and from the stored SBOM
// for the ones scanned before.
func TestPackagesListed(t *testing.T) {
	b := newBench(t)
	b.scanner.sbom = func(ref string) ([]byte, error) {
		return fmt.Appendf(nil, `{"artifacts": [{"name": "lib-%s", "version": "1", "type": "npm"}]}`, ref), nil
	}
	b.run("api", "web")
	for b.scanNext() {
	}
	found := func() (names []string) {
		t.Helper()
		found, err := b.Store.SearchPackages(b.ctx, []string{"sha256:api", "sha256:web"}, store.PackageSearch{Text: "lib-", Packages: 10, Rows: 10, Timeout: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range found.Hits {
			names = append(names, h.Name)
		}
		return names
	}
	if got := found(); !slices.Equal(got, []string{"lib-api", "lib-web"}) {
		t.Fatalf("after the scans: %v", got)
	}
	// As a release without the table left them.
	if _, err := b.db.Exec(b.ctx, `TRUNCATE packages; UPDATE images SET packages_version = 0`); err != nil {
		t.Fatal(err)
	}
	b.hold("sha256:web") // being scanned
	b.backfillPackages(b.ctx)
	if got := found(); !slices.Equal(got, []string{"lib-api"}) {
		t.Errorf("while web is scanned: %v", got)
	}
	b.unclaim("sha256:web")
	b.backfillPackages(b.ctx)
	if got := found(); !slices.Equal(got, []string{"lib-api", "lib-web"}) || len(b.scanning) != 0 {
		t.Errorf("after the backfill: %v, %v held", got, b.scanning)
	}
}

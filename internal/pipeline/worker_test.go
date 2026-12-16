package pipeline

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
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
	match func(ref string) ([]model.Match, error)
}

func (s *stubScanner) SBOM(_ context.Context, ref string) ([]byte, error) { return []byte(ref), nil }

func (s *stubScanner) Match(_ context.Context, sbom []byte) (scan.Result, error) {
	m, err := s.match(string(sbom))
	return scan.Result{Matches: m, DBBuilt: s.built}, err
}

func (s *stubScanner) UpdateDB(context.Context) (time.Time, error) { return s.built, nil }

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

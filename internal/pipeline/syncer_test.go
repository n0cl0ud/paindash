package pipeline

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// stubSource is an inventory that a test changes between two syncs.
type stubSource struct {
	containers []model.Container
	cronJobs   map[string]bool // the ones that exist, by name
}

func (s *stubSource) Name() string { return "stub" }

func (s *stubSource) Snapshot(context.Context) ([]model.Container, error) { return s.containers, nil }

func (s *stubSource) BetweenRuns(c model.Container) bool {
	return c.Kind == "CronJob" && s.cronJobs[c.Name]
}

func cronJob(name, digest string) model.Container {
	c := container(name)
	c.Kind, c.Image, c.Digest, c.Ref = "CronJob", name+":"+digest, "sha256:"+digest, name+"@sha256:"+digest
	return c
}

// The pods of a CronJob live a minute: its last image stays in the inventory
// between two runs, until it runs a newer one or is deleted.
func TestCronJobBetweenRuns(t *testing.T) {
	b := newBench(t)
	src := &stubSource{cronJobs: map[string]bool{"export": true}}
	s := &Syncer{Source: src, Store: b.Store, Hub: b.Hub, Emit: b.Emit, Log: b.Log, Grace: time.Minute}
	sync := func(cs ...model.Container) []string {
		t.Helper()
		src.containers = append([]model.Container{container("api")}, cs...)
		if err := s.Sync(b.ctx); err != nil {
			t.Fatal(err)
		}
		got, err := b.Store.Containers(b.ctx)
		if err != nil {
			t.Fatal(err)
		}
		var images []string
		for _, c := range got {
			if c.Kind == "CronJob" {
				images = append(images, c.Image)
			}
		}
		slices.Sort(images)
		return images
	}
	for _, step := range []struct {
		what string
		runs []model.Container
		want []string
	}{
		{"before its first run", nil, nil},
		{"runs", []model.Container{cronJob("export", "v1")}, []string{"export:v1"}},
		{"between two runs", nil, []string{"export:v1"}},
		{"still", nil, []string{"export:v1"}},
		{"runs the same image", []model.Container{cronJob("export", "v1")}, []string{"export:v1"}},
		{"runs a newer image", []model.Container{cronJob("export", "v2")}, []string{"export:v2"}},
		{"between two runs of it", nil, []string{"export:v2"}},
		{"two jobs at the same time", []model.Container{cronJob("export", "v2"), cronJob("export", "v3")}, []string{"export:v2", "export:v3"}},
		{"both ended: the newest", nil, []string{"export:v3"}},
	} {
		if got := sync(step.runs...); !slices.Equal(got, step.want) {
			t.Errorf("%s: %v, want %v", step.what, got, step.want)
		}
	}
	if n := b.events("export"); n != 3 { // v1, v2, v3: nothing at each run
		t.Errorf("%d events about it, want one per image", n)
	}
	src.cronJobs = nil
	if got := sync(); len(got) != 0 {
		t.Errorf("deleted: %v", got)
	}

	// A workload of another kind goes with its last pod.
	src.containers = nil
	if err := s.Sync(b.ctx); err != nil {
		t.Fatal(err)
	}
	src.containers = []model.Container{container("web")}
	if err := s.Sync(b.ctx); err != nil {
		t.Fatal(err)
	}
	if cs, err := b.Store.Containers(b.ctx); err != nil || len(cs) != 1 || cs[0].Name != "web" {
		t.Errorf("%+v %v", cs, err)
	}
}

// An exception is announced once before it expires, while it can be renewed,
// then once when it did.
func TestExceptionExpiryAnnounced(t *testing.T) {
	b := newBench(t)
	s := &Syncer{Store: b.Store, Hub: b.Hub, Emit: b.Emit, Log: b.Log}
	const day = 24 * time.Hour
	ids := map[string]int64{}
	for name, left := range map[string]time.Duration{"long": 60 * day, "short": 10 * day, "revoked": 60 * day} {
		e, err := b.Store.AddException(b.ctx, model.Exception{VulnID: "CVE-2099-0001", Package: name, Justification: "component_not_present", Author: "alice", ExpiresAt: time.Now().Add(left)})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = e.ID
	}
	announced := func(left time.Duration, names ...string) []string {
		t.Helper()
		for _, name := range names {
			if _, err := b.db.Exec(b.ctx, `UPDATE exceptions SET expires_at = $2 WHERE id = $1`, ids[name], time.Now().Add(left)); err != nil {
				t.Fatal(err)
			}
		}
		before, err := b.Store.Events(b.ctx, "prod", 100)
		if err != nil {
			t.Fatal(err)
		}
		s.expireExceptions(b.ctx)
		s.expireExceptions(b.ctx)
		after, err := b.Store.Events(b.ctx, "prod", 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, ev := range after[:len(after)-len(before)] {
			out = append(out, string(ev.Type)+": "+ev.Title)
		}
		return out
	}
	if got := announced(0); len(got) != 0 { // the short one is known to be
		t.Errorf("right away: %v", got)
	}
	if got := announced(15*day, "long"); len(got) != 0 {
		t.Errorf("two weeks before, and a day: %v", got)
	}
	if _, _, err := b.Store.RevokeException(b.ctx, ids["revoked"], "alice", ""); err != nil {
		t.Fatal(err)
	}
	// Not told while the event cannot be recorded, and told once it can.
	if _, err := b.db.Exec(b.ctx, `ALTER TABLE events RENAME TO events_away`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(b.ctx, `UPDATE exceptions SET expires_at = $2 WHERE id = $1`, ids["long"], time.Now().Add(13*day)); err != nil {
		t.Fatal(err)
	}
	s.expireExceptions(b.ctx)
	if _, err := b.db.Exec(b.ctx, `ALTER TABLE events_away RENAME TO events`); err != nil {
		t.Fatal(err)
	}
	want := "exception_expiring: Exception expires on " + time.Now().Add(13*day).UTC().Format("Jan 2, 2006") + ": CVE-2099-0001 in long"
	if got := announced(13*day, "long", "revoked"); !slices.Equal(got, []string{want}) {
		t.Errorf("got %v, want %s", got, want)
	}
	// Revoked after it was read, told already, or gone: nothing to tell.
	for _, id := range []int64{ids["revoked"], ids["long"], 0} {
		if told, err := b.Store.AnnounceException(b.ctx, id, false, []model.LiveEvent{{Env: "prod", Type: model.EventExceptionSoon, Title: "again"}}); told || err != nil {
			t.Errorf("exception %d: told %t, %v", id, told, err)
		}
	}
	if got := announced(-time.Minute, "long", "revoked"); !slices.Equal(got, []string{"exception_expired: Exception expired: CVE-2099-0001 in long is back in the lists"}) {
		t.Errorf("expired: %v", got)
	}
}

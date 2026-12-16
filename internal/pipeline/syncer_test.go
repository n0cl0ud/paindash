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

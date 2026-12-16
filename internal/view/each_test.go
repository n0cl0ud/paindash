package view_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/demo"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/view"
)

// One pass over an env gives each workload what its own page shows.
func TestEachWorkload(t *testing.T) {
	ds, err := demo.Dataset(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ds.Exceptions = []model.Exception{{VulnID: "CVE-2099-0003", Package: "netty-codec-http", Namespace: "checkout", ExpiresAt: time.Now().Add(time.Hour)}}
	chain, fp := []string{"dev", "test", "prod"}, view.FirstParty{Owners: []string{"acme"}, Registries: []string{demo.Registry}}
	for _, env := range []string{"prod", "test", "dev", "ops"} {
		n, total := 0, len(view.Workloads(ds, env))
		for got := range view.EachWorkload(ds, env, chain, fp) {
			n++
			w := got.Workload
			sds := view.Scope(ds, nil, []string{w.Namespace + "/" + w.Name}, nil)
			fs := view.Findings(sds, env)
			view.KeepPromotions(fs, env, chain)
			want := view.Detail(ds, w.WorkloadRef, fs, view.WorkloadsFrom(sds, env, fs), fp)
			want.Workload.Counts, want.Workload.KEV, want.Workload.Fixable, want.Workload.LastChangeAt = nil, 0, 0, time.Time{}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s:\n got %+v\nwant %+v", env, w.Name, got, want)
			}
		}
		if n != total || n == 0 {
			t.Errorf("%s: %d workloads, want %d", env, n, total)
		}
	}
	for range view.EachWorkload(ds, "prod", chain, fp) {
		break // stops when asked to
	}
}

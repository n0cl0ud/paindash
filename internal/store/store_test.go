package store_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/store/storetest"
)

func container(env, name, digest string) model.Container {
	return model.Container{Env: env, Container: "app", Image: name + ":1", Ref: name + "@" + digest, Digest: digest, Exposure: model.ExposureNone,
		WorkloadRef: model.WorkloadRef{Cluster: env + "-1", Namespace: "shop", Kind: "Deployment", Name: name}}
}

func apply(t *testing.T, st *store.Store, added, removed []model.Container) {
	t.Helper()
	if err := st.ApplyInventory(context.Background(), store.InventoryChange{Added: added, Removed: removed}); err != nil {
		t.Fatal(err)
	}
}

// Opening a database twice runs each migration once, and keeps its secrets.
func TestReopen(t *testing.T) {
	ctx, url := context.Background(), storetest.URL(t)
	var keys [][]byte
	for range 2 {
		st, err := store.Open(ctx, url, 2)
		if err != nil {
			t.Fatal(err)
		}
		key, err := st.Secret(ctx, "session", 32)
		if err != nil || len(key) != 32 {
			t.Fatalf("secret: %d bytes, %v", len(key), err)
		}
		keys = append(keys, key)
		st.Close()
	}
	if !bytes.Equal(keys[0], keys[1]) {
		t.Error("the secret changed: every session would end at a restart")
	}
}

// The images of the first env are scanned first, then the oldest ones; a
// failing image waits, then is given up on, then gets a fresh budget.
func TestScanQueue(t *testing.T) {
	ctx, url := context.Background(), storetest.URL(t)
	st, err := store.Open(ctx, url, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	apply(t, st, []model.Container{container("dev", "old", "sha256:old")}, nil)
	apply(t, st, []model.Container{container("dev", "new", "sha256:new"), container("prod", "api", "sha256:api")}, nil)

	claim := func() string {
		t.Helper()
		digest, _, _, _, err := st.ClaimImage(ctx, "prod")
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	if got := []string{claim(), claim(), claim(), claim()}; !slices.Equal(got, []string{"sha256:api", "sha256:old", "sha256:new", ""}) {
		t.Errorf("order: %q", got)
	}

	for attempt := 1; attempt <= 3; attempt++ {
		final, err := st.FailScan(ctx, "sha256:api", "denied", 3)
		if err != nil || final != (attempt == 3) {
			t.Fatalf("attempt %d: final %v, %v", attempt, final, err)
		}
		if claim() != "" {
			t.Errorf("attempt %d: retried at once", attempt)
		}
		if _, err := db.Exec(ctx, `UPDATE images SET retry_at = now()`); err != nil {
			t.Fatal(err)
		}
		if got := claim(); (got == "sha256:api") == final {
			t.Errorf("attempt %d (final: %v): claimed %q", attempt, final, got)
		}
	}
	if n, err := st.RetryFailed(ctx); err != nil || n != 1 || claim() != "sha256:api" {
		t.Errorf("fresh budget: %d images, %v", n, err)
	}
}

func TestSaveMatches(t *testing.T) {
	ctx, st := context.Background(), storetest.Open(t)
	apply(t, st, []model.Container{container("prod", "api", "sha256:api")}, nil)
	match := func(id, pkg string) model.Match {
		return model.Match{Vuln: model.Vuln{ID: id, Severity: model.High}, Pkg: model.Package{Name: pkg, Version: "1", Type: "deb", PURL: "pkg:deb/" + pkg + "@1"}}
	}
	save := func(sbom []byte, ms ...model.Match) (added, removed []string) {
		t.Helper()
		ch, err := st.SaveMatches(ctx, "sha256:api", sbom, ms, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range ch.Added {
			added = append(added, v.ID)
		}
		for _, v := range ch.Removed {
			removed = append(removed, v.ID)
		}
		slices.Sort(added)
		return added, removed
	}

	if added, _ := save([]byte("sbom"), match("CVE-1", "openssl"), match("CVE-1", "libssl"), match("CVE-2", "zlib")); !slices.Equal(added, []string{"CVE-1", "CVE-2"}) {
		t.Errorf("first scan: added %v", added)
	}
	first, err := st.Dataset(ctx)
	if err != nil || len(first.Findings["sha256:api"]) != 3 {
		t.Fatalf("findings: %+v %v", first.Findings, err)
	}

	// A rematch keeps the SBOM and the date of the findings that stay.
	added, removed := save(nil, match("CVE-1", "openssl"), match("CVE-3", "zlib"))
	if !slices.Equal(added, []string{"CVE-3"}) || !slices.Equal(removed, []string{"CVE-2"}) {
		t.Errorf("rematch: added %v, removed %v", added, removed)
	}
	if sbom, err := st.SBOM(ctx, "sha256:api"); err != nil || string(sbom) != "sbom" {
		t.Errorf("sbom after a rematch: %q %v", sbom, err)
	}
	second, err := st.Dataset(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := func(ds *model.Dataset) time.Time {
		for _, f := range ds.Findings["sha256:api"] {
			if f.VulnID == "CVE-1" && f.Pkg.Name == "openssl" {
				return f.FirstSeen
			}
		}
		t.Fatal("CVE-1 in openssl is gone")
		return time.Time{}
	}
	if !seen(first).Equal(seen(second)) {
		t.Error("a finding that stays changed its first_seen")
	}
}

// Images that stopped running are pruned after the retention period only, and
// not when they run again.
func TestPrune(t *testing.T) {
	ctx, st := context.Background(), storetest.Open(t)
	api, web := container("prod", "api", "sha256:api"), container("prod", "web", "sha256:web")
	apply(t, st, []model.Container{api, web}, nil)
	apply(t, st, nil, []model.Container{api, web})
	prune := func(retention time.Duration) int64 {
		t.Helper()
		n, err := st.Prune(ctx, retention)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := prune(time.Hour); n != 0 {
		t.Errorf("%d images pruned before the retention period", n)
	}
	apply(t, st, []model.Container{web}, nil) // it runs again
	if n := prune(0); n != 1 {
		t.Errorf("%d images pruned, want the one that stopped", n)
	}
	if ok, err := st.ImageScanned(ctx, "sha256:web"); err != nil || ok {
		t.Errorf("web: %v %v", ok, err)
	}
	if ds, err := st.Dataset(ctx); err != nil || ds.ImageStatus["sha256:web"] != "pending" {
		t.Errorf("web was pruned while it runs: %+v %v", ds.ImageStatus, err)
	}
}

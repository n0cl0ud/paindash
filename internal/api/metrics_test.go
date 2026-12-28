package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/store/storetest"
)

// A series emitted twice fails the whole scrape: two containers of a workload
// can have the same distribution.
func TestMetrics(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := storetest.Open(t)
	var cs []model.Container
	for _, name := range []string{"app", "sidecar", "proxy"} {
		d := "sha256:" + name
		cs = append(cs, model.Container{Env: "prod", Container: name, Image: name + ":1", Ref: name + "@" + d, Digest: d, Exposure: model.ExposureNone,
			WorkloadRef: model.WorkloadRef{Cluster: "prod-1", Namespace: "shop", Kind: "Deployment", Name: "api"}})
	}
	cs[1].Exposure = model.ExposureInternet
	if err := st.ApplyInventory(ctx, store.InventoryChange{Added: cs}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetState(ctx, store.StateExposure, "1"); err != nil {
		t.Fatal(err)
	}
	for i, res := range []model.ScanResult{{Distro: "debian 10.13", DistroEOL: true}, {Distro: "debian 10.13", DistroEOL: true}, {Distro: "debian 12.4"}} {
		v := model.Vuln{ID: "CVE-2099-0001", Severity: model.High}
		res.Matches = []model.Match{{Vuln: v, Pkg: model.Package{Name: "openssl", Version: "1.0.0", Type: "deb"}, Source: model.SourceOS}}
		if _, err := st.SaveMatches(ctx, cs[i].Digest, nil, res); err != nil {
			t.Fatal(err)
		}
	}
	soon := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	for _, e := range []model.Exception{{Package: "zlib", ExpiresAt: soon}, {Package: "zlib", ExpiresAt: soon.Add(-time.Hour)}, {Package: "zlib", ExpiresAt: soon}, // the same scope: one series
		{Package: "zlib", MaxVersion: "1.2", ExpiresAt: soon.Add(time.Hour)}, {Package: "zlib", Namespace: "shop", MaxVersion: "1.1", ExpiresAt: soon.Add(time.Minute)}, // the first one outlasts the other
		{Package: "zlib", Namespace: "shop", Workload: "api", ExpiresAt: soon.Add(2 * time.Hour)}, {Package: "curl", ExpiresAt: soon}, {Package: "bash", ExpiresAt: soon.Add(-72 * time.Hour)}} {
		e.VulnID, e.Justification = "CVE-2099-0002", "component_not_present"
		got, err := st.AddException(ctx, e)
		if err == nil && e.Package == "curl" {
			_, _, err = st.RevokeException(ctx, got.ID, "alice", "")
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	h := (&Server{Store: st, Hub: live.NewHub(), Envs: []string{"prod"}, Log: testServer(nil).Log,
		Skipped: func() map[string]int { return map[string]int{"registry": 2} }, ScansOnHold: func() bool { return true }}).MetricsHandler(ctx)
	var code int
	var body string
	for range 100 { // computed in the background
		if code, body = get(h, "/metrics"); code != http.StatusOK || strings.Contains(body, "paindash_metrics_computed_timestamp_seconds ") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	const workload = `cluster="prod-1",environment="prod",kind="Deployment",namespace="shop"`
	for _, want := range []string{
		`paindash_images{environment="prod",status="scanned"} 3`,
		`paindash_inventory_skipped_containers{reason="registry"} 2`,
		`paindash_scans_on_hold 1`,
		`paindash_vulnerabilities{environment="prod",severity="High"} 1`,
		`paindash_workload_vulnerabilities{` + workload + `,severity="High",workload="api"} 1`,
		`paindash_workload_eol{cluster="prod-1",distro="debian 10.13",environment="prod",kind="Deployment",namespace="shop",workload="api"} 1`,
		`paindash_workload_exposure{cluster="prod-1",environment="prod",exposure="internet",kind="Deployment",namespace="shop",workload="api"} 1`,
	} {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	for scope, at := range map[string]time.Time{
		`max_version="",namespace="",package="zlib",vulnerability="CVE-2099-0002",workload=""`:        soon,
		`max_version="1.2",namespace="",package="zlib",vulnerability="CVE-2099-0002",workload=""`:     soon.Add(time.Hour),
		`max_version="",namespace="shop",package="zlib",vulnerability="CVE-2099-0002",workload="api"`: soon.Add(2 * time.Hour),
	} {
		if want := `paindash_exception_expiry_timestamp_seconds{container="",` + scope + "} " + strconv.FormatFloat(float64(at.Unix()), 'g', -1, 64) + "\n"; !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if n := strings.Count(body, "\npaindash_exception_expiry_timestamp_seconds{"); n != 3 {
		t.Errorf("%d exceptions, want the 3 that end something", n)
	}
	if n := strings.Count(body, "\npaindash_workload_eol{"); n != 1 {
		t.Errorf("%d end-of-life series, want 1", n)
	}
}

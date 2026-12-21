package view

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// goRow is a vulnerability of a Go module, with functions: the ones that the
// binary links, or the ones of the advisory when it has none of them.
func goRow(vuln string, sev model.Severity, symbols ...string) model.FindingRow {
	return model.FindingRow{VulnID: vuln, Severity: sev, FixedIn: []string{"0.17.0"}, FixTarget: "0.17.0", FixState: model.Fixed, FirstSeen: time.Now(),
		Source: model.SourceBuildInfo, Location: "/app", Symbols: symbols, SymbolCount: len(symbols),
		Pkg: model.Package{Name: "golang.org/x/net", Version: "v0.10.0", Type: "go-module", PURL: "pkg:golang/golang.org/x/net@v0.10.0"}}
}

// linkedDataset has, besides the findings of dataset, vulnerabilities whose
// functions the Go binaries do not link: one known to be exploited that no
// image links, and one that prod links and test does not.
func linkedDataset() *model.Dataset {
	ds := dataset()
	ds.Containers = append(ds.Containers, model.Container{Env: "prod", Container: "worker", Image: "ghcr.io/acme/worker:1", Digest: "worker", Exposure: model.ExposureInternet,
		WorkloadRef: model.WorkloadRef{Cluster: "prod-1", Namespace: "orders", Kind: "Deployment", Name: "worker"}, FirstSeen: time.Now()})
	ds.ImageStatus["worker"] = "scanned"
	ds.Findings["old"] = append(ds.Findings["old"], goRow("CVE-5", model.High, "golang.org/x/net/http2.Transport.RoundTrip"))
	ds.NotLinked = map[string][]model.FindingRow{
		"old":    {goRow("CVE-4", model.Critical, "golang.org/x/net/html.Render", "golang.org/x/net/html.render1")},
		"worker": {goRow("CVE-4", model.Critical, "golang.org/x/net/html.Render", "golang.org/x/net/html.render1"), goRow("CVE-5", model.High, "golang.org/x/net/http2.Server.ServeConn")},
		"new":    {goRow("CVE-5", model.High, "golang.org/x/net/http2.Server.ServeConn")},
	}
	ds.Vulns["CVE-4"] = model.Vuln{ID: "CVE-4", Severity: model.Critical, KEV: ptr(true), Description: "known to be exploited"}
	ds.Vulns["CVE-5"] = model.Vuln{ID: "CVE-5", Severity: model.High, KEV: ptr(false)}
	return ds
}

// Without the rows that are not linked, as before they were kept.
func linkedOnly(ds *model.Dataset) *model.Dataset {
	only := *ds
	only.NotLinked = nil
	return &only
}

func TestNotLinked(t *testing.T) {
	ds := linkedDataset()
	type shown struct {
		linked     bool
		workloads  string
		symbols    string
		promotions int
	}
	list := func(fs []model.Finding) map[string]shown {
		t.Helper()
		out := map[string]shown{}
		for _, f := range fs {
			var ws []string
			for _, w := range f.Workloads {
				ws = append(ws, w.Name)
			}
			if _, twice := out[f.VulnID]; twice || f.Promotion == nil {
				t.Errorf("%s: twice in a list, or no list of promotions", f.VulnID)
			}
			out[f.VulnID] = shown{f.Linked, strings.Join(ws, " "), strings.Join(f.Symbols, " "), len(f.Promotion)}
		}
		return out
	}
	for name, tc := range map[string]struct {
		env  string
		got  map[string]shown
		want map[string]shown
	}{
		"the findings of prod": {"prod", list(Findings(ds, "prod")), map[string]shown{
			"CVE-1": {true, "api", "", 1}, "CVE-2": {true, "api", "", 0}, "CVE-3": {true, "api", "", 1},
			// test runs the same container without it: it does not link it there.
			"CVE-5": {true, "api", "golang.org/x/net/http2.Transport.RoundTrip", 1},
		}},
		"the ones that prod does not link": {"prod", list(NotLinked(ds, "prod")), map[string]shown{
			"CVE-4": {false, "api worker", "golang.org/x/net/html.Render golang.org/x/net/html.render1", 0},
			"CVE-5": {false, "worker", "golang.org/x/net/http2.Server.ServeConn", 0}, // linked by api, in the other list
		}},
		"the findings of test": {"test", list(Findings(ds, "test")), map[string]shown{"CVE-2": {true, "api", "", 0}}},
		"the ones that test does not link": {"test", list(NotLinked(ds, "test")), map[string]shown{
			"CVE-5": {false, "api", "golang.org/x/net/http2.Server.ServeConn", 0},
		}},
		"an env without any":   {"dev", list(NotLinked(ds, "dev")), map[string]shown{}},
		"a scope without them": {"prod", list(NotLinked(Scope(ds, nil, []string{"orders/none"}, nil), "prod")), map[string]shown{}},
		"a scope with one of them": {"prod", list(NotLinked(Scope(ds, nil, nil, []string{model.ExposureInternet}), "prod")), map[string]shown{
			"CVE-4": {false, "worker", "golang.org/x/net/html.Render golang.org/x/net/html.render1", 0},
			"CVE-5": {false, "worker", "golang.org/x/net/http2.Server.ServeConn", 0},
		}},
	} {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, tc.got, tc.want)
		}
	}

	// The one known to be exploited: first of its list, with what the UI says of it.
	nl := NotLinked(ds, "prod")
	if f := nl[0]; f.VulnID != "CVE-4" || !f.KEV || f.Severity != model.Critical || f.Exposure != model.ExposureInternet || f.SymbolCount != 2 ||
		f.Package.Version != "v0.10.0" || f.FixTargets["v0.10.0"] != "0.17.0" || f.Source != model.SourceBuildInfo || f.Description == "" {
		t.Errorf("%+v", f)
	}
	// An exception covers them like the others.
	ds.Exceptions = []model.Exception{{VulnID: "CVE-4", Package: "golang.org/x/net", ExpiresAt: time.Now().Add(time.Hour)}}
	if f := NotLinked(ds, "prod")[0]; f.VulnID != "CVE-4" || f.Exception == nil || (Filter{}).Match(f) || !(Filter{IncludeExcepted: true}).Match(f) {
		t.Errorf("under an exception: %+v", f)
	}
}

// Nothing counts the rows that are not linked, lists them among the findings
// to fix, nor writes them in the history: every other view is the one of the
// same dataset without them.
func TestNotLinkedCountNowhere(t *testing.T) {
	with := linkedDataset()
	without := linkedOnly(with)
	chain := []string{"dev", "test", "prod"}
	details := func(ds *model.Dataset, env string) (out []model.WorkloadDetail) {
		return slices.Collect(EachWorkload(ds, env, chain, FirstParty{Owners: []string{"acme"}}))
	}
	for _, env := range []string{"prod", "test", "dev"} {
		fs := Findings(with, env)
		for name, same := range map[string]bool{
			"findings":         reflect.DeepEqual(fs, Findings(without, env)),
			"workloads":        reflect.DeepEqual(Workloads(with, env), Workloads(without, env)),
			"workload details": reflect.DeepEqual(details(with, env), details(without, env)),
			"history facts":    reflect.DeepEqual(HistoryFacts(with, env), HistoryFacts(without, env)),
			"images":           reflect.DeepEqual(Images(with, env, []string{"scanned"}), Images(without, env, []string{"scanned"})),
		} {
			if !same {
				t.Errorf("%s: the %s changed with what is not linked", env, name)
			}
		}
		got, want := Summary(with, env, fs), Summary(without, env, fs)
		if n := map[string]int{"prod": 2, "test": 1}[env]; got.NotLinked != n || want.NotLinked != 0 {
			t.Errorf("%s: %d not linked, want %d (%d without them)", env, got.NotLinked, n, want.NotLinked)
		}
		if got.NotLinked = 0; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the summary changed:\n got %+v\nwant %+v", env, got, want)
		}
		for _, f := range fs {
			if !f.Linked || f.VulnID == "CVE-4" {
				t.Errorf("%s: %s among the findings, linked=%t", env, f.VulnID, f.Linked)
			}
		}
	}
	// To fix: the fixable ones and the ones known to be exploited.
	for name, flt := range map[string]Filter{"fixable": {Fixable: true}, "known to be exploited": {KEV: true}} {
		for _, f := range Findings(with, "prod") {
			if flt.Match(f) && f.VulnID == "CVE-4" {
				t.Errorf("%s: CVE-4 is to fix", name)
			}
		}
	}
	if kev := Summary(with, "prod", Findings(with, "prod")).KEV; kev != 1 {
		t.Errorf("%d known to be exploited in prod, want CVE-3 alone", kev)
	}
}

// What an OpenVEX document says of them: per vulnerability and functions, the
// images, each once, with the packages in them.
func TestNotLinkedVEX(t *testing.T) {
	ds := linkedDataset()
	for i := range ds.Containers {
		ds.Containers[i].Ref = "ghcr.io/acme/" + ds.Containers[i].Name + "@sha256:" + ds.Containers[i].Digest
	}
	ds.NotLinked["worker"][0].Pkg.PURL += "?arch=amd64" // no qualifier in a statement
	ds.NotLinked["worker"] = append(ds.NotLinked["worker"], model.FindingRow{VulnID: "CVE-4", Symbols: ds.NotLinked["worker"][0].Symbols, SymbolCount: 2,
		Pkg: model.Package{Name: "golang.org/x/net", Version: "v0.9.0", Type: "go-module", PURL: "pkg:golang/golang.org/x/net@v0.9.0"}})
	ds.NotLinked["new"][0].Symbols = []string{"golang.org/x/net/http2.Transport.RoundTrip"} // other functions for its version: another statement
	ds.NotLinked["none"] = []model.FindingRow{goRow("CVE-6", model.Low)}                    // of an image that does not run
	// The image of api links CVE-5 in one module, and not in another one: no statement, it is affected.
	ds.NotLinked["old"] = append(ds.NotLinked["old"], model.FindingRow{VulnID: "CVE-5", Symbols: []string{"golang.org/x/net/http2.Server.ServeConn"}, SymbolCount: 1,
		Pkg: model.Package{Name: "golang.org/x/net", Version: "v0.9.0", Type: "go-module", PURL: "pkg:golang/golang.org/x/net@v0.9.0"}})
	// The same package for two architectures: once.
	ds.NotLinked["worker"] = append(ds.NotLinked["worker"], model.FindingRow{VulnID: "CVE-4", Symbols: ds.NotLinked["worker"][0].Symbols, SymbolCount: 2,
		Pkg: model.Package{Name: "golang.org/x/net", Version: "v0.9.0", Type: "go-module", PURL: "pkg:golang/golang.org/x/net@v0.9.0?arch=arm64"}})
	// Not linked, but nobody could read which functions it lacks: nothing to state.
	ds.NotLinked["worker"] = append(ds.NotLinked["worker"], goRow("CVE-7", model.High))
	ds.Containers = append(ds.Containers, ds.Containers[0]) // the same image in another container
	var got []string
	for _, n := range NotLinkedVEX(ds) {
		line := n.VulnID + " " + strings.Join(n.Symbols, ",")
		for _, p := range n.Products {
			line += " | " + p.ID + " " + strings.Join(p.Subcomponents, ",")
		}
		if n.Since.IsZero() || n.SymbolCount != len(n.Symbols) {
			t.Errorf("%+v", n)
		}
		got = append(got, line)
	}
	want := []string{
		"CVE-4 golang.org/x/net/html.Render,golang.org/x/net/html.render1" +
			" | pkg:oci/api@old?repository_url=ghcr.io/acme/api pkg:golang/golang.org/x/net@v0.10.0" +
			" | pkg:oci/worker@worker?repository_url=ghcr.io/acme/worker pkg:golang/golang.org/x/net@v0.10.0,pkg:golang/golang.org/x/net@v0.9.0",
		"CVE-5 golang.org/x/net/http2.Server.ServeConn" +
			" | pkg:oci/worker@worker?repository_url=ghcr.io/acme/worker pkg:golang/golang.org/x/net@v0.10.0",
		"CVE-5 golang.org/x/net/http2.Transport.RoundTrip" +
			" | pkg:oci/api@new?repository_url=ghcr.io/acme/api pkg:golang/golang.org/x/net@v0.10.0",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(NotLinkedVEX(linkedOnly(ds))) != 0 {
		t.Error("statements without anything that is not linked")
	}
}

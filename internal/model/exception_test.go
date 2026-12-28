package model

import (
	"testing"
	"time"
)

func TestCovers(t *testing.T) {
	c := AffectedContainer{WorkloadRef: WorkloadRef{Cluster: "prod-1", Namespace: "shop", Kind: "Deployment", Name: "api"}, Container: "app", Versions: []string{"1.9.0", "1.10.0"}}
	for name, tc := range map[string]struct {
		change func(*Exception)
		want   bool
		scope  string
	}{
		"everywhere":                {func(*Exception) {}, true, ""},
		"its namespace":             {func(e *Exception) { e.Namespace = "shop" }, true, " (namespace shop)"},
		"another namespace":         {func(e *Exception) { e.Namespace = "ops" }, false, " (namespace ops)"},
		"its container":             {func(e *Exception) { e.Namespace, e.Workload, e.Container = "shop", "api", "app" }, true, " (shop/api, container app)"},
		"another container":         {func(e *Exception) { e.Namespace, e.Workload, e.Container = "shop", "api", "proxy" }, false, " (shop/api, container proxy)"},
		"up to what it has":         {func(e *Exception) { e.MaxVersion = "1.10.0" }, true, " (up to 1.10.0)"},
		"above what it has":         {func(e *Exception) { e.Namespace, e.MaxVersion = "shop", "2.0" }, true, " (namespace shop, up to 2.0)"},
		"one of its versions above": {func(e *Exception) { e.MaxVersion = "1.9.0" }, false, " (up to 1.9.0)"},
		"another package":           {func(e *Exception) { e.Package = "zlib" }, false, ""},
		"another vulnerability":     {func(e *Exception) { e.VulnID = "CVE-2" }, false, ""},
	} {
		e := Exception{VulnID: "CVE-1", Package: "openssl"}
		tc.change(&e)
		if got := e.Covers("CVE-1", "openssl", c); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
		if got := e.Scope(); got != tc.scope {
			t.Errorf("%s: scope %q", name, got)
		}
	}
	// A version that is not known could be any.
	if (Exception{VulnID: "CVE-1", Package: "openssl", MaxVersion: "1.0"}).Covers("CVE-1", "openssl", AffectedContainer{}) {
		t.Error("covers an unknown version")
	}
}

func TestExceptionOutlasts(t *testing.T) {
	now := time.Now()
	of := func(id int64, days int, ns, wl, container, upTo string) Exception {
		return Exception{ID: id, VulnID: "CVE-2099-0001", Package: "zlib", Namespace: ns, Workload: wl, Container: container, MaxVersion: upTo, ExpiresAt: now.AddDate(0, 0, days)}
	}
	old := of(1, 3, "shop", "web", "app", "1.9")
	other := of(2, 90, "shop", "web", "app", "1.9")
	other.Package = "zlib-ng"
	for name, c := range map[string]struct {
		e    Exception
		want bool
	}{
		"itself":               {old, false},
		"renewed":              {of(2, 90, "shop", "web", "app", "1.9"), true},
		"everywhere":           {of(2, 90, "", "", "", ""), true},
		"up to a later one":    {of(2, 90, "shop", "web", "app", "1.10"), true},
		"up to an older one":   {of(2, 90, "shop", "web", "app", "1.8"), false},
		"another namespace":    {of(2, 90, "pay", "web", "app", ""), false},
		"another workload":     {of(2, 90, "shop", "api", "app", ""), false},
		"another container":    {of(2, 90, "shop", "web", "proxy", ""), false},
		"another package":      {other, false},
		"shorter":              {of(2, 1, "", "", "", ""), false},
		"as long, made after":  {of(2, 3, "", "", "", ""), true},
		"as long, made before": {of(0, 3, "", "", "", ""), false},
	} {
		if got := c.e.Outlasts(old); got != c.want {
			t.Errorf("%s: %t, want %t", name, got, c.want)
		}
	}
	if of(2, 90, "shop", "web", "app", "1.9").Outlasts(of(1, 3, "shop", "web", "app", "")) {
		t.Error("up to a version outlasts any version")
	}
}

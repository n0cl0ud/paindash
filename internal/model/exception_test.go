package model

import "testing"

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

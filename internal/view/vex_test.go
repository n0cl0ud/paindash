package view

import (
	"reflect"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

func TestVEXProducts(t *testing.T) {
	at := func(ns, name, container, ref, digest string) model.Container {
		return model.Container{Env: "prod", WorkloadRef: model.WorkloadRef{Cluster: "prod-1", Namespace: ns, Kind: "Deployment", Name: name}, Container: container, Ref: ref, Digest: digest}
	}
	row := func(version, purl, typ string) model.FindingRow {
		return model.FindingRow{VulnID: "CVE-1", Pkg: model.Package{Name: "openssl", Version: version, Type: typ, PURL: purl}}
	}
	ds := &model.Dataset{
		Containers: []model.Container{
			at("shop", "api", "app", "ghcr.io/acme/API@sha256:aa", "sha256:aa"),
			at("shop", "web", "nginx", "nginx@sha256:bb", "sha256:bb"),
			at("ops", "web", "nginx", "docker.io/library/nginx@sha256:bb", "sha256:bb"),
			at("ops", "clean", "clean", "ghcr.io/acme/clean@sha256:cc", "sha256:cc"),
		},
		Findings: map[string][]model.FindingRow{
			"sha256:aa": {row("3.0.1-1", "pkg:deb/debian/openssl@3.0.1-1?arch=amd64&distro=debian-12", "deb"), row("3.1.0", "pkg:npm/%40acme/openssl@3.1.0", "npm"),
				{VulnID: "CVE-2", Pkg: model.Package{Name: "openssl", Version: "3.0.1-1", Type: "deb", PURL: "pkg:deb/debian/openssl@3.0.1-1"}}},
			"sha256:bb": {row("3.2.0-1", "pkg:deb/debian/openssl@3.2.0-1?arch=amd64", "deb")},
		},
	}
	const api, nginx = "pkg:oci/api@sha256%3Aaa?repository_url=ghcr.io/acme/API", "pkg:oci/nginx@sha256%3Abb?repository_url=docker.io/library/nginx"
	for name, tc := range map[string]struct {
		e    model.Exception
		want []VEXProduct
	}{
		"everywhere, any version: the package in any image": {model.Exception{},
			[]VEXProduct{{ID: "pkg:deb/debian/openssl"}, {ID: "pkg:npm/%40acme/openssl"}}},
		"up to a version: the ones that run": {model.Exception{MaxVersion: "3.1.0"},
			[]VEXProduct{{ID: "pkg:deb/debian/openssl@3.0.1-1"}, {ID: "pkg:npm/%40acme/openssl@3.1.0"}}},
		"an image that only runs there": {model.Exception{Namespace: "shop", Workload: "api"},
			[]VEXProduct{{ID: api, Subcomponents: []string{"pkg:deb/debian/openssl@3.0.1-1", "pkg:npm/%40acme/openssl@3.1.0"}}}},
		"one that also runs elsewhere is not excused": {model.Exception{Namespace: "ops"},
			[]VEXProduct{{ID: "pkg:deb/debian/openssl?k8s-namespace=ops"}}},
		"both": {model.Exception{Namespace: "shop"},
			[]VEXProduct{{ID: api, Subcomponents: []string{"pkg:deb/debian/openssl@3.0.1-1", "pkg:npm/%40acme/openssl@3.1.0"}},
				{ID: "pkg:deb/debian/openssl?k8s-namespace=shop"}, {ID: "pkg:npm/%40acme/openssl?k8s-namespace=shop"}}},
		"another container of the workload": {model.Exception{Namespace: "shop", Workload: "api", Container: "other"},
			[]VEXProduct{{ID: "pkg:generic/openssl?k8s-namespace=shop&k8s-workload=api&k8s-container=other"}}},
		"a part of its packages": {model.Exception{Namespace: "shop", Workload: "api", MaxVersion: "3.0.5"},
			[]VEXProduct{{ID: "pkg:deb/debian/openssl@3.0.1-1?k8s-namespace=shop&k8s-workload=api"}}},
	} {
		tc.e.VulnID, tc.e.Package = "CVE-1", "openssl"
		if got := VEXProducts(ds, ds, tc.e); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, tc.want)
		}
	}

	// For who reads a part of what runs: its images and its packages, and
	// nothing of the others but that an image of its own also runs elsewhere.
	part := func(containers ...int) *model.Dataset {
		p := &model.Dataset{Findings: map[string][]model.FindingRow{}}
		for _, i := range containers {
			c := ds.Containers[i]
			p.Containers, p.Findings[c.Digest] = append(p.Containers, c), ds.Findings[c.Digest]
		}
		return p
	}
	for name, tc := range map[string]struct {
		reads []int
		e     model.Exception
		want  []VEXProduct
	}{
		"everywhere, read from ops: the packages of ops": {[]int{2, 3}, model.Exception{},
			[]VEXProduct{{ID: "pkg:deb/debian/openssl"}}},
		"up to a version that ops does not run": {[]int{2, 3}, model.Exception{MaxVersion: "3.1.0"},
			[]VEXProduct{{ID: "pkg:generic/openssl"}}},
		"up to a version that the others do not run": {[]int{2, 3}, model.Exception{MaxVersion: "3.2.0-1"},
			[]VEXProduct{{ID: "pkg:deb/debian/openssl@3.2.0-1"}}},
		"a namespace, read by one workload: its image": {[]int{0}, model.Exception{Namespace: "shop"},
			[]VEXProduct{{ID: api, Subcomponents: []string{"pkg:deb/debian/openssl@3.0.1-1", "pkg:npm/%40acme/openssl@3.1.0"}}}},
		"a namespace, read by the workload whose image runs elsewhere": {[]int{1}, model.Exception{Namespace: "shop"},
			[]VEXProduct{{ID: "pkg:deb/debian/openssl?k8s-namespace=shop"}}},
		"a namespace, read by who has none of it": {[]int{3}, model.Exception{Namespace: "shop"},
			[]VEXProduct{{ID: "pkg:generic/openssl?k8s-namespace=shop"}}},
		"nothing read": {nil, model.Exception{},
			[]VEXProduct{{ID: "pkg:generic/openssl"}}},
	} {
		tc.e.VulnID, tc.e.Package = "CVE-1", "openssl"
		if got := VEXProducts(ds, part(tc.reads...), tc.e); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, tc.want)
		}
	}
	if got := packagePURL("pkg:npm/@acme/lib?x=1", false); got != "pkg:npm/@acme/lib" {
		t.Errorf("without a version: %s", got)
	}
	if got := VEXProducts(ds, ds, model.Exception{VulnID: "CVE-1", Package: "@acme/gone"}); !reflect.DeepEqual(got, []VEXProduct{{ID: "pkg:generic/@acme%2Fgone"}}) {
		t.Errorf("nothing runs with it: %+v", got)
	}
}

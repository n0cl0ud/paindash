package scan

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

// As syft reports the packages of the official images, and the distributions'
// own builds.
func TestAddUpstream(t *testing.T) {
	extra, err := ParseUpstream(`[{"name": "grafana(-enterprise)?", "marker": "grafana.com", "cpes": ["grafana:grafana"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ pkg, version, cpe string }{
		{`"name":"nginx","version":"1.25.3-1~bookworm","type":"deb","metadata":{"maintainer":"NGINX Packaging <nginx-packaging@f5.com>"}`, "1.25.3", "f5:nginx"},
		{`"name":"nginx","version":"2:1.30.9-1.el9.ngx","type":"rpm","metadata":{"vendor":"NGINX Packaging <nginx-packaging@f5.com>"}`, "1.30.9", "f5:nginx"},
		{`"name":"nginx","version":"1.25.3-r1","type":"apk","metadata":{"maintainer":"NGINX Packaging <nginx-packaging@f5.com>"}`, "1.25.3", "f5:nginx"},
		{`"name":"postgresql-16","version":"16.1-1.pgdg120+1","type":"deb","metadata":{"maintainer":"Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>"}`, "16.1", "postgresql:postgresql"},
		{`"name":"postgresql16-server","version":"16.9-3PGDG.rhel9","type":"rpm","metadata":{"vendor":"PostgreSQL Global Development Group"}`, "16.9", "postgresql:postgresql"},
		{`"name":"mariadb-server","version":"1:11.2.2+maria~ubu2204","type":"deb","metadata":{"maintainer":"MariaDB Developers <maria-developers@lists.launchpad.net>"}`, "11.2.2", "mariadb:mariadb"},
		{`"name":"MariaDB-server","version":"11.4.14-1.el9","type":"rpm","metadata":{"vendor":"MariaDB Foundation"}`, "11.4.14", "mariadb:mariadb"},
		{`"name":"mysql-community-server-minimal","version":"8.0.35-1.el8","type":"rpm","metadata":{"vendor":"Oracle and/or its affiliates"}`, "8.0.35", "oracle:mysql"},
		{`"name":"mongodb-org-server","version":"7.0.4","type":"deb","metadata":{"maintainer":"MongoDB Packaging <packaging@mongodb.com>"}`, "7.0.4", "mongodb:mongodb"},
		{`"name":"redis-server","version":"6:8.12.2-1rl1~bookworm1","type":"deb","metadata":{"maintainer":"Redis Ltd. <redis@redis.io>"}`, "8.12.2", "redis:redis"},
		{`"name":"nodejs","version":"20.1.0-1nodesource1","type":"deb","metadata":{"maintainer":"NodeSource Support <support@nodesource.com>"}`, "20.1.0", "nodejs:node.js"},
		{`"name":"nodejs","version":"2:20.9.0-1nodesource","type":"rpm","metadata":{"vendor":""}`, "20.9.0", "nodejs:node.js"},
		{`"name":"grafana","version":"11.0.0","type":"deb","metadata":{"maintainer":"contact@grafana.com"}`, "11.0.0", "grafana:grafana"},

		{`"name":"nginx","version":"1.22.1-9+deb12u1","type":"deb","metadata":{"maintainer":"Debian Nginx Maintainers <pkg-nginx-maintainers@alioth-lists.debian.net>"}`, "", ""},
		{`"name":"nginx","version":"1.24.0-r15","type":"apk","metadata":{"maintainer":"Jakub Jirutka <jakub@jirutka.cz>"}`, "", ""},
		{`"name":"postgresql-15","version":"15.5-0+deb12u1","type":"deb","metadata":{"maintainer":"Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>"}`, "", ""},
		{`"name":"postgresql-client-16","version":"16.1-1.pgdg120+1","type":"deb"`, "", ""}, // the CVEs are the server's
		{`"name":"nginx-module-xslt","version":"1.25.3-1~bookworm","type":"deb","metadata":{"maintainer":"NGINX Packaging <nginx-packaging@f5.com>"}`, "", ""},
		{`"name":"mariadb-server","version":"1:10.11.4-1~deb12u1","type":"deb","metadata":{"maintainer":"Debian MySQL Maintainers <pkg-mysql-maint@lists.alioth.debian.org>"}`, "", ""},
		{`"name":"nginx","version":"1.25.3","type":"binary","metadata":{"maintainer":"nginx-packaging@f5.com"}`, "", ""},
		{`"name":"nginx","version":"unknown","type":"deb","metadata":{"maintainer":"nginx-packaging@f5.com"}`, "", ""},
	} {
		sbom := `{"artifacts":[{"id":"0","name":"bash","version":"5.2","type":"deb","metadata":{"maintainer":["not","a","string"]}},{"id":"a1",` + tc.pkg + `}]}`
		d, err := decode([]byte(sbom))
		if err != nil {
			t.Fatal(err)
		}
		twins := d.addUpstream(slices.Concat(upstreams, extra))
		out, err := d.encode()
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Artifacts []struct {
				ID, Version, Type string
				CPEs              []struct{ CPE string }
				Locations         []any
			}
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		if tc.version == "" {
			if len(twins) != 0 || string(out) != sbom {
				t.Errorf("a twin for %s: %s", tc.pkg, out)
			}
			continue
		}
		if len(doc.Artifacts) != 3 || twins["upstream-a1"].ID != "a1" {
			t.Errorf("no twin for %s: %s", tc.pkg, out)
			continue
		}
		twin := doc.Artifacts[2]
		if twin.ID != "upstream-a1" || twin.Version != tc.version || twin.Type != "binary" || len(twin.Locations) != 0 || twin.CPEs[0].CPE != "cpe:2.3:a:"+tc.cpe+":"+tc.version+":*:*:*:*:*:*:*" {
			t.Errorf("%s: %+v", tc.pkg, twin)
		}
	}
}

// Two packages of the same build are the same product.
func TestUpstreamOnce(t *testing.T) {
	d, err := decode([]byte(`{"artifacts":[
		{"id":"a","name":"mysql-community-server-core","version":"8.0.46-1debian12","type":"deb"},
		{"id":"b","name":"mysql-community-server","version":"8.0.46-1debian12","type":"deb"},
		{"id":"c","name":"mysql-community-server","version":"8.4.1-1debian12","type":"deb"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	twins := d.addUpstream(upstreams)
	if _, a := twins["upstream-a"]; !a || len(twins) != 2 || twins["upstream-c"].ID != "c" {
		t.Errorf("%v", twins)
	}
}

// What the twin matches is reported on the package itself; a vulnerability
// found both ways, once, with the fix of the project.
func TestUpstreamMatches(t *testing.T) {
	real := `"artifact": {"id": "a1", "name": "nginx", "version": "1.25.3-1~bookworm", "type": "deb", "purl": "pkg:deb/debian/nginx@1.25.3-1~bookworm", "locations": [{"path": "/var/lib/dpkg/status"}]}`
	twin := `"artifact": {"id": "upstream-a1", "name": "nginx", "version": "1.25.3", "type": "binary", "purl": "", "locations": []}`
	doc := `{"matches": [
		{"vulnerability": {"id": "CVE-2099-0001", "namespace": "debian:distro:debian:12", "severity": "Low", "fix": {"versions": ["1.22.1-9+deb12u9"], "state": "fixed"}}, ` + real + `},
		{"vulnerability": {"id": "CVE-2099-0002", "namespace": "debian:distro:debian:12", "severity": "Negligible", "fix": {"state": "wont-fix"}}, ` + real + `},
		{"vulnerability": {"id": "CVE-2099-0001", "namespace": "nvd:cpe", "severity": "High", "fix": {"versions": ["1.26.2", "1.27.1"], "state": "fixed"}}, "matchDetails": [{"fix": {"suggestedVersion": "1.26.2"}}], ` + twin + `},
		{"vulnerability": {"id": "CVE-2099-0003", "namespace": "nvd:cpe", "severity": "Medium"}, ` + twin + `}]}`
	res, _, err := parseGrype([]byte(doc), map[string]string{"a1": "dpkg-db-cataloger"}, map[string]sbomPackage{"upstream-a1": {
		ID: "a1", Name: "nginx", Version: "1.25.3-1~bookworm", Type: "deb", PURL: "pkg:deb/debian/nginx@1.25.3-1~bookworm",
		Locations: []struct {
			Path string `json:"path"`
		}{{"/var/lib/dpkg/status"}},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range res.Matches {
		if m.Pkg != (model.Package{Name: "nginx", Version: "1.25.3-1~bookworm", Type: "deb", PURL: "pkg:deb/debian/nginx@1.25.3-1~bookworm"}) || m.Source != model.SourceOS || m.Location != "/var/lib/dpkg/status" {
			t.Errorf("%s is about %+v (%s, %s)", m.Vuln.ID, m.Pkg, m.Source, m.Location)
		}
		got = append(got, m.Vuln.ID+" "+string(m.Vuln.Severity)+" "+m.FixTarget)
	}
	slices.Sort(got)
	if want := []string{"CVE-2099-0001 High 1.26.2", "CVE-2099-0002 Negligible ", "CVE-2099-0003 Medium "}; !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestParseUpstream(t *testing.T) {
	for _, s := range []string{"", "  ", "[]"} {
		if us, err := ParseUpstream(s); err != nil || len(us) != 0 || Rules(us) != RulesVersion {
			t.Errorf("%q: %v %v", s, us, err)
		}
	}
	for _, s := range []string{
		`{"name": "a"}`, `[{"name": "a"}]`, `[{"cpes": ["a:b"]}]`, `[{"name": "a(", "cpes": ["a:b"]}]`,
		`[{"name": "a", "cpes": ["ab"]}]`, `[{"name": "a", "cpes": ["a:b:c"]}]`, `[{"name": "a", "cpes": ["a:b"], "markers": "c"}]`,
	} {
		if _, err := ParseUpstream(s); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	a, _ := ParseUpstream(`[{"name": "grafana", "cpes": ["grafana:grafana"]}]`)
	b, _ := ParseUpstream(`[{"name": "grafana", "marker": "x", "cpes": ["grafana:grafana"]}]`)
	if Rules(a) == Rules(b) || Rules(a) == RulesVersion || !strings.HasPrefix(Rules(a), RulesVersion+"-") {
		t.Errorf("rules: %s, %s", Rules(a), Rules(b))
	}
}

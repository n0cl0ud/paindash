package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/scan"
)

type packagesAnswer struct {
	Items             []v1Package
	Total             int
	ImagesNotSearched int
}

// say is an answer in short: name/type version@envs images/workloads [env:ns/name locations].
func (a packagesAnswer) say() string {
	var out []string
	for _, p := range a.Items {
		s := p.Name + "/" + p.Type
		for _, v := range p.Versions {
			s += fmt.Sprintf(" %s@%s %d/%d", v.Version, strings.Join(v.Envs, "+"), v.Images, v.Workloads)
			for _, c := range v.Containers {
				s += fmt.Sprintf(" [%s:%s/%s %s]", c.Env, c.Namespace, c.Name, strings.Join(c.Locations, " "))
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func (x *site) contains(digest string, pkgs ...model.InstalledPackage) {
	x.Helper()
	x.must(x.st.SetPackages(context.Background(), digest, scan.PackagesVersion, pkgs))
}

func pkg(name, version, typ string, locations ...string) model.InstalledPackage {
	return model.InstalledPackage{Name: name, Version: version, Type: typ, Locations: locations}
}

func TestPackageSearch(t *testing.T) {
	x := newSite(t)
	x.runs("prod", "prod-1", "pay", "api", "acme/api:1", "sha256:api1", model.ExposureInternet)
	x.runs("dev", "dev-1", "pay", "api", "acme/api:2", "sha256:api2", model.ExposureNone)
	x.runs("prod", "prod-1", "shop", "web", "acme/api:1", "sha256:api1", model.ExposureNone)
	x.runs("lab", "lab-1", "shop", "job", "acme/job:1", "sha256:job1", model.ExposureNone)
	x.runs("prod", "prod-1", "shop", "new", "acme/new:1", "sha256:new1", model.ExposureNone) // its packages are not known
	x.contains("sha256:api1", pkg("log4j-core", "2.9.0", "java-archive", "/app/a.jar"), pkg("log4j-core", "2.14.1", "java-archive", "/app/b.jar"), pkg("100%_sure", "1", "npm"))
	x.contains("sha256:api2", pkg("log4j-core", "2.17.1", "java-archive"), pkg("log4j-core-tests", "2.17.1", "java-archive"), pkg("Log4J-Core", "9", "deb"))
	x.contains("sha256:job1", pkg("log4j-core", "2.14.1", "java-archive", "/job.jar"), pkg("log4j-core-tests", "2.14.1", "java-archive"), pkg("log4j-core-tests", "2.17.1", "java-archive"))
	search := func(query string) (packagesAnswer, int, string) {
		t.Helper()
		code, body := x.call(http.MethodGet, "/api/v1/packages?"+query, "")
		var a packagesAnswer
		if code == http.StatusOK {
			x.must(json.Unmarshal([]byte(body), &a))
		}
		return a, code, body
	}

	x.as("audit")
	const (
		core  = "log4j-core/java-archive 2.9.0@prod 1/2 2.14.1@prod+lab 2/3 2.17.1@dev 1/1"
		tests = "log4j-core-tests/java-archive 2.14.1@lab 1/1 2.17.1@dev+lab 2/2"
	)
	for query, want := range map[string]struct {
		items         string
		total, unseen int
	}{
		"q=log4j-core":          {core + "; Log4J-Core/deb 9@dev 1/1; " + tests, 3, 1},
		"q=LOG4J":               {core + "; " + tests + "; Log4J-Core/deb 9@dev 1/1", 3, 1}, // no such name: by the number of images
		"q=log4j-core&limit=1":  {core, 3, 1},
		"q=log4j&env=dev":       {"Log4J-Core/deb 9@dev 1/1; log4j-core/java-archive 2.17.1@dev 1/1; log4j-core-tests/java-archive 2.17.1@dev 1/1", 3, 0},
		"q=log4j&ns=shop&exp=":  {"log4j-core/java-archive 2.9.0@prod 1/1 2.14.1@prod+lab 2/2; log4j-core-tests/java-archive 2.14.1@lab 1/1 2.17.1@lab 1/1", 2, 1},
		"q=log4j&exp=internet":  {"log4j-core/java-archive 2.9.0@prod 1/1 2.14.1@prod 1/1", 1, 0},
		"q=0%25_":               {"100%_sure/npm 1@prod 1/2", 1, 1}, // a text, not a pattern
		"q=%25%25":              {"", 0, 1},
		"q=nothing-has-it":      {"", 0, 1},
		"name=log4j-core-tests": {"log4j-core-tests/java-archive 2.14.1@lab 1/1 [lab:shop/job ] 2.17.1@dev+lab 2/2 [dev:pay/api ] [lab:shop/job ]", 1, 1},
		"name=LOG4J-core&env=prod": {"log4j-core/java-archive 2.9.0@prod 1/2 [prod:pay/api /app/a.jar] [prod:shop/web /app/a.jar] " +
			"2.14.1@prod 1/2 [prod:pay/api /app/b.jar] [prod:shop/web /app/b.jar]", 1, 1},
		"name=log4j": {"", 0, 1},
	} {
		if a, code, body := search(query); code != http.StatusOK || a.say() != want.items || a.Total != want.total || a.ImagesNotSearched != want.unseen {
			t.Errorf("%s: %d, %d in all, %d images not searched\n got  %s\n want %s\n%s", query, code, a.Total, a.ImagesNotSearched, a.say(), want.items, body)
		}
	}
	for _, bad := range []string{"", "q=", "q=a", "q=ab&name=ab", "q=ab&env=nope", "q=ab&exp=moon", "q=a%00b", "q=a%ffb", "name=" + strings.Repeat("a", 513)} {
		if _, code, body := search(bad); code != http.StatusBadRequest || !strings.Contains(body, `"error":`) {
			t.Errorf("%q: %d %s", bad, code, body)
		}
	}

	// Each one searches what they read: the counts too are of that part.
	x.as("pay-prod")
	if a, _, _ := search("q=log4j"); a.say() != "log4j-core/java-archive 2.9.0@prod 1/1 2.14.1@prod 1/1" || a.Total != 1 || a.ImagesNotSearched != 0 {
		t.Errorf("a reader of pay in prod: %s, %d in all, %d not searched", a.say(), a.Total, a.ImagesNotSearched)
	}
	if _, code, body := search("q=log4j&env=lab"); code != http.StatusBadRequest {
		t.Errorf("an env that they do not know of: %d %s", code, body)
	}
	x.as("cto")
	if _, code, _ := search("q=log4j"); code != http.StatusForbidden {
		t.Errorf("who reads the numbers only: %d", code)
	}

	// A scan with a new SBOM: what the image had is not its content anymore.
	x.as("audit")
	x.contains("sha256:api1", pkg("log4j-core", "2.17.1", "java-archive"))
	if a, _, _ := search("q=log4j-core&env=prod"); a.say() != "log4j-core/java-archive 2.17.1@prod 1/2" {
		t.Errorf("listed again: %s", a.say())
	}
	ctx := context.Background()
	if _, err := x.st.SaveMatches(ctx, "sha256:api1", nil, model.ScanResult{}); err != nil {
		t.Fatal(err)
	}
	if a, _, _ := search("q=log4j-core&env=prod"); a.ImagesNotSearched != 1 {
		t.Errorf("a rematch keeps the packages: %d images not searched", a.ImagesNotSearched)
	}
	if _, err := x.st.SaveMatches(ctx, "sha256:api1", []byte("{}"), model.ScanResult{}); err != nil {
		t.Fatal(err)
	}
	if a, _, _ := search("q=log4j-core&env=prod"); a.ImagesNotSearched != 2 {
		t.Errorf("a new SBOM, whose packages are not listed yet: %d images not searched", a.ImagesNotSearched)
	}
	missing, err := x.st.PackagesMissing(ctx, scan.PackagesVersion)
	if err != nil || len(missing) != 1 || missing[0] != "sha256:api1" {
		t.Errorf("to list: %v, %v", missing, err)
	}
	// An image that was pruned meanwhile.
	x.must(x.st.SetPackages(ctx, "sha256:gone", 1, []model.InstalledPackage{pkg("a", "1", "npm")}))
}

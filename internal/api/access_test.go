package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/store/storetest"
	"github.com/n0cl0ud/paindash/internal/view"
)

// The policy of the tests: a team with a namespace, the ones of it who only
// read prod, the direction with the numbers of everything, those who have the
// numbers of prod, the auditors who read everything, and security.
const teamsPolicy = `{"version": 1, "bindings": [
	{"name": "payments", "groups": ["team-pay"], "role": "editor", "namespaces": ["pay"]},
	{"name": "payments in prod", "groups": ["pay-prod"], "role": "reader", "envs": ["prod"], "namespaces": ["pay"]},
	{"name": "direction", "groups": ["cto"], "role": "summary"},
	{"name": "the numbers of prod", "groups": ["prod-numbers"], "role": "summary", "envs": ["prod"]},
	{"name": "auditors", "groups": ["audit"], "role": "reader"},
	{"name": "security", "groups": ["sec"], "role": "editor"}]}`

// site is a paindash with its database, a policy, and whoever the test says is
// signed in.
type site struct {
	*testing.T
	s      *Server
	st     *store.Store
	h      http.Handler
	who    model.User
	bearer string         // an API token: the request is the one of a script, not of who
	policy *access.Source // the one in force: a test can put another
	at     time.Time
}

func newSite(t *testing.T) *site { return newSiteWith(t, teamsPolicy) }

func newSiteWith(t *testing.T, policy string) *site {
	t.Helper()
	p, warnings, err := access.Parse([]byte(policy))
	if err != nil || len(warnings) != 0 {
		t.Fatal(err, warnings)
	}
	x := &site{T: t, st: storetest.Open(t), policy: access.NewSource(p), at: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)}
	x.s = testServer(nil)
	x.s.Store, x.s.fixClaims = x.st, nil
	x.s.Envs, x.s.Promotion, x.s.GitOpsRepo = []string{"prod", "dev", "staging"}, []string{"dev", "prod"}, "acme/gitops"
	x.s.FirstParty = view.FirstParty{Owners: []string{"acme"}, Registries: []string{"registry.example"}}
	x.s.now = func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }
	x.s.Policy = x.policy.Policy
	x.s.Auth = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := x.who
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), &u)))
		})
	}
	x.h = x.s.Handler()
	// The facts of this paindash begin before those of anybody (migration 020).
	x.must(x.st.SetStateTime(context.Background(), store.StateFactsSince, x.at.Add(-time.Hour)))
	return x
}

// as signs somebody in, by their groups.
func (x *site) as(groups ...string) {
	name := strings.Join(groups, "+")
	x.who, x.bearer = model.User{Email: name + "@example.com", Subject: "test|" + name, Groups: groups}, ""
}

// token makes an API token for who is signed in, as their browser does, and
// notes their groups as a sign-in with an identity provider does.
func (x *site) token(ask string) string {
	x.Helper()
	x.bearer = ""
	x.must(x.st.SeePrincipal(context.Background(), x.who.Subject, x.who.Groups, time.Now()))
	code, body := x.call(http.MethodPost, "/api/tokens", ask)
	var made struct{ Token string }
	if err := json.Unmarshal([]byte(body), &made); err != nil || code != http.StatusCreated || made.Token == "" {
		x.Fatalf("a token with %s: %d %s", ask, code, body)
	}
	return made.Token
}

func (x *site) call(method, path, body string) (int, string) {
	x.Helper()
	x.s.mu.Lock()
	x.s.cached = nil // what the store has now
	x.s.mu.Unlock()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if x.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+x.bearer)
	}
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func (x *site) must(err error) {
	x.Helper()
	if err != nil {
		x.Fatal(err)
	}
}

// runs deploys a workload with one container, and saves what its image has.
func (x *site) runs(env, cluster, ns, name, image, digest, exposure string, ms ...model.Match) {
	x.Helper()
	ctx := context.Background()
	c := model.Container{Env: env, Container: "app", Image: "registry.example/" + image, Ref: "registry.example/" + strings.Split(image, ":")[0] + "@" + digest, Digest: digest, Exposure: exposure,
		WorkloadRef: model.WorkloadRef{Cluster: cluster, Namespace: ns, Kind: "Deployment", Name: name}}
	x.must(x.st.ApplyInventory(ctx, store.InventoryChange{Added: []model.Container{c}}))
	_, err := x.st.SaveMatches(ctx, digest, nil, model.ScanResult{Matches: ms, DBBuilt: x.at, Distro: "debian 12"})
	x.must(err)
	x.at = x.at.Add(time.Hour)
	x.event(model.LiveEvent{Env: env, Cluster: cluster, Type: model.EventDeployed, Title: "Deployment " + ns + "/" + name + " deployed " + image, Workload: &c.WorkloadRef, Image: &c.Image,
		Delta: &model.Delta{Added: len(ms)}})
	var facts []model.HistoryFact
	for _, m := range ms {
		if !m.NotLinked {
			facts = append(facts, model.HistoryFact{Env: env, WorkloadRef: c.WorkloadRef, VulnID: m.Vuln.ID, PkgName: m.Pkg.Name, PkgType: m.Pkg.Type, Severity: m.Vuln.Severity,
				HasFix: len(m.FixedIn) > 0, Exposure: exposure})
		}
	}
	_, err = x.st.UpdateHistoryFacts(ctx, nil, facts, x.at)
	x.must(err)
}

func (x *site) event(ev model.LiveEvent) {
	x.Helper()
	x.must(x.st.AddEvent(context.Background(), &ev))
}

// point records the numbers of an env at a time, with what moved them.
func (x *site) point(env string, critical int, change string) {
	x.Helper()
	x.at = x.at.Add(time.Hour)
	x.must(x.st.AddHistory(context.Background(), env, model.HistoryPoint{At: x.at, CriticalFixable: critical,
		Changes: []model.HistoryChange{{At: x.at, Type: model.EventDeployed, Title: change}}}))
}

func vuln(id string, sev model.Severity, pkg, typ, version, fix string) model.Match {
	m := model.Match{Vuln: model.Vuln{ID: id, Severity: sev, Description: "about " + id, URL: "https://advisories.example/" + id},
		Pkg: model.Package{Name: pkg, Version: version, Type: typ, PURL: "pkg:" + typ + "/" + pkg + "@" + version}, FixState: model.NotFixed, Source: model.SourceOS, Location: "/var/lib/dpkg/status"}
	if fix != "" {
		m.FixedIn, m.FixTarget, m.FixState = []string{fix}, fix, model.Fixed
	}
	return m
}

func notLinked(m model.Match, symbols ...string) model.Match {
	m.NotLinked, m.Symbols, m.Source = true, symbols, model.SourceBuildInfo
	return m
}

var lastSync = regexp.MustCompile(`"lastSyncAt":"[^"]*"`)

// What an access reads does not depend on what it does not read: its answers
// are the same, to the byte, before and after the others have something, and
// nothing of theirs is in them. Asked about what is theirs, it is answered as
// for what does not exist.
func TestAccessNonInterference(t *testing.T) {
	x := newSite(t)
	ctx := context.Background()
	openssl := vuln("CVE-2099-0001", model.Critical, "openssl", "deb", "3.0.8", "3.0.9")
	zlib := vuln("CVE-2099-0002", model.High, "zlib", "deb", "1.2.13", "")
	redis := vuln("CVE-2099-0004", model.High, "redis", "deb", "7.0.1", "7.0.5")
	xnet := notLinked(vuln("CVE-2099-0003", model.High, "golang.org/x/net", "go-module", "v0.10.0", "0.17.0"), "golang.org/x/net/html.Render")

	// What the readers of pay in prod read.
	x.runs("prod", "prod-1", "pay", "api", "acme/pay-api:1.0", "sha256:payapi1", model.ExposureInternet, openssl, zlib, xnet)
	x.runs("prod", "prod-1", "pay", "worker", "library/redis:7.0.1", "sha256:redis701", model.ExposureNone, redis)
	x.runs("prod", "prod-1", "pay", "broken", "acme/pay-broken:1", "sha256:paybroken", model.ExposureNone)
	_, err := x.st.FailScan(ctx, "sha256:paybroken", "pull denied for acme/pay-broken", 0)
	x.must(err)
	x.contains("sha256:payapi1", pkg("lib-shared", "1.0", "npm", "/pay/node_modules"), pkg("lib-of-pay", "1.0", "npm"))
	x.contains("sha256:redis701", pkg("lib-shared", "0.9", "npm"))
	x.event(model.LiveEvent{Env: "prod", Type: model.EventVulnsNew, Title: "New CVEs published: 2 in prod", Delta: &model.Delta{Added: 2}})
	everywhere, err := x.st.AddException(ctx, model.Exception{VulnID: "CVE-2099-0002", Package: "zlib", Justification: "vulnerable_code_not_present", Statement: "Not built with it, anywhere.",
		Author: "sec@example.com", ExpiresAt: time.Now().Add(90 * 24 * time.Hour)})
	x.must(err)
	x.event(model.LiveEvent{Env: "prod", Type: model.EventExceptionAdd, Title: "Exception added: CVE-2099-0002 in zlib", Scope: &model.EventScope{}})
	// One of the team, for its namespace wherever it runs: prod now, dev later.
	ofPay, err := x.st.AddException(ctx, model.Exception{VulnID: "CVE-2099-0002", Package: "zlib", Namespace: "pay", Justification: "vulnerable_code_not_present", Statement: "Not built with it in pay.",
		Author: "team-pay@example.com", ExpiresAt: time.Now().Add(60 * 24 * time.Hour)})
	x.must(err)
	x.point("prod", 1, "Deployment pay/api deployed")

	// The answers that are compared: every route that reads, about what is theirs
	// and about what will be the others'.
	const pay, shop = "/prod-1/pay/Deployment/api", "/prod-1/shop-zzb/Deployment/web"
	gets := []string{
		"/api/meta", "/api/v1/meta",
		"/api/summary", "/api/summary?env=prod", "/api/summary?env=dev", "/api/summary?env=lab", "/api/summary?env=staging", "/api/findings?env=staging", "/api/events?env=staging", "/api/history?days=7&ns=pay", "/api/summary?env=prod&ns=pay", "/api/summary?env=prod&ns=shop-zzb",
		"/api/summary?env=prod&wl=shop-zzb/web", "/api/summary?env=prod&exp=internet", "/api/v1/summary?env=prod", "/api/v1/summary?env=dev&ns=pay",
		"/api/findings?env=prod&limit=5000", "/api/findings?env=prod&include=suspect,excepted,not-linked", "/api/findings?env=dev", "/api/findings?env=lab",
		"/api/findings?env=prod&ns=shop-zzb", "/api/findings?env=prod&q=zzb", "/api/findings?env=prod&q=CVE-ZZB-0001", "/api/findings?env=prod&kev=1", "/api/findings?env=prod&fixable=1&severity=Critical,High",
		"/api/v1/findings?env=prod&include=not-linked,excepted", "/api/v1/findings?env=dev", "/api/v1/findings?env=prod&wl=shop-zzb/web",
		"/api/workloads?env=prod", "/api/workloads?env=dev", "/api/workloads?env=prod&ns=shop-zzb",
		"/api/workloads" + pay, "/api/workloads" + shop, "/api/workloads/dev-1/pay/Deployment/api", "/api/workloads/lab-1/lab-zzb/Deployment/job",
		"/api/v1/workloads" + pay, "/api/v1/workloads" + shop,
		"/api/workloads" + pay + "/prompt", "/api/workloads" + pay + "/prompt?scope=fixable", "/api/workloads" + shop + "/prompt",
		"/api/prompt?env=prod&vuln=CVE-2099-0001&pkg=openssl&type=deb", "/api/prompt?env=prod&vuln=CVE-ZZB-0001&pkg=shop-zzb-lib&type=deb", "/api/prompt?env=dev&vuln=CVE-2099-0001&pkg=openssl&type=deb",
		"/api/images?env=prod", "/api/images?env=prod&status=pending", "/api/images?env=lab", "/api/images?env=dev",
		"/api/events?env=prod", "/api/events?env=prod&limit=3", "/api/events?env=dev", "/api/events?env=lab",
		"/api/history", "/api/history?days=30", "/api/history?ns=pay", "/api/history?ns=shop-zzb", "/api/history?wl=shop-zzb/web&days=7",
		"/api/exceptions", "/api/exceptions/openvex", "/api/exceptions/openvex?include=not-linked",
		"/api/v1/fix-tasks?env=prod", "/api/v1/fix-tasks?env=prod&scope=fixable", "/api/v1/fix-tasks?env=dev", "/api/v1/fix-tasks?env=lab", "/api/v1/fix-tasks?env=prod&repo=acme/shop-zzb-web",
		"/api/v1/fix-tasks/fx_0000000000000000",
		"/api/v1/repos/acme/pay-api", "/api/v1/repos/acme/shop-zzb-web", "/api/v1/repos/acme/gitops", "/api/v1/repos/acme/nothing",
		"/api/v1/packages?q=lib", "/api/v1/packages?q=lib&limit=1", "/api/v1/packages?name=lib-shared", "/api/v1/packages?name=lib-of-zzb", "/api/v1/packages?q=lib&env=dev", "/api/v1/packages?q=lib&env=lab", "/api/v1/packages?q=lib&ns=shop-zzb",
	}
	// Every route that reads is among them: a new one is to add here.
	for _, rt := range x.s.routes() {
		method, pattern, _ := strings.Cut(rt.pattern, " ")
		if method != http.MethodGet || pattern == "/api/stream" {
			continue
		}
		re := regexp.MustCompile("^" + strings.ReplaceAll(regexp.QuoteMeta(regexp.MustCompile(`\{[a-z]+\}`).ReplaceAllString(pattern, "ANY")), "ANY", `[^/?]+`) + `(\?|$)`)
		if !slices.ContainsFunc(gets, re.MatchString) {
			t.Errorf("no answer of %s is compared", rt.pattern)
		}
	}
	type answer struct {
		code int
		body string
	}
	answers := func(groups ...string) map[string]answer {
		t.Helper()
		x.as(groups...)
		out := map[string]answer{}
		for _, path := range gets {
			code, body := x.call(http.MethodGet, path, "")
			// When the inventory was last read is the same for everybody, and moves by itself.
			out[path] = answer{code, lastSync.ReplaceAllString(body, `"lastSyncAt":"…"`)}
		}
		// Its tasks, one by one, with their prompts.
		var tasks struct{ Items []struct{ ID string } }
		_ = json.Unmarshal([]byte(out["/api/v1/fix-tasks?env=prod"].body), &tasks)
		for i, task := range tasks.Items {
			code, body := x.call(http.MethodGet, "/api/v1/fix-tasks/"+task.ID, "")
			out[fmt.Sprint("task ", i)] = answer{code, task.ID + " " + body}
		}
		return out
	}
	same := func(who, when string, before, after map[string]answer) {
		t.Helper()
		if len(before) != len(after) {
			t.Errorf("%s, %s: %d answers, %d before", who, when, len(after), len(before))
		}
		for path, was := range before {
			if is := after[path]; is != was {
				t.Errorf("%s, %s: the answer of %s changed\n was %d %s\n  is %d %s", who, when, path, was.code, was.body, is.code, is.body)
			}
		}
	}
	without := func(who string, got map[string]answer, markers ...string) {
		t.Helper()
		for path, a := range got {
			for _, m := range markers {
				if i := strings.Index(strings.ToLower(a.body), m); i >= 0 {
					t.Errorf("%s reads %q in the answer of %s: …%s…", who, m, path, a.body[max(0, i-80):min(len(a.body), i+80)])
				}
			}
		}
	}
	prodFirst, numbersFirst := answers("pay-prod"), answers("prod-numbers")

	// More of pay, in another env: the team reads it, its readers of prod do not.
	x.runs("dev", "dev-1", "pay", "api", "acme/pay-api:1.1-zzdev", "sha256:payapi11zzdev", model.ExposureNone, zlib)
	x.event(model.LiveEvent{Env: "dev", Type: model.EventVulnsNew, Title: "New CVEs published: 1 in dev zzdev"})
	x.point("dev", 0, "Deployment pay/api deployed zzdev")
	x.event(model.LiveEvent{Env: "dev", Type: model.EventExceptionAdd, Title: "Exception added for all workloads, told in dev zzdev", Scope: &model.EventScope{}})
	prodSecond, teamSecond := answers("pay-prod"), answers("team-pay")
	same("the readers of pay in prod", "after pay runs in dev", prodFirst, prodSecond)
	same("who has the numbers of prod", "after pay runs in dev", numbersFirst, answers("prod-numbers"))
	without("a reader of pay in prod", prodSecond, "zzdev")
	if !strings.Contains(prodSecond["/api/meta"].body, `"promotion":["prod"]`) || !strings.Contains(teamSecond["/api/meta"].body, `"promotion":["dev","prod"]`) {
		t.Errorf("the chain of the environments that each one knows of: %s, and %s", prodSecond["/api/meta"].body, teamSecond["/api/meta"].body)
	}
	if vex := prodSecond["/api/exceptions/openvex"].body; !strings.Contains(vex, "payapi1") || !strings.Contains(teamSecond["/api/exceptions/openvex"].body, "payapi11zzdev") {
		t.Errorf("the exception of pay does not excuse the images of pay that each one reads: %s", vex)
	}
	if !strings.Contains(teamSecond["/api/findings?env=prod&limit=5000"].body, "zzdev") || !strings.Contains(teamSecond["/api/workloads?env=dev"].body, "zzdev") {
		t.Error("the team does not read its image of dev, nor that it fixes prod")
	}

	// The others: a namespace in the same cluster, with the same image as pay for
	// one of its workloads, an env of their own, their exceptions and their claims.
	theirs := vuln("CVE-ZZB-0001", model.Critical, "shop-zzb-lib", "deb", "1.0", "1.1")
	x.runs("prod", "prod-1", "shop-zzb", "web", "acme/shop-zzb-web:2.0", "sha256:shopzzbweb2", model.ExposureInternet, theirs, openssl,
		notLinked(vuln("CVE-ZZB-0002", model.High, "golang.org/x/crypto", "go-module", "v0.8.0", "0.17.0"), "golang.org/x/crypto/ssh.zzbDial"))
	x.runs("prod", "prod-1", "shop-zzb", "cache", "library/redis:7.0.1", "sha256:redis701", model.ExposureNone, redis)
	x.runs("dev", "dev-1", "shop-zzb", "web", "acme/shop-zzb-web:2.1", "sha256:shopzzbweb21", model.ExposureNone)
	x.runs("lab", "lab-1", "lab-zzb", "job", "acme/lab-zzb-job:1", "sha256:labzzbjob", model.ExposureNone, theirs)
	x.contains("sha256:shopzzbweb2", pkg("lib-shared", "1.0", "npm", "/zzb/node_modules"), pkg("lib-shared", "3.0-zzb", "npm"), pkg("lib-of-zzb", "1.0", "npm"))
	x.contains("sha256:labzzbjob", pkg("lib-shared", "1.0", "npm"), pkg("lib-of-zzb", "1.0", "npm"), pkg("lib-of-pay", "2.0", "npm"))
	// An environment that everybody knows of, where only the others run something:
	// the team reaches it, and learns nothing of what happens there, nor when.
	x.runs("staging", "staging-1", "shop-zzb", "web", "acme/shop-zzb-stage:1", "sha256:shopzzbstage", model.ExposureNone, theirs)
	x.point("staging", 1, "Deployment shop-zzb/web deployed")
	// The package of the exception for all workloads, as another distribution
	// ships it, and in a version of its own: theirs to name, not for the others.
	x.runs("prod", "prod-1", "shop-zzb", "alpine", "acme/shop-zzb-alpine:3", "sha256:shopzzbalpine", model.ExposureNone, vuln("CVE-2099-0002", model.High, "zlib", "apk", "1.3.1-r0", ""))
	x.runs("lab", "lab-1", "lab-zzb", "broken", "acme/lab-zzb-broken:1", "sha256:labzzbbroken", model.ExposureNone)
	_, err = x.st.FailScan(ctx, "sha256:labzzbbroken", "pull denied with the token zzb-secret", 0)
	x.must(err)
	x.event(model.LiveEvent{Env: "prod", Type: model.EventVulnsNew, Title: "New CVEs published: 5 in prod, zzb included", Delta: &model.Delta{Added: 5}})
	x.event(model.LiveEvent{Env: model.AllEnvs, Type: model.EventDBUpdated, Title: "Vulnerability DB updated, 7 images rematched zzb"})
	hidden, err := x.st.AddException(ctx, model.Exception{VulnID: "CVE-ZZB-0001", Package: "shop-zzb-lib", Namespace: "shop-zzb", Justification: "inline_mitigations_already_exist",
		Statement: "Behind the zzb firewall.", Author: "carol-zzb@example.com", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
	x.must(err)
	x.event(model.LiveEvent{Env: "prod", Type: model.EventExceptionAdd, Title: "Exception added: CVE-ZZB-0001 in shop-zzb-lib (namespace shop-zzb)", Scope: &model.EventScope{Namespace: "shop-zzb"}})
	x.event(model.LiveEvent{Env: "prod", Type: model.EventExceptionSoon, Title: "Exception expires on Jan 2, 2099: CVE-ZZB-0001 in shop-zzb-lib (namespace shop-zzb)", Scope: &model.EventScope{Namespace: "shop-zzb"}})
	revoked, err := x.st.AddException(ctx, model.Exception{VulnID: "CVE-2099-0001", Package: "openssl", Namespace: "shop-zzb", Workload: "web", Justification: "component_not_present",
		Statement: "zzb does not ship it.", Author: "carol-zzb@example.com", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
	x.must(err)
	_, _, err = x.st.RevokeException(ctx, revoked.ID, "dave-zzb@example.com", "s|dave-zzb")
	x.must(err)
	x.point("prod", 3, "Deployment shop-zzb/web deployed")
	x.point("lab", 1, "Deployment lab-zzb/job deployed")
	// Their tasks, claimed by them: the ones that security lists, and that pay does not.
	x.as("sec")
	listed := func() (ids []string, body string) {
		t.Helper()
		var tasks struct {
			Items []struct {
				ID      string
				Changes []struct{ Workload model.WorkloadRef }
			}
		}
		_, body = x.call(http.MethodGet, "/api/v1/fix-tasks?env=prod&scope=fixable", "")
		x.must(json.Unmarshal([]byte(body), &tasks))
		for _, task := range tasks.Items {
			ids = append(ids, task.ID)
		}
		return ids, body
	}
	all, _ := listed()
	for _, id := range all {
		if code, body := x.call(http.MethodPost, "/api/v1/fix-tasks/"+id+"/claim", `{}`); code != http.StatusOK {
			t.Fatalf("security claims %s: %d %s", id, code, body)
		}
	}
	claims, err := x.st.FixClaims(ctx)
	x.must(err)
	for _, c := range claims { // as if the others had claimed them, with their pull request
		if slices.ContainsFunc(c.Places, func(p string) bool { return strings.Contains(p, "/pay/") }) {
			_, err = x.st.ReleaseFix(ctx, c)
		} else {
			_, err = x.st.ReleaseFix(ctx, c)
			x.must(err)
			c.By, c.Subject, c.PullRequest = "dave-zzb@example.com", "s|dave-zzb", "https://github.com/acme/gitops/pull/999?zzb"
			_, _, err = x.st.ClaimFix(ctx, c)
		}
		x.must(err)
	}

	prodThird, teamThird := answers("pay-prod"), answers("team-pay")
	same("the readers of pay in prod", "after the others", prodFirst, prodThird)
	same("the team of pay", "after the others", teamSecond, teamThird)
	without("a reader of pay in prod", prodThird, "zzb", "zzdev")
	without("the team of pay", teamThird, "zzb")
	// The history of a part is recounted from its own facts, since those of this
	// paindash began: the vulnerability of pay that has a fix, and nothing before.
	for who, got := range map[string]map[string]answer{"a reader of pay in prod": prodThird, "the team of pay": teamThird} {
		var history struct {
			Envs        map[string][]model.HistoryPoint
			ScopedSince map[string]time.Time
		}
		x.must(json.Unmarshal([]byte(got["/api/history"].body), &history))
		prod := history.Envs["prod"]
		if len(prod) < 2 || prod[0].CriticalFixable != 0 || prod[len(prod)-1].CriticalFixable != 1 || !history.ScopedSince["prod"].Equal(time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC)) {
			t.Errorf("the history of %s: %+v since %v", who, prod, history.ScopedSince)
		}
	}
	// Somebody who counts everything and reads a part: what they read is that part.
	mixed := answers("cto", "pay-prod")
	without("who counts everything and reads pay in prod", mixed, "zzb", "zzdev")
	for path, theirs := range prodThird {
		if reads := strings.HasPrefix(path, "/api/findings?env=prod") || strings.HasPrefix(path, "/api/workloads?env=prod") || strings.HasPrefix(path, "/api/workloads/prod-1/") || strings.HasPrefix(path, "/api/v1/findings?env=prod") || strings.HasPrefix(path, "/api/events?env=prod") ||
			strings.HasPrefix(path, "/api/exceptions") || strings.HasPrefix(path, "/api/v1/fix-tasks?env=prod") || strings.HasPrefix(path, "/api/images?env=prod") || strings.HasPrefix(path, "task "); reads && mixed[path] != theirs {
			t.Errorf("who also counts everything reads something else in %s:\n %d %s\nand a reader of pay in prod\n %d %s", path, mixed[path].code, mixed[path].body, theirs.code, theirs.body)
		}
	}
	// Where they count and do not read: nothing to read. An environment that is in
	// no configuration and where they read nothing is unknown to a route that reads.
	for path, want := range map[string]int{"/api/findings?env=dev": 200, "/api/events?env=dev": 200, "/api/v1/fix-tasks?env=dev": 200, "/api/workloads?env=dev": 200,
		"/api/events?env=lab": 400, "/api/images?env=lab": 400, "/api/summary?env=lab": 200} {
		if a := mixed[path]; a.code != want || strings.Contains(a.body, "CVE-") || strings.Contains(a.body, "Deployment") || strings.Contains(a.body, "Exception") {
			t.Errorf("who counts dev and lab reads something of them in %s: %d %s", path, a.code, a.body)
		}
	}
	// Who has the numbers of one environment knows of no other.
	numbers := answers("prod-numbers")
	without("who has the numbers of prod", numbers, "zzb", "zzdev", "cve-", `"dev"`, `"lab"`, "dev-1", "lab-1")
	if !strings.Contains(numbers["/api/meta"].body, `"envs":[{"name":"prod","clusters":["prod-1"]}]`) || !strings.Contains(numbers["/api/history"].body, `"prod":[{`) {
		t.Errorf("who has the numbers of prod: %s and %s", numbers["/api/meta"].body, numbers["/api/history"].body)
	}
	// The direction counts everything, and reads the name of nothing.
	direction := answers("cto")
	without("the direction", direction, "zzb", "zzdev", "pay-api", "openssl", "cve-", "sec@example.com", "deployed", "pull denied")
	var counted model.Summary
	x.must(json.Unmarshal([]byte(direction["/api/summary?env=prod"].body), &counted))
	if counted.BySeverity[model.Critical] != 1 || counted.BySeverity[model.High] != 1 || counted.Excepted != 3 || counted.WorkloadsTotal != 6 || counted.NotLinked != 2 || counted.Images.Failed != 1 {
		t.Errorf("the numbers of prod for the direction: %+v", counted)
	}
	// By namespace or by workload, the numbers tell of them: only where it reads.
	for _, path := range []string{"/api/summary?env=prod&ns=pay", "/api/summary?env=prod&wl=shop-zzb/web", "/api/v1/summary?env=dev&ns=pay"} {
		var sliced model.Summary
		if err := json.Unmarshal([]byte(direction[path].body), &sliced); err != nil || sliced.WorkloadsTotal != 0 || sliced.BySeverity[model.Critical]+sliced.Excepted+sliced.NotLinked+sliced.Images.Total != 0 {
			t.Errorf("the direction slices the numbers with %s: %s", path, direction[path].body)
		}
	}
	// Security reads everything, the others included.
	whole := answers("sec")
	for _, path := range []string{"/api/findings?env=prod&limit=5000", "/api/events?env=prod", "/api/exceptions", "/api/history", "/api/images?env=lab", "/api/v1/fix-tasks?env=prod", "/api/meta",
		"/api/exceptions/openvex?include=not-linked", "/api/workloads" + shop, "/api/v1/packages?q=lib", "/api/v1/packages?name=lib-of-zzb"} {
		if a := whole[path]; a.code != http.StatusOK || !strings.Contains(strings.ToLower(a.body), "zzb") && path != "/api/meta" || path == "/api/meta" && !strings.Contains(a.body, `"lab"`) {
			t.Errorf("security does not read the others in %s: %d %s", path, a.code, a.body)
		}
	}

	// What exists for the others is, for them, what does not exist: the same
	// answer as for an identifier that nobody has.
	theirTasks, _ := listed()
	for _, who := range [][]string{{"pay-prod"}, {"team-pay"}} {
		x.as(who...)
		mine, _ := listed()
		for _, id := range theirTasks {
			if slices.Contains(mine, id) {
				continue
			}
			for _, action := range []string{"", "/claim", "/release"} {
				method := map[bool]string{true: http.MethodGet, false: http.MethodPost}[action == ""]
				code, body := x.call(method, "/api/v1/fix-tasks/"+id+action, `{}`)
				unknownCode, unknown := x.call(method, "/api/v1/fix-tasks/fx_0000000000000000"+action, `{}`)
				if who[0] == "pay-prod" && action != "" { // a reader claims nothing, whatever it names
					if code != http.StatusForbidden || unknownCode != http.StatusForbidden || body != unknown {
						t.Errorf("%s %s%s: %d %s", who, id, action, code, body)
					}
				} else if code != http.StatusNotFound || code != unknownCode || body != unknown {
					t.Errorf("%s asks for the task %s%s of the others: %d %s, and %d %s for one that does not exist", who, id, action, code, body, unknownCode, unknown)
				}
			}
		}
	}
	x.as("team-pay")
	for _, id := range []int64{hidden.ID, revoked.ID} {
		code, body := x.call(http.MethodPost, fmt.Sprintf("/api/exceptions/%d/revoke", id), `{}`)
		unknownCode, unknown := x.call(http.MethodPost, "/api/exceptions/987654321/revoke", `{}`)
		if code != http.StatusNotFound || code != unknownCode || body != unknown {
			t.Errorf("the team revokes the exception %d of the others: %d %s", id, code, body)
		}
	}
	// The exceptions that it reads tell whether they are its own to revoke.
	_, body := x.call(http.MethodGet, "/api/exceptions", "")
	var excs struct {
		Items []struct {
			ID       int64
			Editable bool
		}
	}
	x.must(json.Unmarshal([]byte(body), &excs))
	slices.SortFunc(excs.Items, func(a, b struct {
		ID       int64
		Editable bool
	}) int {
		return int(a.ID - b.ID)
	})
	if len(excs.Items) != 2 || excs.Items[0].ID != everywhere.ID || excs.Items[0].Editable || excs.Items[1].ID != ofPay.ID || !excs.Items[1].Editable {
		t.Errorf("the team lists %s", body)
	}
	for groups, want := range map[string]string{"team-pay": `"canEdit":true`, "pay-prod": `"canEdit":false`, "sec": `"canEdit":true`, "cto": `"canEdit":false`} {
		x.as(groups)
		reach := map[string]string{"team-pay": "some", "sec": "all"}[groups]
		if _, body := x.call(http.MethodGet, "/api/meta", ""); !strings.Contains(body, want) || !strings.Contains(body, `"exceptions":"`+reach+`"`) {
			t.Errorf("the meta of %s: %s", groups, body)
		}
	}
	x.as("team-pay")
	// What it reads and may not change: told so.
	if code, body := x.call(http.MethodPost, fmt.Sprintf("/api/exceptions/%d/revoke", everywhere.ID), `{}`); code != http.StatusForbidden || !strings.Contains(body, "editor on everything") {
		t.Errorf("the team revokes the exception for all workloads: %d %s", code, body)
	}
	exception := func(ns, wl string) string {
		return fmt.Sprintf(`{"vulnId": "CVE-2099-0001", "package": "openssl", "namespace": %q, "workload": %q, "justification": "component_not_present",
			"statement": "Not in the image that runs.", "expiresAt": %q}`, ns, wl, time.Now().Add(24*time.Hour).Format(time.RFC3339))
	}
	for scope, want := range map[[2]string]int{{"", ""}: http.StatusForbidden, {"shop-zzb", ""}: http.StatusForbidden, {"shop-zzb", "web"}: http.StatusForbidden,
		{"pay", "api"}: http.StatusCreated, {"pay", ""}: http.StatusCreated} {
		if code, body := x.call(http.MethodPost, "/api/exceptions", exception(scope[0], scope[1])); code != want {
			t.Errorf("the team records an exception for %q: %d %s", scope, code, body)
		}
	}
	x.as("pay-prod")
	if code, body := x.call(http.MethodPost, "/api/exceptions", exception("pay", "api")); code != http.StatusForbidden || !strings.Contains(body, "role editor") {
		t.Errorf("a reader records an exception: %d %s", code, body)
	}
	// A task is claimed by who fixes each of its workloads: the image of redis
	// runs for pay and for the others, and the team fixes pay.
	x.as("team-pay", "audit")
	var spanning struct {
		Items []struct {
			ID      string
			Changes []struct{ Workload model.WorkloadRef }
		}
	}
	_, body = x.call(http.MethodGet, "/api/v1/fix-tasks?env=prod&scope=fixable", "")
	x.must(json.Unmarshal([]byte(body), &spanning))
	var both, own int
	for _, task := range spanning.Items {
		theirs := slices.ContainsFunc(task.Changes, func(c struct{ Workload model.WorkloadRef }) bool { return c.Workload.Namespace != "pay" })
		mine := slices.ContainsFunc(task.Changes, func(c struct{ Workload model.WorkloadRef }) bool { return c.Workload.Namespace == "pay" })
		code, answer := x.call(http.MethodPost, "/api/v1/fix-tasks/"+task.ID+"/claim", `{}`)
		switch {
		case mine && !theirs:
			if own++; code != http.StatusOK && code != http.StatusConflict {
				t.Errorf("an editor of pay claims a task of pay: %d %s", code, answer)
			}
		case code != http.StatusForbidden || !strings.Contains(answer, "the role fixer on each of its workloads"):
			t.Errorf("an editor of pay who reads the rest claims a task of the others (of pay too: %t): %d %s", mine, code, answer)
		}
		if mine && theirs {
			both++
		}
	}
	if both == 0 { // those of pay alone are excused by now
		t.Errorf("%d tasks of pay alone, %d of pay and of the others: %s", own, both, body)
	}
	// A claim is kept place by place: security claims that task, the team gives
	// back what is its own of it, and the rest stays claimed.
	ofRedis := func() (id, by string) {
		t.Helper()
		var list struct {
			Items []struct {
				ID, Image string
				Claim     *struct{ By string }
			}
		}
		_, body := x.call(http.MethodGet, "/api/v1/fix-tasks?env=prod&scope=fixable", "")
		x.must(json.Unmarshal([]byte(body), &list))
		for _, task := range list.Items {
			if strings.Contains(task.Image, "redis") {
				if id = task.ID; task.Claim != nil {
					by = task.Claim.By
				}
			}
		}
		return id, by
	}
	x.as("sec")
	task, _ := ofRedis()
	if code, answer := x.call(http.MethodPost, "/api/v1/fix-tasks/"+task+"/claim", `{}`); code != http.StatusOK || task == "" {
		t.Fatalf("security claims the task of redis %q: %d %s", task, code, answer)
	}
	x.as("team-pay")
	// The part of the task that the team reads is a task of its own, with another
	// id: the one of security is unknown to it. The claim is the same, by its place.
	part, by := ofRedis()
	if part == "" || part == task || by != "sec@example.com" {
		t.Errorf("the team reads the task %q (security: %q) claimed by %q", part, task, by)
	}
	if code, answer := x.call(http.MethodPost, "/api/v1/fix-tasks/"+task+"/release", `{}`); code != http.StatusNotFound {
		t.Errorf("the team releases the task by the id that security has of it: %d %s", code, answer)
	}
	if code, answer := x.call(http.MethodPost, "/api/v1/fix-tasks/"+part+"/release", `{}`); code != http.StatusOK {
		t.Errorf("an editor of pay releases what is of pay in the claim of security: %d %s", code, answer)
	}
	if _, by := ofRedis(); by != "" {
		t.Errorf("after the release, claimed by %q for the team", by)
	}
	x.as("sec")
	if _, by := ofRedis(); by != "sec@example.com" {
		t.Errorf("after the release of the part of pay, claimed by %q for security", by)
	}
	// What an exception excuses is told from all that runs: the image of redis
	// also runs where an exception for pay does not apply, and no statement of
	// anybody excuses it.
	_, err = x.st.AddException(ctx, model.Exception{VulnID: "CVE-2099-0004", Package: "redis", Namespace: "pay", Justification: "vulnerable_code_not_in_execute_path", Statement: "Not reachable in pay.",
		Author: "team-pay@example.com", ExpiresAt: time.Now().Add(24 * time.Hour)})
	x.must(err)
	for _, groups := range []string{"pay-prod", "team-pay", "sec"} {
		x.as(groups)
		_, vex := x.call(http.MethodGet, "/api/exceptions/openvex", "")
		var doc struct {
			Statements []struct {
				Vulnerability struct{ Name string }
				Products      []map[string]any
			}
		}
		x.must(json.Unmarshal([]byte(vex), &doc))
		var names []string
		for _, st := range doc.Statements {
			names = append(names, fmt.Sprintf("%s for %d products", st.Vulnerability.Name, len(st.Products)))
			// Said for the reader, by the package and its namespace: no image is named.
			if st.Vulnerability.Name == "CVE-2099-0004" && (len(st.Products) != 1 || st.Products[0]["@id"] != "pkg:deb/redis?k8s-namespace=pay") {
				t.Errorf("a statement for %s excuses the image of redis, which runs where the exception does not apply: %v", groups, st.Products)
			}
		}
		if !slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "CVE-2099-0002") }) {
			t.Errorf("the statements for %s: %v", groups, names)
		}
	}
	x.as("cto")
	for _, path := range []string{"/api/findings?env=prod", "/api/workloads?env=prod", "/api/events?env=prod", "/api/exceptions", "/api/v1/fix-tasks?env=prod", "/api/images?env=prod"} {
		if code, body := x.call(http.MethodGet, path, ""); code != http.StatusForbidden || !strings.Contains(body, "it takes the role reader, and yours is summary") {
			t.Errorf("the direction reads %s: %d %s", path, code, body)
		}
	}
	x.as("stranger")
	for _, path := range []string{"/api/meta", "/api/summary?env=prod", "/api/findings?env=prod"} {
		if code, body := x.call(http.MethodGet, path, ""); code != http.StatusForbidden || strings.Contains(body, "prod") {
			t.Errorf("somebody with no binding reads %s: %d %s", path, code, body)
		}
	}
}

// The live stream carries to a caller the events that it may read, and no
// other: the same rule as for the list of events.
func TestAccessStream(t *testing.T) {
	x := newSite(t)
	x.s.pingEvery = time.Hour
	ts := httptest.NewServer(x.h)
	defer ts.Close()
	defer x.s.CloseStreams() // before the server waits for them
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go x.s.Hub.Run(ctx) // sends the invalidations, every second
	api := model.WorkloadRef{Cluster: "prod-1", Namespace: "pay", Kind: "Deployment", Name: "api"}
	web := model.WorkloadRef{Cluster: "prod-1", Namespace: "shop-zzb", Kind: "Deployment", Name: "web"}
	events := []model.LiveEvent{
		{ID: 1, Env: "prod", Type: model.EventDeployed, Title: "theirs zzb", Workload: &web},
		{ID: 2, Env: "prod", Type: model.EventVulnsNew, Title: "of the whole env zzb"},
		{ID: 3, Env: model.AllEnvs, Type: model.EventDBUpdated, Title: "of every env zzb"},
		{ID: 4, Env: "prod", Type: model.EventExceptionAdd, Title: "an exception of theirs zzb", Scope: &model.EventScope{Namespace: "shop-zzb"}},
		{ID: 5, Env: "prod", Type: model.EventExceptionAdd, Title: "an exception for pay", Scope: &model.EventScope{Namespace: "pay"}},
		{ID: 6, Env: model.AllEnvs, Type: model.EventExceptionAdd, Title: "an exception for all workloads", Scope: &model.EventScope{}},
		{ID: 7, Env: "prod", Type: model.EventDeployed, Title: "its own", Workload: &api},
	}
	for groups, want := range map[string]string{
		"pay-prod": "an exception for pay|an exception for all workloads|its own",
		"team-pay": "an exception for pay|an exception for all workloads|its own",
		"cto":      "", // the numbers are refreshed, nothing is told
		"sec":      "theirs zzb|of the whole env zzb|of every env zzb|an exception of theirs zzb|an exception for pay|an exception for all workloads|its own",
	} {
		x.as(groups)
		res, err := http.Get(ts.URL + "/api/stream?env=prod")
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %v %v", groups, res, err)
		}
		lines := make(chan string, 100)
		go func() {
			defer close(lines)
			buf := make([]byte, 0, 4096)
			chunk := make([]byte, 1024)
			for {
				n, err := res.Body.Read(chunk)
				buf = append(buf, chunk[:n]...)
				for {
					line, rest, found := strings.Cut(string(buf), "\n")
					if !found {
						break
					}
					lines <- line
					buf = []byte(rest)
				}
				if err != nil {
					return
				}
			}
		}()
		deadline := time.After(10 * time.Second)
		for x.s.Hub.Clients() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		for i := range events {
			x.s.Hub.Publish(&events[i])
		}
		x.s.Hub.Invalidate("prod")
		var titles []string
		for refreshed := false; !refreshed; {
			select {
			case line := <-lines:
				switch {
				case strings.HasPrefix(line, "data: {\"scopes\""):
					refreshed = true // sent after the events, to everybody who counts something
				case strings.HasPrefix(line, "data: "):
					var ev model.LiveEvent
					x.must(json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev))
					titles = append(titles, ev.Title)
				}
			case <-deadline:
				t.Fatalf("%s: nothing after %q", groups, titles)
			}
		}
		res.Body.Close()
		for range lines {
		}
		for x.s.Hub.Clients() != 0 {
			time.Sleep(5 * time.Millisecond)
		}
		if got := strings.Join(titles, "|"); got != want {
			t.Errorf("%s is told %q, want %q", groups, got, want)
		}
	}
	x.as("stranger")
	if res, err := http.Get(ts.URL + "/api/stream?env=prod"); err != nil || res.StatusCode != http.StatusForbidden {
		t.Errorf("somebody with no binding listens: %v %v", res, err)
	}

	// The policy changes while somebody listens: once prod is not theirs anymore,
	// they are told nothing more, and the stream ends.
	x.as("pay-prod")
	res, err := http.Get(ts.URL + "/api/stream?env=prod")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatal(res, err)
	}
	for x.s.Hub.Clients() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	x.s.Hub.Publish(&events[6])
	// Told as the policy was when the event came: wait for it before the change.
	var told []byte
	for chunk := make([]byte, 1024); !strings.Contains(string(told), "its own"); {
		n, err := res.Body.Read(chunk)
		if told = append(told, chunk[:n]...); err != nil {
			t.Fatalf("told %q, then %v", told, err)
		}
	}
	without, _, err := access.Parse([]byte(strings.Replace(teamsPolicy, `"envs": ["prod"], "namespaces": ["pay"]`, `"envs": ["dev"], "namespaces": ["pay"]`, 1)))
	x.must(err)
	x.policy.Set(without)
	x.s.Hub.Publish(&model.LiveEvent{ID: 8, Env: "prod", Type: model.EventDeployed, Title: "after the change zzb", Workload: &api})
	ended := make(chan string)
	go func() {
		rest, _ := io.ReadAll(res.Body)
		ended <- string(rest)
	}()
	select {
	case rest := <-ended:
		if strings.Contains(rest, "after the change") {
			t.Errorf("told %q after the change", rest)
		}
	case <-time.After(10 * time.Second):
		t.Error("the stream of somebody who lost prod goes on")
	}
	res.Body.Close()
}

// An API token does what its owner may now, less what its role and its scope
// leave out: limited to what a group reads, it is answered as that group is.
func TestAccessTokens(t *testing.T) {
	x := newSiteWith(t, strings.Replace(teamsPolicy, `"bindings": [`, `"bindings": [
	{"name": "tokens", "groups": ["sec", "team-pay", "cto", "pay-prod", "hr"], "grant": ["tokens:create"]},
	{"name": "administration of the tokens", "groups": ["sec"], "grant": ["tokens:admin"]},`, 1))
	x.s.Tokens = auth.NewTokens(x.st, "oidc", auth.Policy{Access: x.policy}, nil, x.s.Log)
	x.h = x.s.Handler()
	ctx := context.Background()
	openssl := vuln("CVE-2099-0001", model.Critical, "openssl", "deb", "3.0.8", "3.0.9")
	x.runs("prod", "prod-1", "pay", "api", "acme/pay-api:1.0", "sha256:payapi1", model.ExposureInternet, openssl,
		notLinked(vuln("CVE-2099-0003", model.High, "golang.org/x/net", "go-module", "v0.10.0", "0.17.0"), "golang.org/x/net/html.Render"))
	x.runs("dev", "dev-1", "pay", "api", "acme/pay-api:1.1-zzdev", "sha256:payapi11zzdev", model.ExposureNone)
	x.runs("prod", "prod-1", "shop-zzb", "web", "acme/shop-zzb-web:2.0", "sha256:shopzzbweb2", model.ExposureInternet, openssl,
		vuln("CVE-ZZB-0001", model.Critical, "shop-zzb-lib", "deb", "1.0", "1.1"))
	_, err := x.st.AddException(ctx, model.Exception{VulnID: "CVE-ZZB-0001", Package: "shop-zzb-lib", Namespace: "shop-zzb", Justification: "inline_mitigations_already_exist",
		Statement: "Behind the zzb firewall.", Author: "carol-zzb@example.com", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
	x.must(err)

	gets := []string{"/api/v1/summary?env=prod", "/api/v1/summary?env=dev", "/api/v1/summary?env=prod&ns=shop-zzb", "/api/v1/findings?env=prod&include=not-linked,excepted", "/api/v1/findings?env=dev",
		"/api/v1/workloads/prod-1/pay/Deployment/api", "/api/v1/workloads/prod-1/shop-zzb/Deployment/web", "/api/v1/workloads/dev-1/pay/Deployment/api",
		"/api/v1/fix-tasks?env=prod", "/api/v1/fix-tasks?env=dev", "/api/v1/repos/acme/pay-api", "/api/v1/repos/acme/shop-zzb-web", "/api/v1/repos/acme/gitops"}
	answers := func() string {
		t.Helper()
		var all strings.Builder
		for i, path := range gets {
			code, body := x.call(http.MethodGet, path, "")
			fmt.Fprintf(&all, "%d: %d %s\n", i, code, body) // without the path: it names what is asked for
		}
		return all.String()
	}
	type v1Meta struct {
		Envs   []model.EnvInfo
		User   string
		Access v1Access
	}
	meta := func() (m v1Meta) {
		t.Helper()
		code, body := x.call(http.MethodGet, "/api/v1/meta", "")
		if err := json.Unmarshal([]byte(body), &m); err != nil || code != http.StatusOK {
			t.Fatalf("meta: %d %s", code, body)
		}
		return m
	}
	x.as("pay-prod")
	asPayProd := answers()
	x.as("team-pay")
	asTeamPay := answers()
	x.as("sec")
	asSecurity := answers()
	if !strings.Contains(asSecurity, "zzb") || strings.Contains(asTeamPay, "zzb") || !strings.Contains(asTeamPay, "zzdev") || strings.Contains(asPayProd, "zzdev") {
		t.Fatal("the groups do not read what they should")
	}

	// A token of security for the payments in prod: what the readers of pay in prod read.
	const forPayProd = `{"name": "pay in prod", "days": 30, "role": "reader", "scope": {"envs": ["prod"], "namespaces": ["pay"]}}`
	x.as("sec")
	limited := x.token(forPayProd)
	if x.bearer = limited; answers() != asPayProd {
		t.Errorf("a token of security limited to pay in prod reads\n%s\nand the readers of pay in prod\n%s", answers(), asPayProd)
	}
	if m := meta(); m.Access != (v1Access{"reader", true}) || len(m.Envs) != 1 || m.Envs[0].Name != "prod" || m.User != "sec@example.com" {
		t.Errorf("its meta: %+v, envs %+v", m.Access, m.Envs)
	}
	// Without a scope: all that its owner reads, and nothing that its owner writes.
	x.as("sec")
	whole := x.token(`{"name": "everything", "days": 30}`)
	if x.bearer = whole; answers() != asSecurity {
		t.Error("a token of security without a scope does not read what security reads")
	}
	if m := meta(); m.Access != (v1Access{"reader", false}) {
		t.Errorf("its meta: %+v", m.Access)
	}
	for _, write := range []string{"/api/exceptions", "/api/tokens", "/api/exceptions/1/revoke"} {
		if code, body := x.call(http.MethodPost, write, `{}`); code != http.StatusForbidden || !strings.Contains(body, "an API token only reads") {
			t.Errorf("a token posts to %s: %d %s", write, code, body)
		}
	}
	// A scope gives nothing that its owner does not have: the team reads pay, whatever its token names.
	x.as("team-pay")
	wide := x.token(`{"name": "all of prod", "days": 30, "role": "fixer", "scope": {"namespaces": ["*"]}}`)
	if x.bearer = wide; answers() != asTeamPay {
		t.Errorf("a token of the team for every namespace reads\n%s\nand the team\n%s", answers(), asTeamPay)
	}
	// The numbers only, for a dashboard.
	x.as("sec")
	counts := x.token(`{"name": "wall", "days": 30, "role": "summary"}`)
	x.bearer = counts
	if code, body := x.call(http.MethodGet, "/api/v1/summary?env=prod", ""); code != http.StatusOK || !strings.Contains(body, `"workloads":2`) || !strings.Contains(body, `"excepted":1`) {
		t.Errorf("a token for the numbers: %d %s", code, body)
	}
	for _, path := range []string{"/api/v1/findings?env=prod", "/api/v1/fix-tasks?env=prod", "/api/v1/workloads/prod-1/pay/Deployment/api", "/api/v1/summary?env=prod&ns=pay"} {
		if code, body := x.call(http.MethodGet, path, ""); strings.Contains(body, "openssl") || strings.Contains(body, "CVE-") ||
			code != http.StatusForbidden && !strings.Contains(path, "summary") || code == http.StatusForbidden && !strings.Contains(body, "it takes the role reader, and yours is summary") {
			t.Errorf("a token for the numbers reads %s: %d %s", path, code, body)
		}
	}

	// It claims the tasks that it reads when it is a fixer, and no other.
	tasks := func() (ids []string) {
		t.Helper()
		var list struct{ Items []struct{ ID string } }
		_, body := x.call(http.MethodGet, "/api/v1/fix-tasks?env=prod", "")
		x.must(json.Unmarshal([]byte(body), &list))
		for _, task := range list.Items {
			ids = append(ids, task.ID)
		}
		return ids
	}
	x.as("sec")
	all := tasks()
	fixer := x.token(`{"name": "agent", "days": 30, "role": "fixer", "scope": {"namespaces": ["pay"]}}`)
	x.bearer = fixer
	mine := tasks()
	if len(mine) == 0 || len(mine) >= len(all) {
		t.Fatalf("the tasks of pay: %v among %v", mine, all)
	}
	for _, id := range all {
		code, body := x.call(http.MethodPost, "/api/v1/fix-tasks/"+id+"/claim", `{}`)
		_, unknown := x.call(http.MethodPost, "/api/v1/fix-tasks/fx_0000000000000000/claim", `{}`)
		if slices.Contains(mine, id) != (code == http.StatusOK) || code != http.StatusOK && (code != http.StatusNotFound || body != unknown) {
			t.Errorf("a fixer of pay claims %s: %d %s", id, code, body)
		}
	}
	for _, id := range mine {
		if code, body := x.call(http.MethodPost, "/api/v1/fix-tasks/"+id+"/release", `{}`); code != http.StatusOK {
			t.Errorf("a fixer of pay releases %s: %d %s", id, code, body)
		}
	}
	x.bearer = limited
	if code, body := x.call(http.MethodPost, "/api/v1/fix-tasks/"+mine[0]+"/claim", `{}`); code != http.StatusForbidden || !strings.Contains(body, "may not claim fix tasks") {
		t.Errorf("a reader claims: %d %s", code, body)
	}

	// Who is granted their administration lists the tokens of everybody and
	// revokes any; the others, their own.
	owners := func(path string) (code int, names []string, ids map[string]int64) {
		t.Helper()
		var list struct{ Items []model.APIToken }
		code, body := x.call(http.MethodGet, path, "")
		_ = json.Unmarshal([]byte(body), &list)
		ids = map[string]int64{}
		for _, tok := range list.Items {
			names, ids[tok.Name] = append(names, tok.Owner+": "+tok.Name), tok.ID
		}
		slices.Sort(names)
		return code, names, ids
	}
	x.as("team-pay")
	if code, names, _ := owners("/api/tokens"); code != http.StatusOK || !slices.Equal(names, []string{"team-pay@example.com: all of prod"}) {
		t.Errorf("the team lists %d %v", code, names)
	}
	if code, names, _ := owners("/api/tokens?all=1"); code != http.StatusForbidden || names != nil {
		t.Errorf("the team lists the tokens of everybody: %d %v", code, names)
	}
	x.as("sec")
	_, _, ofAll := owners("/api/tokens?all=1")
	if _, names, _ := owners("/api/tokens"); len(names) != 4 || len(ofAll) != 5 || ofAll["all of prod"] == 0 {
		t.Errorf("security lists %v, and of everybody %v", names, ofAll)
	}
	x.as("team-pay")
	if code, body := x.call(http.MethodPost, fmt.Sprintf("/api/tokens/%d/revoke", ofAll["wall"]), `{}`); code != http.StatusNotFound {
		t.Errorf("the team revokes a token of security: %d %s", code, body)
	}
	x.as("sec")
	if code, body := x.call(http.MethodPost, fmt.Sprintf("/api/tokens/%d/revoke", ofAll["all of prod"]), `{}`); code != http.StatusOK {
		t.Errorf("security revokes a token of the team: %d %s", code, body)
	}
	x.bearer = wide
	if code, body := x.call(http.MethodGet, "/api/v1/meta", ""); code != http.StatusUnauthorized {
		t.Errorf("a revoked token: %d %s", code, body)
	}
	x.as("sec")
	if _, body := x.call(http.MethodGet, "/api/meta", ""); !strings.Contains(body, `"tokensAdmin":true`) {
		t.Errorf("the meta of security: %s", body)
	}

	// What its owner may now: out of security and in the team, the tokens follow.
	x.must(x.st.SeePrincipal(ctx, "test|sec", []string{"team-pay"}, time.Now().Add(time.Second)))
	if x.bearer = whole; answers() != asTeamPay {
		t.Errorf("the token of somebody who left security for the team reads\n%s\nand the team\n%s", answers(), asTeamPay)
	}
	if x.bearer = limited; answers() != asPayProd {
		t.Error("the limited token of somebody who left security for the team does not read pay in prod anymore")
	}
	x.bearer = counts
	if code, body := x.call(http.MethodGet, "/api/v1/summary?env=prod", ""); code != http.StatusOK || !strings.Contains(body, `"workloads":1`) || !strings.Contains(body, `"excepted":0`) {
		t.Errorf("the numbers for a token of the team: %d %s", code, body)
	}
	x.must(x.st.SeePrincipal(ctx, "test|sec", []string{"hr"}, time.Now().Add(2*time.Second)))
	for _, token := range []string{whole, limited, counts, fixer} {
		x.bearer = token
		if code, body := x.call(http.MethodGet, "/api/v1/meta", ""); code != http.StatusUnauthorized || strings.Contains(body, "prod") {
			t.Errorf("a token of somebody who is in no group anymore: %d %s", code, body)
		}
	}

	// What is asked for a token is checked, and listed with it.
	x.as("sec")
	for ask, want := range map[string]string{
		`{"name": "a", "days": 1, "role": "editor"}`:                                        `role \"editor\": one of summary, reader, fixer`,
		`{"name": "a", "days": 1, "role": "owner"}`:                                         `role \"owner\"`,
		`{"name": "a", "days": 1, "scope": {"namespaces": ["pay ns"]}}`:                     `namespaces: \"pay ns\"`,
		`{"name": "a", "days": 1, "scope": {"workloads": ["api"]}}`:                         `a workload is namespace/name`,
		`{"name": "a", "days": 1, "scope": {"namespace": ["pay"]}}`:                         `unknown field`,
		`{"name": "a", "days": 1, "scope": {"namespaces": []}}`:                             `namespaces: an empty list`,
		`{"name": "a", "days": 1, "scope": {"envs": ["` + strings.Repeat("e", 300) + `"]}}`: `envs: `,
	} {
		if code, body := x.call(http.MethodPost, "/api/tokens", ask); code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("%s: %d %s, want %q", ask, code, body, want)
		}
	}
	x.as("pay-prod")
	if code, body := x.call(http.MethodPost, "/api/tokens", `{"name": "a", "days": 1, "claims": true}`); code != http.StatusBadRequest || !strings.Contains(body, "role fixer: yours is reader") {
		t.Errorf("a reader asks for a token that claims: %d %s", code, body)
	}
	x.as("stranger")
	if code, body := x.call(http.MethodPost, "/api/tokens", `{"name": "a", "days": 1}`); code != http.StatusForbidden {
		t.Errorf("somebody without a binding: %d %s", code, body)
	}
	// A grant alone lets nobody in: nothing to read, no token to make.
	x.as("hr")
	for _, path := range []string{"/api/meta", "/api/tokens"} {
		if code, body := x.call(http.MethodGet, path, ""); code != http.StatusForbidden || !strings.Contains(body, "no access") {
			t.Errorf("somebody with a grant and no role gets %s: %d %s", path, code, body)
		}
	}
	// Who reads everything, and is not granted the making of tokens.
	x.as("audit")
	for _, path := range []string{"/api/tokens", "/api/tokens/authorize"} {
		if code, body := x.call(http.MethodPost, path, `{"name": "a", "days": 1}`); code != http.StatusForbidden || !strings.Contains(body, "it takes the grant tokens:create") {
			t.Errorf("somebody without the grant posts to %s: %d %s", path, code, body)
		}
	}
	if code, body := x.call(http.MethodGet, "/api/tokens", ""); code != http.StatusOK || !strings.Contains(body, `"items":[]`) {
		t.Errorf("somebody without the grant lists their tokens: %d %s", code, body)
	}
	x.as("sec")
	var listed struct{ Items []model.APIToken }
	_, body := x.call(http.MethodGet, "/api/tokens", "")
	x.must(json.Unmarshal([]byte(body), &listed))
	told := map[string]string{}
	for _, tok := range listed.Items {
		told[tok.Name] = fmt.Sprintf("%s on %s, claims: %t", tok.Role, access.SelectorOf(tok.Scope), tok.Claims)
	}
	if want := map[string]string{"pay in prod": "reader on envs prod, in namespaces pay, claims: false", "everything": "reader on everything, claims: false",
		"wall": "summary on everything, claims: false", "agent": "fixer on namespaces pay, claims: true"}; !reflect.DeepEqual(told, want) {
		t.Errorf("listed as %v", told)
	}
}

// The events of somebody who reads a part of an environment are found behind
// those of the others, however many these are, as far as maxEventsRead.
func TestEventsFarBehind(t *testing.T) {
	x := newSite(t)
	api := model.WorkloadRef{Cluster: "prod-1", Namespace: "pay", Kind: "Deployment", Name: "api"}
	web := model.WorkloadRef{Cluster: "prod-1", Namespace: "shop-zzb", Kind: "Deployment", Name: "web"}
	x.event(model.LiveEvent{Env: "prod", Type: model.EventDeployed, Title: "the first of pay", Workload: &api})
	x.event(model.LiveEvent{Env: "prod", Type: model.EventDeployed, Title: "the second of pay", Workload: &api})
	for i := range eventsBatch + eventsBatch/2 {
		if i == eventsBatch/2+1 { // the last one of the first batch that is read, from the end
			x.event(model.LiveEvent{Env: "prod", Type: model.EventDeployed, Title: "the third of pay", Workload: &api})
		}
		x.event(model.LiveEvent{Env: "prod", Type: model.EventDeployed, Title: fmt.Sprint("of the others zzb ", i), Workload: &web})
	}
	titles := func(path string) (titles []string) {
		t.Helper()
		var list struct{ Items []model.LiveEvent }
		code, body := x.call(http.MethodGet, path, "")
		if err := json.Unmarshal([]byte(body), &list); err != nil || code != http.StatusOK || strings.Contains(body, "zzb") && x.who.Groups[0] != "sec" {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		for _, ev := range list.Items {
			titles = append(titles, ev.Title)
		}
		return titles
	}
	x.as("pay-prod")
	if got := titles("/api/events?env=prod"); !slices.Equal(got, []string{"the third of pay", "the second of pay", "the first of pay"}) {
		t.Errorf("a reader of pay is told %q", got)
	}
	if got := titles("/api/events?env=prod&limit=2"); !slices.Equal(got, []string{"the third of pay", "the second of pay"}) {
		t.Errorf("the last ones for a reader of pay: %q", got)
	}
	x.as("sec")
	if got := titles("/api/events?env=prod&limit=500"); len(got) != 500 || got[0] != fmt.Sprint("of the others zzb ", eventsBatch+eventsBatch/2-1) {
		t.Errorf("security is told %d events, the last one %q", len(got), got[0])
	}
}

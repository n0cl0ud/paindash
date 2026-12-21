package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
// read prod, the direction with the numbers of everything, and security.
const teamsPolicy = `{"version": 1, "bindings": [
	{"name": "payments", "groups": ["team-pay"], "role": "editor", "namespaces": ["pay"]},
	{"name": "payments in prod", "groups": ["pay-prod"], "role": "reader", "envs": ["prod"], "namespaces": ["pay"]},
	{"name": "direction", "groups": ["cto"], "role": "summary"},
	{"name": "security", "groups": ["sec"], "role": "editor"}]}`

// site is a paindash with its database, a policy, and whoever the test says is
// signed in.
type site struct {
	*testing.T
	s   *Server
	st  *store.Store
	h   http.Handler
	who model.User
	at  time.Time
}

func newSite(t *testing.T) *site {
	t.Helper()
	p, warnings, err := access.Parse([]byte(teamsPolicy))
	if err != nil || len(warnings) != 0 {
		t.Fatal(err, warnings)
	}
	x := &site{T: t, st: storetest.Open(t), at: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)}
	x.s = testServer(nil)
	x.s.Store, x.s.fixClaims = x.st, nil
	x.s.Envs, x.s.Promotion, x.s.GitOpsRepo = []string{"prod", "dev"}, []string{"dev", "prod"}, "acme/gitops"
	x.s.FirstParty = view.FirstParty{Owners: []string{"acme"}, Registries: []string{"registry.example"}}
	x.s.now = func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }
	x.s.Policy = func() *access.Policy { return p }
	x.s.Auth = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := x.who
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), &u)))
		})
	}
	x.h = x.s.Handler()
	return x
}

// as signs somebody in, by their groups.
func (x *site) as(groups ...string) {
	name := strings.Join(groups, "+")
	x.who = model.User{Email: name + "@example.com", Subject: "test|" + name, Groups: groups}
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
	x.event(model.LiveEvent{Env: "prod", Type: model.EventVulnsNew, Title: "New CVEs published: 2 in prod", Delta: &model.Delta{Added: 2}})
	everywhere, err := x.st.AddException(ctx, model.Exception{VulnID: "CVE-2099-0002", Package: "zlib", Justification: "vulnerable_code_not_present", Statement: "Not built with it, anywhere.",
		Author: "sec@example.com", ExpiresAt: time.Now().Add(90 * 24 * time.Hour)})
	x.must(err)
	x.event(model.LiveEvent{Env: "prod", Type: model.EventExceptionAdd, Title: "Exception added: CVE-2099-0002 in zlib", Scope: &model.EventScope{}})
	x.point("prod", 1, "Deployment pay/api deployed")

	// The answers that are compared: every route that reads, about what is theirs
	// and about what will be the others'.
	const pay, shop = "/prod-1/pay/Deployment/api", "/prod-1/shop-zzb/Deployment/web"
	gets := []string{
		"/api/meta", "/api/v1/meta",
		"/api/summary", "/api/summary?env=prod", "/api/summary?env=dev", "/api/summary?env=lab", "/api/summary?env=prod&ns=pay", "/api/summary?env=prod&ns=shop-zzb",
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
	prodFirst := answers("pay-prod")

	// More of pay, in another env: the team reads it, its readers of prod do not.
	x.runs("dev", "dev-1", "pay", "api", "acme/pay-api:1.1-zzdev", "sha256:payapi11zzdev", model.ExposureNone, zlib)
	x.event(model.LiveEvent{Env: "dev", Type: model.EventVulnsNew, Title: "New CVEs published: 1 in dev zzdev"})
	x.point("dev", 0, "Deployment pay/api deployed zzdev")
	prodSecond, teamSecond := answers("pay-prod"), answers("team-pay")
	same("the readers of pay in prod", "after pay runs in dev", prodFirst, prodSecond)
	without("a reader of pay in prod", prodSecond, "zzdev")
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
	x.runs("lab", "lab-1", "lab-zzb", "broken", "acme/lab-zzb-broken:1", "sha256:labzzbbroken", model.ExposureNone)
	_, err = x.st.FailScan(ctx, "sha256:labzzbbroken", "pull denied with the token zzb-secret", 0)
	x.must(err)
	x.event(model.LiveEvent{Env: "prod", Type: model.EventVulnsNew, Title: "New CVEs published: 5 in prod, zzb included", Delta: &model.Delta{Added: 5}})
	x.event(model.LiveEvent{Env: model.AllEnvs, Type: model.EventDBUpdated, Title: "Vulnerability DB updated, 7 images rematched zzb"})
	hidden, err := x.st.AddException(ctx, model.Exception{VulnID: "CVE-ZZB-0001", Package: "shop-zzb-lib", Namespace: "shop-zzb", Justification: "inline_mitigations_already_exist",
		Statement: "Behind the zzb firewall.", Author: "carol-zzb@example.com", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
	x.must(err)
	x.event(model.LiveEvent{Env: "prod", Type: model.EventExceptionAdd, Title: "Exception added: CVE-ZZB-0001 in shop-zzb-lib (namespace shop-zzb)", Scope: &model.EventScope{Namespace: "shop-zzb"}})
	revoked, err := x.st.AddException(ctx, model.Exception{VulnID: "CVE-2099-0001", Package: "openssl", Namespace: "shop-zzb", Workload: "web", Justification: "component_not_present",
		Statement: "zzb does not ship it.", Author: "carol-zzb@example.com", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
	x.must(err)
	_, _, err = x.st.RevokeException(ctx, revoked.ID, "dave-zzb@example.com")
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
			c.By, c.PullRequest = "dave-zzb@example.com", "https://github.com/acme/gitops/pull/999?zzb"
			_, _, err = x.st.ClaimFix(ctx, c)
		}
		x.must(err)
	}

	prodThird, teamThird := answers("pay-prod"), answers("team-pay")
	same("the readers of pay in prod", "after the others", prodFirst, prodThird)
	same("the team of pay", "after the others", teamSecond, teamThird)
	without("a reader of pay in prod", prodThird, "zzb", "zzdev")
	without("the team of pay", teamThird, "zzb")
	// The direction counts everything, and reads the name of nothing.
	direction := answers("cto")
	without("the direction", direction, "zzb", "zzdev", "pay-api", "openssl", "cve-", "sec@example.com", "deployed", "pull denied")
	var counted model.Summary
	x.must(json.Unmarshal([]byte(direction["/api/summary?env=prod"].body), &counted))
	if counted.BySeverity[model.Critical] != 1 || counted.BySeverity[model.High] != 1 || counted.Excepted != 2 || counted.WorkloadsTotal != 5 || counted.NotLinked != 2 || counted.Images.Failed != 1 {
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
		"/api/exceptions/openvex?include=not-linked", "/api/workloads" + shop} {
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
}

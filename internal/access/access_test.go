package access

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

func policy(t *testing.T, bindings string) *Policy {
	t.Helper()
	p, _, err := Parse([]byte(`{"version": 1, "bindings": [` + bindings + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern, s string
		want       bool
	}{
		{"pay", "pay", true}, {"pay", "payments", false}, {"pay", "", false}, {"", "", true},
		{"*", "", true}, {"*", "anything/at-all", true},
		{"pay-*", "pay-api", true}, {"pay-*", "pay-", true}, {"pay-*", "pay", false}, {"pay-*", "repay-api", false},
		{"*-prod", "eu-prod", true}, {"*-prod", "eu-prod-2", false},
		{"pay/*", "pay/api", true}, {"pay/*", "payments/api", false}, {"*/api", "pay/api", true}, {"*/api", "pay/api-2", false},
		{"a*b*c", "abc", true}, {"a*b*c", "a-b-c", true}, {"a*b*c", "ac", false}, {"a*b*c", "abcb", false}, {"a*b*c", "abcbc", true},
		{"*a*", "banana", true}, {"**", "x", true}, {"a**b", "ab", true},
		{"p?y", "pay", false}, {"p[a]y", "pay", false}, {"pay.", "payx", false}, // nothing but * is special
	} {
		if got := Match(tc.pattern, tc.s); got != tc.want {
			t.Errorf("Match(%q, %q) = %t", tc.pattern, tc.s, got)
		}
	}
}

const teams = `
	{"name": "direction", "groups": ["cto"], "role": "summary"},
	{"name": "payments", "groups": ["team-pay"], "role": "editor", "namespaces": ["pay", "pay-*"]},
	{"name": "payments in prod, to read", "groups": ["pay-oncall"], "role": "reader", "envs": ["prod"], "namespaces": ["pay"]},
	{"name": "one workload", "groups": ["contractor"], "role": "fixer", "workloads": ["shop/api"]},
	{"name": "the clusters of Europe", "groups": ["eu"], "role": "reader", "clusters": ["eu-*"]},
	{"name": "security", "groups": ["sec"], "role": "editor"},
	{"name": "tokens", "authenticated": true, "grant": ["tokens:create"]},
	{"name": "administrators", "groups": ["sec"], "grant": ["tokens:admin"]}`

// What each group may do with a container: the highest of its bindings that
// select it, and nothing where none does.
func TestLevels(t *testing.T) {
	p := policy(t, teams)
	for _, tc := range []struct {
		groups                        string
		env, cluster, namespace, name string
		want                          Level
	}{
		{"cto", "prod", "eu-1", "pay", "api", Summary},
		{"cto", "dev", "us-1", "anything", "at-all", Summary},
		{"team-pay", "prod", "eu-1", "pay", "api", Editor},
		{"team-pay", "dev", "us-1", "pay-gateway", "worker", Editor},
		{"team-pay", "prod", "eu-1", "payroll", "api", None}, // not pay, nor pay-something
		{"team-pay", "prod", "eu-1", "shop", "api", None},
		{"pay-oncall", "prod", "eu-1", "pay", "api", Reader},
		{"pay-oncall", "test", "eu-1", "pay", "api", None},
		{"pay-oncall", "prod", "eu-1", "pay-gateway", "api", None},
		{"contractor", "prod", "eu-1", "shop", "api", Fixer},
		{"contractor", "prod", "eu-1", "shop", "api-2", None},
		{"contractor", "prod", "eu-1", "shop2", "api", None},
		{"eu", "prod", "eu-1", "shop", "api", Reader},
		{"eu", "prod", "us-1", "shop", "api", None},
		{"sec", "dev", "us-1", "anything", "at-all", Editor},
		{"cto,team-pay", "prod", "eu-1", "pay", "api", Editor},
		{"cto,team-pay", "prod", "eu-1", "shop", "api", Summary},
		{"pay-oncall,eu,contractor", "prod", "eu-1", "shop", "api", Fixer},
		{"nobody", "prod", "eu-1", "pay", "api", None},
		{"", "prod", "eu-1", "pay", "api", None},
	} {
		a := p.For(strings.Split(tc.groups, ","), nil)
		if got := a.Level(tc.env, tc.cluster, tc.namespace, tc.name); got != tc.want {
			t.Errorf("%s on %s/%s/%s/%s: %s, want %s", tc.groups, tc.env, tc.cluster, tc.namespace, tc.name, got, tc.want)
		}
		c := model.Container{Env: tc.env, WorkloadRef: model.WorkloadRef{Cluster: tc.cluster, Namespace: tc.namespace, Name: tc.name}}
		if a.Of(&c) != tc.want {
			t.Errorf("%s: the container is told otherwise", tc.groups)
		}
	}
	for groups, want := range map[string]struct {
		enters, restricted bool
		max                Level
		all                Level // the highest level it has on everything
		create, admin      bool
		bindings           string
	}{
		"cto":      {true, false, Summary, Summary, true, false, "direction, tokens"},
		"team-pay": {true, true, Editor, None, true, false, "payments, tokens"},
		"sec":      {true, false, Editor, Editor, true, true, "security, tokens, administrators"},
		"sec,cto":  {true, false, Editor, Editor, true, true, "direction, security, tokens, administrators"},
		"stranger": {true, true, None, None, true, false, "tokens"}, // signed in: makes tokens, that read nothing
	} {
		a := p.For(strings.Split(groups, ","), nil)
		all := None
		for l := Summary; l <= Editor; l++ {
			if a.Everything(l) {
				all = l
			}
		}
		if a.Enters() != want.enters || a.Restricted() != want.restricted || a.Max() != want.max || all != want.all ||
			a.Grants(TokensCreate) != want.create || a.Grants(TokensAdmin) != want.admin || strings.Join(a.Bindings(), ", ") != want.bindings {
			t.Errorf("%s: enters=%t restricted=%t max=%s everything=%s create=%t admin=%t by %q", groups, a.Enters(), a.Restricted(), a.Max(), all,
				a.Grants(TokensCreate), a.Grants(TokensAdmin), a.Bindings())
		}
	}
	var none Access
	if none.Enters() || none.Max() != None || none.Level("prod", "eu-1", "pay", "api") != None || none.Everything(Summary) || none.Grants(TokensCreate) || !none.Restricted() {
		t.Error("the access of nobody is one")
	}
	if open := Open(); !open.Enters() || open.Level("prod", "eu-1", "pay", "api") != Editor || !open.Everything(Editor) || !open.Grants(TokensAdmin) || open.Restricted() {
		t.Error("without authentication, something is refused")
	}
}

// What is told of an environment as a whole, its events and its recorded
// history, is for who has the level on all of it; an environment is known to
// who can have it on something there; everything, to who is limited by nothing.
func TestEnvironments(t *testing.T) {
	p := policy(t, teams+`,
	{"name": "all of prod", "groups": ["prod-readers"], "role": "reader", "envs": ["prod", "preprod-*"]},
	{"name": "a cluster of prod", "groups": ["prod-eu"], "role": "reader", "envs": ["prod"], "clusters": ["eu-1"]}`)
	scope := func(s Selector) *Restriction { return &Restriction{Level: Reader, Selector: s} }
	for _, tc := range []struct {
		what, groups string
		token        *Restriction
		level        Level
		reaches      string // of prod, dev: the envs that it can know of
		whole        string // the envs that it has as a whole
		everything   bool
	}{
		{"security", "sec", nil, Reader, "prod dev", "prod dev", true},
		{"security, to edit", "sec", nil, Editor, "prod dev", "prod dev", true},
		{"the direction, to count", "cto", nil, Summary, "prod dev", "prod dev", true},
		{"the direction, to read", "cto", nil, Reader, "", "", false},
		{"a team: its namespaces, wherever they run", "team-pay", nil, Reader, "prod dev", "", false},
		{"the readers of an environment", "prod-readers", nil, Reader, "prod", "prod", false},
		{"the readers of an environment, to fix", "prod-readers", nil, Fixer, "", "", false},
		{"the readers of a cluster of it", "prod-eu", nil, Reader, "prod", "", false},
		{"a namespace of it", "pay-oncall", nil, Reader, "prod", "", false},
		{"a workload", "contractor", nil, Reader, "prod dev", "", false},
		{"a token of security for an environment", "sec", scope(Selector{Envs: []string{"dev"}}), Reader, "dev", "dev", false},
		{"a token of security for a namespace", "sec", scope(Selector{Namespaces: []string{"pay"}}), Reader, "prod dev", "", false},
		{"a token of security for a cluster", "sec", scope(Selector{Clusters: []string{"eu-1"}}), Reader, "prod dev", "", false},
		{"a token of security for a workload", "sec", scope(Selector{Workloads: []string{"pay/api"}}), Reader, "prod dev", "", false},
		{"a token of security for everything", "sec", scope(Selector{}), Reader, "prod dev", "prod dev", true},
		{"a token that reads, asked to fix", "sec", scope(Selector{}), Fixer, "", "", false},
		{"a token of the readers of prod, for dev", "prod-readers", scope(Selector{Envs: []string{"dev"}}), Reader, "", "", false},
		{"a token of the readers of prod, for prod", "prod-readers", scope(Selector{Envs: []string{"prod"}}), Reader, "prod", "prod", false},
	} {
		a := p.For(strings.Split(tc.groups, ","), tc.token)
		var reaches, whole []string
		for _, env := range []string{"prod", "dev"} {
			if a.ReachesEnv(env, tc.level) {
				reaches = append(reaches, env)
			}
			if a.WholeEnv(env, tc.level) {
				whole = append(whole, env)
			}
		}
		if got := strings.Join(reaches, " "); got != tc.reaches {
			t.Errorf("%s reaches %q, want %q", tc.what, got, tc.reaches)
		}
		if got := strings.Join(whole, " "); got != tc.whole {
			t.Errorf("%s has as a whole %q, want %q", tc.what, got, tc.whole)
		}
		if got := a.Everything(tc.level); got != tc.everything {
			t.Errorf("%s has everything: %t", tc.what, got)
		}
	}
	if a := p.For([]string{"prod-readers"}, nil); !a.ReachesEnv("preprod-eu", Reader) || !a.WholeEnv("preprod-eu", Reader) || a.WholeEnv("preprod", Reader) {
		t.Error("the patterns of the environments are not followed")
	}
}

// An API token keeps at most what its owner has, on what it names.
func TestTokenRestriction(t *testing.T) {
	p := policy(t, teams)
	restricted := func(role string, s Selector) *Restriction {
		t.Helper()
		r, err := Restrict(role, s)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, tc := range []struct {
		what, groups string
		token        *Restriction
		pay, payDev  Level // on prod/eu-1/pay/api, and on dev/eu-1/pay/api
		shop         Level
	}{
		{"the owner", "team-pay", nil, Editor, Editor, None},
		{"a token of an editor, to fix", "team-pay", restricted("fixer", Selector{}), Fixer, Fixer, None},
		{"to read prod", "team-pay", restricted("reader", Selector{Envs: []string{"prod"}}), Reader, None, None},
		{"for the numbers", "team-pay", restricted("summary", Selector{}), Summary, Summary, None},
		{"for more than its owner has", "pay-oncall", restricted("fixer", Selector{}), Reader, None, None},
		{"for what its owner does not read", "team-pay", restricted("reader", Selector{Namespaces: []string{"shop"}}), None, None, None},
		{"of security, for one namespace", "sec", restricted("reader", Selector{Namespaces: []string{"shop"}}), None, None, Reader},
	} {
		a := p.For(strings.Split(tc.groups, ","), tc.token)
		if pay, dev, shop := a.Level("prod", "eu-1", "pay", "api"), a.Level("dev", "eu-1", "pay", "api"), a.Level("prod", "eu-1", "shop", "api"); pay != tc.pay || dev != tc.payDev || shop != tc.shop {
			t.Errorf("%s: %s, %s and %s", tc.what, pay, dev, shop)
		}
		if tc.token != nil {
			if a.Grants(TokensCreate) || a.Grants(TokensAdmin) || a.Max() > Fixer || a.Everything(Editor) {
				t.Errorf("%s: a token that makes tokens, or edits", tc.what)
			}
			if _, ok := a.MayExcept("pay", ""); ok {
				t.Errorf("%s: a token that records exceptions", tc.what)
			}
			if a.Key() == p.For(strings.Split(tc.groups, ","), nil).Key() {
				t.Errorf("%s: the key of its owner", tc.what)
			}
		}
	}
	sec := p.For([]string{"sec"}, restricted("reader", Selector{}))
	if !sec.Everything(Reader) || sec.Everything(Fixer) || sec.Restricted() {
		t.Error("a token of security that reads everything")
	}
	for role, s := range map[string]Selector{"editor": {}, "admin": {}, "": {}, "reader": {Namespaces: []string{"pay/x"}}, "fixer": {Workloads: []string{"api"}}, "summary": {Envs: []string{""}}} {
		if r, err := Restrict(role, s); err == nil {
			t.Errorf("a token restricted to %q on %+v: %+v", role, s, r)
		}
	}
}

// Who answers for an exception: an editor of everything that it names, in
// every environment and cluster, since it applies in all of them.
func TestMayExcept(t *testing.T) {
	p := policy(t, teams+`,
	{"name": "payments in prod, to edit", "groups": ["pay-prod"], "role": "editor", "envs": ["prod"], "namespaces": ["pay"]},
	{"name": "one workload, to edit", "groups": ["api-owner"], "role": "editor", "workloads": ["shop/api", "pay-*/gateway"]},
	{"name": "shop, to fix", "groups": ["shop-fix"], "role": "fixer", "namespaces": ["shop"]}`)
	for _, tc := range []struct {
		groups, namespace, workload string
		by                          string // "": refused
	}{
		{"sec", "", "", "security"}, {"sec", "pay", "", "security"}, {"sec", "pay", "api", "security"},
		{"team-pay", "", "", ""}, // for everything: not theirs
		{"team-pay", "pay", "", "payments"}, {"team-pay", "pay-gateway", "worker", "payments"},
		{"team-pay", "payroll", "", ""}, {"team-pay", "shop", "api", ""},
		{"pay-prod", "pay", "", ""}, {"pay-prod", "pay", "api", ""}, // an exception is not for prod alone
		{"api-owner", "shop", "api", "one workload, to edit"}, {"api-owner", "pay-eu", "gateway", "one workload, to edit"},
		{"api-owner", "shop", "", ""}, {"api-owner", "shop", "web", ""}, {"api-owner", "", "", ""},
		{"shop-fix", "shop", "api", ""}, {"cto", "pay", "", ""}, {"pay-oncall", "pay", "", ""}, {"nobody", "pay", "", ""},
		{"shop-fix,api-owner", "shop", "api", "one workload, to edit"},
	} {
		by, ok := p.For(strings.Split(tc.groups, ","), nil).MayExcept(tc.namespace, tc.workload)
		if ok != (tc.by != "") || by != tc.by {
			t.Errorf("%s for %q/%q: %t by %q, want %q", tc.groups, tc.namespace, tc.workload, ok, by, tc.by)
		}
	}
	if by, ok := Open().MayExcept("", ""); !ok || by == "" {
		t.Error("without authentication, nobody records exceptions")
	}
	// How far its exceptions reach, for the form that records them.
	for groups, want := range map[string]string{"sec": "all", "team-pay": "some", "api-owner": "some", "pay-prod": "", "shop-fix": "", "cto": "", "nobody": "", "pay-prod,team-pay": "some", "cto,sec": "all"} {
		if got := p.For(strings.Split(groups, ","), nil).Excepts(); got != want {
			t.Errorf("the exceptions of %s reach %q, want %q", groups, got, want)
		}
	}
	if got := p.For([]string{"sec"}, &Restriction{Level: Fixer}).Excepts() + Open().Excepts() + (Access{}).Excepts(); got != "all" {
		t.Errorf("a token, no authentication, nobody: %q", got)
	}
}

// Which exceptions somebody reads: the ones for everything, and the ones that
// can cover what one of their bindings reads.
func TestSees(t *testing.T) {
	p := policy(t, teams+`,
	{"name": "any api", "groups": ["api-readers"], "role": "reader", "workloads": ["*/api"]}`)
	exception := func(ns, wl string) model.Exception { return model.Exception{Namespace: ns, Workload: wl} }
	for _, tc := range []struct {
		groups, namespace, workload string
		want                        bool
	}{
		{"team-pay", "", "", true}, {"team-pay", "pay", "", true}, {"team-pay", "pay-eu", "api", true}, {"team-pay", "shop", "", false}, {"team-pay", "shop", "api", false},
		{"pay-oncall", "pay", "", true}, {"pay-oncall", "shop", "", false},
		{"contractor", "shop", "api", true}, {"contractor", "shop", "", true}, {"contractor", "shop", "web", false}, {"contractor", "pay", "", false},
		{"api-readers", "anything", "", true}, {"api-readers", "anything", "api", true}, {"api-readers", "anything", "web", false},
		{"eu", "shop", "web", true}, {"sec", "shop", "web", true},
		{"cto", "", "", false}, {"cto", "pay", "", false}, // the numbers, not what is written
		{"nobody", "", "", false},
	} {
		if got := p.For(strings.Split(tc.groups, ","), nil).Sees(exception(tc.namespace, tc.workload)); got != tc.want {
			t.Errorf("%s reads the exception for %q/%q: %t", tc.groups, tc.namespace, tc.workload, got)
		}
	}
	token, _ := Restrict("summary", Selector{})
	if p.For([]string{"sec"}, token).Sees(exception("", "")) {
		t.Error("a token for the numbers reads exceptions")
	}
	token, _ = Restrict("reader", Selector{Namespaces: []string{"shop"}})
	if a := p.For([]string{"sec"}, token); !a.Sees(exception("shop", "api")) || a.Sees(exception("pay", "")) || !a.Sees(exception("", "")) {
		t.Error("a token for one namespace reads the exceptions of another one, or not its own")
	}
}

// Properties that hold whatever the policy: a binding more never takes
// anything back, an API token never adds anything, and the exception that
// covers a container somebody reads is one they read.
func TestProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(2026, 12))
	names := func(of []string, n int) []string {
		var out []string
		for range r.IntN(n + 1) {
			out = append(out, of[r.IntN(len(of))])
		}
		return out
	}
	envs, clusters, namespaces := []string{"prod", "test", "dev"}, []string{"eu-1", "eu-2", "us-1", "*", "eu-*"}, []string{"pay", "pay-eu", "shop", "pay*", "*", "s*p"}
	workloads := []string{"pay/api", "shop/api", "*/api", "pay/*", "shop/web", "*/*"}
	groups := []string{"a", "b", "c", "d"}
	selector := func() Selector {
		return Selector{Envs: names(envs, 2), Clusters: names(clusters, 1), Namespaces: names(namespaces, 2), Workloads: names(workloads, 2)}
	}
	containers := []model.Container{}
	for _, env := range envs {
		for _, cluster := range []string{"eu-1", "eu-2", "us-1"} {
			for _, ns := range []string{"pay", "pay-eu", "shop", "shipping"} {
				for _, name := range []string{"api", "web"} {
					containers = append(containers, model.Container{Env: env, WorkloadRef: model.WorkloadRef{Cluster: cluster, Namespace: ns, Name: name}})
				}
			}
		}
	}
	for range 300 {
		p := &Policy{id: "random", named: map[string]bool{}}
		for i := range 1 + r.IntN(6) {
			p.bindings = append(p.bindings, &binding{name: fmt.Sprint(i), groups: names(groups, 2), level: Level(1 + r.IntN(4)), Selector: selector()})
		}
		mine := names(groups, 3)
		a := p.For(mine, nil)
		more := &Policy{id: "more", named: p.named, bindings: append(slices.Clone(p.bindings), &binding{name: "more", groups: names(groups, 2), level: Level(1 + r.IntN(4)), Selector: selector()})}
		wider := more.For(mine, nil)
		token := &Restriction{Level: Level(1 + r.IntN(3)), Selector: selector()}
		narrower := p.For(mine, token)
		for i := range containers {
			c := &containers[i]
			level := a.Of(c)
			if wider.Of(c) < level {
				t.Fatalf("a binding more takes something back on %+v", c)
			}
			if got := narrower.Of(c); got > level || got > token.Level {
				t.Fatalf("a token adds something on %+v: %s, its owner has %s", c, got, level)
			}
			// By what each binding says alone: the highest of the ones that select it.
			want := None
			for _, b := range a.bindings {
				if b.selects(c.Env, c.Cluster, c.Namespace, c.Name) {
					want = max(want, b.level)
				}
			}
			if level != want {
				t.Fatalf("%s on %+v, and the highest of its bindings is %s", level, c, want)
			}
			for _, e := range []model.Exception{{}, {Namespace: c.Namespace}, {Namespace: c.Namespace, Workload: c.Name}} {
				if level >= Reader && !a.Sees(e) {
					t.Fatalf("reads %+v, and not the exception %+v that covers it", c, e)
				}
				if level >= Summary && !a.concerns(e, Summary) {
					t.Fatalf("counts %+v, and not the exception %+v that covers it", c, e)
				}
				if narrower.Sees(e) && !a.Sees(e) {
					t.Fatalf("a token reads the exception %+v, and not its owner", e)
				}
				if by, ok := a.MayExcept(e.Namespace, e.Workload); ok && (level < Editor || by == "") {
					t.Fatalf("answers for the exception %+v, as %s on %+v that it covers", e, level, c)
				}
			}
		}
		if a.Everything(Reader) && slices.ContainsFunc(containers, func(c model.Container) bool { return a.Of(&c) < Reader }) {
			t.Fatal("reads everything, but for a container")
		}
		if narrower.Max() > a.Max() || wider.Max() < a.Max() || a.Key() == narrower.Key() {
			t.Fatal("the highest levels, or the keys, do not follow")
		}
	}
}

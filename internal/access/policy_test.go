package access

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

func TestParse(t *testing.T) {
	p, warnings, err := Parse([]byte(`{"version": 1, "bindings": [
		{"name": "direction", "groups": ["cto"], "role": "summary"},
		{"name": "payments", "groups": ["team-pay", "pay-leads"], "role": "editor", "namespaces": ["pay", "pay-*"]},
		{"name": "tokens", "authenticated": true, "grant": ["tokens:create"]}]}`))
	if err != nil || len(warnings) != 0 || len(p.bindings) != 3 || p.ID() == "" {
		t.Fatalf("%v, warnings %q, %+v", err, warnings, p)
	}
	if got := p.Relevant([]string{"everyone", "pay-leads", "cto", "staff"}); !slices.Equal(got, []string{"pay-leads", "cto"}) {
		t.Errorf("the groups it looks at: %q", got)
	}
	other, _, _ := Parse([]byte(`{"version": 1, "bindings": [{"name": "direction", "groups": ["cto"], "role": "reader"}]}`))
	if other.ID() == p.ID() || p.For([]string{"cto"}, nil).Key() == other.For([]string{"cto"}, nil).Key() {
		t.Error("two policies under the same name")
	}
	if a, b := p.For([]string{"cto", "x"}, nil), p.For([]string{"y", "cto"}, nil); a.Key() != b.Key() || a.Key() == p.For([]string{"team-pay"}, nil).Key() {
		t.Errorf("the keys of the same bindings: %q and %q", a.Key(), b.Key())
	}

	const one = `{"name": "a", "groups": ["g"], "role": "reader"}`
	many := func(n int, binding string) string {
		var bs []string
		for i := range n {
			bs = append(bs, fmt.Sprintf(binding, i))
		}
		return strings.Join(bs, ",")
	}
	patterns := func(n int) string {
		return `["` + strings.Join(slices.Repeat([]string{"x"}, n), `","`) + `"]`
	}
	for name, tc := range map[string]struct{ file, want string }{
		"nothing":               {``, "not a policy"},
		"a list":                {`[` + one + `]`, "not a policy"},
		"another version":       {`{"version": 2, "bindings": [` + one + `]}`, "version 2"},
		"no version":            {`{"bindings": [` + one + `]}`, "version 0"},
		"no binding":            {`{"version": 1, "bindings": []}`, "nobody would get in"},
		"a field of another":    {`{"version": 1, "bindings": [` + one + `], "deny": []}`, "unknown field"},
		"a rule that refuses":   {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "deny": true}]}`, "unknown field"},
		"a user by its address": {`{"version": 1, "bindings": [{"name": "a", "users": ["alice@example.com"], "role": "reader"}]}`, "unknown field"},
		"two policies":          {`{"version": 1, "bindings": [` + one + `]} {"version": 1, "bindings": [` + one + `]}`, "something follows"},
		"too many bindings":     {`{"version": 1, "bindings": [` + many(MaxBindings+1, `{"name": "b%d", "groups": ["g"], "role": "reader"}`) + `]}`, "500 at most"},
		"the same name twice":   {`{"version": 1, "bindings": [` + one + `,` + one + `]}`, `another one is named "a"`},
		"no name":               {`{"version": 1, "bindings": [{"groups": ["g"], "role": "reader"}]}`, "a name"},
		"for nobody":            {`{"version": 1, "bindings": [{"name": "a", "role": "reader"}]}`, "for nobody"},
		"for nobody, by a list": {`{"version": 1, "bindings": [{"name": "a", "groups": [], "role": "reader"}]}`, "for nobody"},
		"for all and for some":  {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "authenticated": true, "role": "reader"}]}`, "one or the other"},
		"a group without name":  {`{"version": 1, "bindings": [{"name": "a", "groups": [""], "role": "reader"}]}`, "group"},
		"nothing given":         {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"]}]}`, "gives nothing"},
		"a role of its own":     {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "admin"}]}`, `role "admin": one of summary, reader, fixer, editor`},
		"a role in capitals":    {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "Reader"}]}`, `role "Reader"`},
		"a grant of its own":    {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "grant": ["exceptions:write"]}]}`, `grant "exceptions:write"`},
		"a grant on a namespace": {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "grant": ["tokens:create"], "namespaces": ["pay"]}]}`,
			"a grant is about the instance"},
		"an empty pattern":       {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "namespaces": [""]}]}`, "1 to 200 characters"},
		"a regular expression":   {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "namespaces": ["pay-(eu|us)"]}]}`, "letters, digits"},
		"a question mark":        {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "envs": ["pro?"]}]}`, "letters, digits"},
		"a class":                {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "clusters": ["eu-[12]"]}]}`, "letters, digits"},
		"a space":                {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "namespaces": ["pay, shop"]}]}`, "letters, digits"},
		"a namespace with a /":   {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "namespaces": ["pay/api"]}]}`, "letters, digits"},
		"a workload without its": {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "workloads": ["api"]}]}`, "namespace/name"},
		"a workload with a kind": {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "workloads": ["pay/Deployment/api"]}]}`, "namespace/name"},
		"too many patterns":      {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "namespaces": ` + patterns(MaxPatterns+1) + `}]}`, "50 at most"},
		"too many groups":        {`{"version": 1, "bindings": [{"name": "a", "groups": ` + patterns(MaxPatterns+1) + `, "role": "reader"}]}`, "50 at most"},
		// A list that lost its names would name everything, as a list left out does.
		"no namespace in a list":  {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "namespaces": []}]}`, "namespaces: an empty list: leave it out"},
		"no env in a list":        {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "envs": [], "namespaces": ["pay"]}]}`, "envs: an empty list"},
		"no workload in a list":   {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "workloads": []}]}`, "workloads: an empty list"},
		"no namespace, by a null": {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "namespaces": null}]}`, "null: leave the field out"},
		"no group, by a null":     {`{"version": 1, "bindings": [{"name": "a", "groups": null, "authenticated": true, "role": "summary"}]}`, "null: leave the field out"},
		// What the decoder of Go lets through.
		"a field twice":           {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "summary", "role": "editor"}]}`, `the field "role" is there twice`},
		"the bindings twice":      {`{"version": 1, "bindings": [` + one + `], "bindings": [{"name": "b", "authenticated": true, "role": "editor"}]}`, `the field "bindings" is there twice`},
		"a field in capitals":     {`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "Role": "editor"}]}`, `unknown field "Role"`},
		"the version in capitals": {`{"Version": 1, "bindings": [` + one + `]}`, `unknown field "Version"`},
		"a brace too many":        {`{"version": 1, "bindings": [` + one + `]}}`, "not a policy"},
		"a bracket too many":      {`{"version": 1, "bindings": [` + one + `]}]`, "not a policy"},
		"a comment":               {`{"version": 1, "bindings": [` + one + `]} // for the team`, "not a policy"},
		"cut short":               {`{"version": 1, "bindings": [` + one, "not a policy"},
	} {
		if p, _, err := Parse([]byte(tc.file)); err == nil || p != nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// As many as it takes: read. What a reader probably did not mean: told.
	if _, _, err := Parse([]byte(`{"version": 1, "bindings": [` + many(MaxBindings, `{"name": "b%d", "groups": ["g"], "role": "reader", "namespaces": `+patterns(MaxPatterns)+`}`) + `]}`)); err != nil {
		t.Errorf("the largest policy: %v", err)
	}
	for pattern, warned := range map[string]bool{"team-a*": true, "pay*": true, "pay-*": false, "*": false, "*-prod": false, "eu.*": false, "pay_*": false, "a*b-*": true} {
		_, warnings, err := Parse([]byte(`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "namespaces": ["` + pattern + `"]}]}`))
		if err != nil || (len(warnings) == 1) != warned || warned && !strings.Contains(warnings[0], `binding "a": namespaces: "`+pattern+`" also names`) {
			t.Errorf("%s: %v, warnings %q", pattern, err, warnings)
		}
	}
	if _, warnings, _ := Parse([]byte(`{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "reader", "workloads": ["pay*/api", "pay/*", "*/*"]}]}`)); len(warnings) != 1 {
		t.Errorf("workloads: %q", warnings)
	}
	// Anyone who signs in, as a reader or more: allowed, and told.
	for role, warned := range map[string]bool{"summary": false, "reader": true, "editor": true} {
		_, warnings, err := Parse([]byte(`{"version": 1, "bindings": [{"name": "everybody", "authenticated": true, "role": "` + role + `", "envs": ["dev"]}]}`))
		if err != nil || (len(warnings) == 1) != warned || warned && warnings[0] != `binding "everybody": gives the role `+role+` to anyone who signs in, on envs dev` {
			t.Errorf("%s for anyone: %v, warnings %q", role, err, warnings)
		}
	}
	// The fields of a file are the ones that are read, and no other.
	for _, f := range fields {
		if _, _, err := Parse([]byte(`{"version": 1, "bindings": [` + one + `], "x": {"` + f + `": 1}}`)); err == nil || !strings.Contains(err.Error(), `unknown field "x"`) {
			t.Errorf("%s under an unknown field: %v", f, err)
		}
	}
	if err := strictKeys([]byte(`{"version": 1, "bindings": [{"name": "version", "groups": ["role", "name"], "role": "reader", "namespaces": ["bindings"]}]}`)); err != nil {
		t.Errorf("the names of fields as values: %v", err)
	}
}

// Without a policy file, who gets in and who edits is what the two lists of
// groups always said: each combination of them, for each set of groups.
func TestFromGroups(t *testing.T) {
	sets := [][]string{nil, {"staff"}, {"sec"}, {"staff", "sec"}, {"other"}, {"other", "sec"}, {"staff", "other"}}
	for _, allowed := range [][]string{nil, {"staff"}, {"staff", "sec"}} {
		for _, editors := range [][]string{nil, {"sec"}, {"sec", "leads"}} {
			p := FromGroups(allowed, editors)
			for _, groups := range sets {
				in := func(list []string) bool {
					return slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(list, g) })
				}
				enters := len(allowed) == 0 || in(allowed)
				edits := enters && (len(editors) == 0 || in(editors))
				a := p.For(groups, nil)
				want := None
				switch {
				case edits:
					want = Editor
				case enters:
					want = Fixer // reads everything and claims fix tasks, as any reader did
				}
				_, excepts := a.MayExcept("", "")
				if a.Enters() != enters || a.Max() != want || a.Level("prod", "eu-1", "pay", "api") != want || excepts != edits ||
					a.Grants(TokensCreate) != enters || a.Grants(TokensAdmin) || enters && a.Restricted() || enters && !a.Sees(model.Exception{Namespace: "pay"}) {
					t.Errorf("allowed %q, editors %q, groups %q: enters=%t as %s, excepts=%t, tokens=%t", allowed, editors, groups, a.Enters(), a.Max(), excepts, a.Grants(TokensCreate))
				}
			}
			if got := p.Relevant([]string{"staff", "other", "sec", "leads"}); len(got) != len(slices.Compact(slices.Sorted(slices.Values(slices.Concat(allowed, editors))))) {
				t.Errorf("allowed %q, editors %q: looks at %q", allowed, editors, got)
			}
		}
	}
}

func rootDataset() *model.Dataset {
	c := func(env, cluster, ns, name, digest string) model.Container {
		return model.Container{Env: env, Container: "app", Digest: digest, WorkloadRef: model.WorkloadRef{Cluster: cluster, Namespace: ns, Kind: "Deployment", Name: name}}
	}
	return &model.Dataset{
		Containers: []model.Container{
			c("prod", "eu-1", "pay", "api", "sha256:pay"), c("prod", "eu-1", "pay", "worker", "sha256:shared"),
			c("prod", "eu-1", "shop", "api", "sha256:shop"), c("prod", "eu-1", "shop", "web", "sha256:shared"),
			c("dev", "eu-1", "pay", "api", "sha256:pay-dev"), c("prod", "us-1", "shop", "api", "sha256:failed"),
		},
		Findings: map[string][]model.FindingRow{"sha256:pay": {{VulnID: "CVE-1"}}, "sha256:shared": {{VulnID: "CVE-2"}}, "sha256:shop": {{VulnID: "CVE-3"}},
			"sha256:pay-dev": {{VulnID: "CVE-4"}}},
		NotLinked:   map[string][]model.FindingRow{"sha256:pay": {{VulnID: "CVE-5"}}, "sha256:shop": {{VulnID: "CVE-6"}}},
		Vulns:       map[string]model.Vuln{"CVE-1": {}, "CVE-2": {}, "CVE-3": {}, "CVE-4": {}, "CVE-5": {}, "CVE-6": {}},
		ImageStatus: map[string]string{"sha256:pay": "scanned", "sha256:shared": "scanned", "sha256:shop": "scanned", "sha256:pay-dev": "pending", "sha256:failed": "failed"},
		ImageErrors: map[string]model.ImageError{"sha256:failed": {Error: "denied", Attempts: 2}},
		Exceptions: []model.Exception{{ID: 1, VulnID: "CVE-2"}, {ID: 2, VulnID: "CVE-1", Namespace: "pay"}, {ID: 3, VulnID: "CVE-3", Namespace: "shop", Workload: "api"},
			{ID: 4, VulnID: "CVE-3", Namespace: "shop", Workload: "web"}},
		State: map[string]string{"k": "v"},
	}
}

// The dataset of an access: its containers, what goes with them, and nothing
// that would tell of the others.
func TestRoot(t *testing.T) {
	p := policy(t, teams)
	all := rootDataset()
	root := NewRoot(all)
	describe := func(ds *model.Dataset) string {
		var cs, exceptions []string
		for _, c := range ds.Containers {
			cs = append(cs, c.Env+"/"+c.Namespace+"/"+c.Name)
		}
		for _, e := range ds.Exceptions {
			exceptions = append(exceptions, fmt.Sprint(e.ID))
		}
		keys := func(m map[string][]model.FindingRow) string {
			return strings.ReplaceAll(strings.Join(slices.Sorted(func(yield func(string) bool) {
				for k := range m {
					if !yield(k) {
						return
					}
				}
			}), " "), "sha256:", "")
		}
		status := map[string][]model.FindingRow{}
		for d := range ds.ImageStatus {
			status[d] = nil
		}
		return fmt.Sprintf("%s | findings %s | not linked %s | images %s | errors %d | exceptions %s", strings.Join(cs, " "), keys(ds.Findings), keys(ds.NotLinked), keys(status),
			len(ds.ImageErrors), strings.Join(exceptions, " "))
	}
	for _, tc := range []struct {
		groups string
		level  Level
		want   string // "": the whole
	}{
		{"sec", Editor, ""}, {"sec", Reader, ""}, {"cto", Summary, ""},
		{"cto", Reader, " | findings  | not linked  | images  | errors 0 | exceptions "},
		{"team-pay", Reader, "prod/pay/api prod/pay/worker dev/pay/api | findings pay pay-dev shared | not linked pay | images pay pay-dev shared | errors 0 | exceptions 1 2"},
		{"pay-oncall", Reader, "prod/pay/api prod/pay/worker | findings pay shared | not linked pay | images pay shared | errors 0 | exceptions 1 2"},
		{"pay-oncall", Fixer, " | findings  | not linked  | images  | errors 0 | exceptions "},
		{"contractor", Reader, "prod/shop/api prod/shop/api | findings shop | not linked shop | images failed shop | errors 1 | exceptions 1 3"},
		{"contractor,cto", Summary, ""},
		{"contractor,cto", Reader, "prod/shop/api prod/shop/api | findings shop | not linked shop | images failed shop | errors 1 | exceptions 1 3"},
		{"nobody", Summary, " | findings  | not linked  | images  | errors 0 | exceptions "},
	} {
		a := p.For(strings.Split(tc.groups, ","), nil)
		ds := root.For(a, tc.level)
		switch {
		case tc.want == "" && ds != all:
			t.Errorf("%s as %s: a copy of the whole", tc.groups, tc.level)
		case tc.want != "" && (ds == all || describe(ds) != tc.want):
			t.Errorf("%s as %s:\n got %s\nwant %s", tc.groups, tc.level, describe(ds), tc.want)
		case tc.want != "" && (ds.Unscoped != nil || len(ds.Vulns) != len(all.Vulns) || ds.State["k"] != "v" || root.For(a, tc.level) != ds):
			t.Errorf("%s as %s: the rest of the dataset, or another one at the next call", tc.groups, tc.level)
		}
	}
	if root.Unrestricted() != all || len(all.Containers) != 6 || len(all.Exceptions) != 4 {
		t.Error("the whole changed")
	}
	// What somebody reads is often all that they count: one dataset for both.
	pay := p.For([]string{"team-pay"}, nil)
	if root.For(pay, Summary) != root.For(pay, Reader) {
		t.Error("two datasets for the same containers")
	}
	both := p.For([]string{"contractor", "cto"}, nil)
	if root.For(both, Summary) == root.For(both, Reader) {
		t.Error("the numbers of everything, and the findings of one workload: the same dataset")
	}
	// The same bindings: the same dataset, whoever asks.
	if root.For(p.For([]string{"team-pay", "x"}, nil), Reader) != root.For(pay, Reader) {
		t.Error("a dataset per user")
	}
}

// The datasets kept are bounded, and the ones in use stay.
func TestRootBounded(t *testing.T) {
	all := rootDataset()
	root := NewRoot(all)
	var bindings []string
	for i := range 100 {
		bindings = append(bindings, fmt.Sprintf(`{"name": "b%d", "groups": ["g%d"], "role": "reader", "clusters": ["eu-1", "x%d"]}`, i, i, i))
	}
	p := policy(t, strings.Join(bindings, ","))
	first := root.For(p.For([]string{"g0"}, nil), Reader)
	for i := 1; i < 100; i++ {
		root.For(p.For([]string{fmt.Sprintf("g%d", i)}, nil), Reader)
		if i%4 == 0 && root.For(p.For([]string{"g0"}, nil), Reader) != first {
			t.Fatalf("the one in use was dropped after %d others", i)
		}
	}
	if root.held > maxHeld*len(all.Containers) || len(root.parts) > 2*maxHeld {
		t.Errorf("%d datasets kept, %d containers in all", len(root.parts), root.held)
	}
	// The parts that hold no container are bounded too, by their number: the
	// tokens whose scope reaches nothing.
	sec := policy(t, `{"name": "security", "groups": ["sec"], "role": "editor"}`)
	for i := range 3 * maxParts {
		root.For(sec.For([]string{"sec"}, &Restriction{Level: Reader, Selector: Selector{Namespaces: []string{fmt.Sprintf("nothing-%d", i)}}}), Reader)
	}
	if len(root.parts) > maxParts {
		t.Errorf("%d datasets kept for scopes that reach nothing", len(root.parts))
	}
}

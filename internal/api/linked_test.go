package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

// The vulnerabilities of the demo whose functions no binary links: the first
// one is known to be exploited.
var demoNotLinked = []string{"CVE-2099-0981", "CVE-2099-0982", "CVE-2099-0983"}

// Asked for, the findings that are not linked come with the others, each
// telling which it is; otherwise nothing shows them.
func TestNotLinkedFindings(t *testing.T) {
	h := demoServer(t).Handler()
	type finding struct {
		VulnID, ID  string // of the UI, of /api/v1
		Linked      *bool
		KEV         bool
		Severity    model.Severity
		Symbols     []string
		SymbolCount int
		Promotion   []model.PromotionHint
		Workloads   []model.AffectedContainer
		Containers  []json.RawMessage
	}
	list := func(path string) (items []finding, total int) {
		t.Helper()
		code, body := get(h, path)
		var answer struct {
			Items []finding
			Total int
		}
		if err := json.Unmarshal([]byte(body), &answer); code != http.StatusOK || err != nil {
			t.Fatalf("%s: %d %v %s", path, code, err, body)
		}
		return answer.Items, answer.Total
	}
	for _, api := range []string{"/api/findings", "/api/v1/findings"} {
		for _, env := range []string{"prod", "ops"} {
			path := api + "?env=" + env + "&limit=5000"
			linked, total := list(path)
			for _, f := range linked {
				if f.Linked == nil || !*f.Linked || slices.Contains(demoNotLinked, f.VulnID+f.ID) {
					t.Errorf("%s: %s%s, linked=%v", path, f.VulnID, f.ID, f.Linked)
				}
			}
			all, more := list(path + "&include=not-linked")
			var added []string
			for _, f := range all {
				if f.Linked == nil {
					t.Fatalf("%s: %s%s does not say whether it is linked", path, f.VulnID, f.ID)
				}
				if !*f.Linked {
					added = append(added, f.VulnID+f.ID)
					if len(f.Symbols) == 0 || len(f.Promotion) != 0 || len(f.Workloads)+len(f.Containers) == 0 {
						t.Errorf("%s: %+v", path, f)
					}
				}
			}
			slices.Sort(added)
			if want := map[string][]string{"prod": demoNotLinked, "ops": demoNotLinked[:2]}[env]; !slices.Equal(added, want) || more != total+len(want) {
				t.Errorf("%s: %v not linked, want %v; %d findings with them, %d without", path, added, want, more, total)
			}
			// By urgency, after the linked ones of the same severity: the one known to be
			// exploited comes before whatever is not, and is not among the ones to fix.
			rank := func(f finding) int {
				r := 2 * f.Severity.Rank()
				if f.KEV {
					r += 100
				}
				if *f.Linked {
					r++
				}
				return r
			}
			if !slices.IsSortedFunc(all, func(a, b finding) int { return rank(b) - rank(a) }) {
				t.Errorf("%s: not by urgency, then linked", path)
			}
			if i := slices.IndexFunc(all, func(f finding) bool { return !*f.Linked }); all[i].VulnID+all[i].ID != demoNotLinked[0] || !all[i].KEV || all[i+1].KEV {
				t.Errorf("%s: the first that is not linked is %+v, then %+v", path, all[i], all[i+1])
			}
			if kev, _ := list(path + "&kev=1"); slices.ContainsFunc(kev, func(f finding) bool { return f.VulnID+f.ID == demoNotLinked[0] }) {
				t.Errorf("%s: %s is to fix", path, demoNotLinked[0])
			}
		}
	}
	// Under a scope: the ones of its containers.
	scoped, _ := list("/api/findings?env=prod&include=not-linked&ns=edge&limit=5000")
	var inScope []string
	for _, f := range scoped {
		if !*f.Linked {
			inScope = append(inScope, f.VulnID)
		}
	}
	if slices.Sort(inScope); !slices.Equal(inScope, []string{demoNotLinked[0], demoNotLinked[2]}) {
		t.Errorf("in the namespace of edge-api: %v", inScope)
	}
	// The other filters still apply, and what is asked for with them too.
	if fs, total := list("/api/findings?env=prod&include=not-linked,suspect&q=golang.org/x/crypto&severity=Critical"); total == 0 || !slices.ContainsFunc(fs, func(f finding) bool {
		return f.VulnID == "CVE-2099-0982" && f.SymbolCount == 9 && len(f.Symbols) == model.ShownSymbols
	}) {
		t.Errorf("filtered: %+v", fs)
	}
	if fs, _ := list("/api/findings?env=prod&include=not-linked&severity=Low"); slices.ContainsFunc(fs, func(f finding) bool { return !*f.Linked }) {
		t.Errorf("of another severity: %+v", fs)
	}
	if code, body := get(h, "/api/v1/findings?env=prod&include=not-linked,unlinked"); code != http.StatusBadRequest || !strings.Contains(body, `unknown include \"unlinked\": want suspect, excepted or not-linked`) {
		t.Errorf("an unknown include: %d %s", code, body)
	}
}

// Everything else answers as if they were not there: the counts, the
// workloads, the fix tasks and their prompts.
func TestNotLinkedCountNowhere(t *testing.T) {
	with := demoServer(t)
	without := demoServer(t)
	only := *without.cached
	only.NotLinked = nil
	without.cached = &only
	a, b := with.Handler(), without.Handler()
	same := func(path string) string {
		t.Helper()
		code, got := get(a, path)
		if _, want := get(b, path); code != http.StatusOK || got != want {
			t.Errorf("%s (%d) is not what it is without them", path, code)
		}
		for _, id := range demoNotLinked {
			if strings.Contains(got, id) {
				t.Errorf("%s names %s", path, id)
			}
		}
		return got
	}
	for _, env := range []string{"prod", "test", "dev", "ops"} {
		for _, path := range []string{
			"/api/findings?limit=5000", "/api/findings?kev=1&limit=5000", "/api/findings?severity=Critical,High&fixable=1&limit=5000", // To fix
			"/api/findings?include=suspect,excepted&limit=5000", "/api/workloads", "/api/v1/findings?limit=5000",
			"/api/images?status=pending",
		} {
			same(path + map[bool]string{true: "&", false: "?"}[strings.Contains(path, "?")] + "env=" + env)
		}
		for _, scope := range []string{"todo", "fixable"} {
			var tasks struct{ Items []struct{ ID string } }
			if err := json.Unmarshal([]byte(same("/api/v1/fix-tasks?scope="+scope+"&env="+env)), &tasks); err != nil {
				t.Fatal(err)
			}
			for _, task := range tasks.Items {
				same("/api/v1/fix-tasks/" + task.ID)
			}
		}
		var workloads struct{ Items []model.Workload }
		if err := json.Unmarshal([]byte(same("/api/workloads?env="+env)), &workloads); err != nil {
			t.Fatal(err)
		}
		for _, w := range workloads.Items {
			path := "/" + strings.Join([]string{w.Cluster, w.Namespace, w.Kind, w.Name}, "/")
			same("/api/workloads" + path)
			same("/api/v1/workloads" + path)
			same("/api/workloads" + path + "/prompt")
		}

		var got, want model.Summary
		_, x := get(a, "/api/summary?env="+env)
		_, y := get(b, "/api/summary?env="+env)
		if json.Unmarshal([]byte(x), &got) != nil || json.Unmarshal([]byte(y), &want) != nil {
			t.Fatalf("%s %s", x, y)
		}
		if n := map[string]int{"prod": 3, "test": 3, "dev": 3, "ops": 2}[env]; got.NotLinked != n || want.NotLinked != 0 {
			t.Errorf("%s: %d not linked, want %d", env, got.NotLinked, n)
		}
		if got.NotLinked = 0; got.KEV != want.KEV || got.CriticalFixable != want.CriticalFixable || got.WorkloadsAffected != want.WorkloadsAffected ||
			!slices.Equal(severities(got), severities(want)) || got.Suspect != want.Suspect {
			t.Errorf("%s: the summary changed:\n got %+v\nwant %+v", env, got, want)
		}
	}
	// No prompt to fix what is not linked.
	q := url.Values{"env": {"prod"}, "vuln": {demoNotLinked[0]}, "pkg": {"golang.org/x/net"}, "type": {"go-module"}}
	if code, body := get(a, "/api/prompt?"+q.Encode()); code != http.StatusNotFound {
		t.Errorf("a prompt for it: %d %s", code, body)
	}
}

func severities(s model.Summary) (counts []int) {
	for _, sev := range model.Severities {
		counts = append(counts, s.BySeverity[sev])
	}
	return counts
}

// Asked for, the OpenVEX document says of them what the scans found; otherwise
// it has what somebody answers for, as before.
func TestNotLinkedOpenVEX(t *testing.T) {
	h := demoServer(t).Handler()
	type statement struct {
		Vulnerability struct{ Name string }
		Products      []struct {
			ID            string `json:"@id"`
			Subcomponents []struct {
				ID string `json:"@id"`
			}
		}
		Status, Justification string
		StatusNotes           string  `json:"status_notes"`
		ImpactStatement       *string `json:"impact_statement"`
		Timestamp             string
	}
	export := func(path string) (stmts []statement) {
		t.Helper()
		code, body := get(h, path)
		var doc struct {
			Context    string `json:"@context"`
			Statements []statement
		}
		if err := json.Unmarshal([]byte(body), &doc); code != http.StatusOK || err != nil || doc.Context != "https://openvex.dev/ns/v0.2.0" {
			t.Fatalf("%s: %d %v %s", path, code, err, body)
		}
		return doc.Statements
	}
	if stmts := export("/api/exceptions/openvex"); len(stmts) != 0 {
		t.Errorf("not asked for, among the exceptions: %+v", stmts)
	}
	if stmts := export("/api/exceptions/openvex?include=suspect"); len(stmts) != 0 {
		t.Errorf("asked for something else: %+v", stmts)
	}
	stmts := export("/api/exceptions/openvex?include=not-linked")
	var names []string
	for _, st := range stmts {
		names = append(names, st.Vulnerability.Name)
		if st.Status != "not_affected" || st.Justification != "vulnerable_code_not_present" || st.ImpactStatement != nil || len(st.Products) == 0 || st.Timestamp == "" ||
			!strings.HasPrefix(st.StatusNotes, "Found by paindash, reviewed by nobody: ") {
			t.Errorf("%+v", st)
		}
		for _, p := range st.Products {
			if !strings.HasPrefix(p.ID, "pkg:oci/") || !strings.Contains(p.ID, "@sha256%3A") || len(p.Subcomponents) != 1 || !strings.HasPrefix(p.Subcomponents[0].ID, "pkg:golang/") {
				t.Errorf("%s: %+v", st.Vulnerability.Name, p)
			}
		}
	}
	if !slices.Equal(names, demoNotLinked) {
		t.Fatalf("statements about %v, want %v", names, demoNotLinked)
	}
	if want := "golang.org/x/net/html.Render, golang.org/x/net/html.render1), and the binary has none of them."; !strings.HasSuffix(stmts[0].StatusNotes, want) {
		t.Errorf("the functions of the first: %s", stmts[0].StatusNotes)
	}
	if !strings.Contains(stmts[1].StatusNotes, " and 3 more), and the binary has none of them.") || !strings.Contains(stmts[2].StatusNotes, "(google.golang.org/grpc/xds), ") {
		t.Errorf("the functions of the others: %s\n%s", stmts[1].StatusNotes, stmts[2].StatusNotes)
	}
}

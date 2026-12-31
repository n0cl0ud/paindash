package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

type findingsPage struct {
	Items []v1Finding
	Total int
	Next  string
}

func findingsOfPage(t *testing.T, h http.Handler, query, after string) findingsPage {
	t.Helper()
	code, body := get(h, "/api/v1/findings?"+query+"&after="+url.QueryEscape(after))
	var p findingsPage
	if err := json.Unmarshal([]byte(body), &p); err != nil || code != http.StatusOK || p.Items == nil {
		t.Fatalf("%s after %q: %d %.200s", query, after, code, body)
	}
	return p
}

func ids(fs []v1Finding) (out []string) {
	for _, f := range fs {
		out = append(out, f.ID+" "+f.Package.Name+" "+f.Package.Type+" "+strconv.FormatBool(f.Linked))
	}
	return out
}

// Page after page, the list is the whole one, once.
func TestFindingsPages(t *testing.T) {
	h := demoServer(t).Handler()
	for _, query := range []string{"env=prod", "env=prod&include=suspect,excepted,not-linked", "env=prod&severity=High,Low&ns=checkout"} {
		whole := findingsOfPage(t, h, query+"&limit=5000", "")
		if len(whole.Items) < 8 || whole.Total != len(whole.Items) || whole.Next != "" {
			t.Fatalf("%s: %d of %d, next %q", query, len(whole.Items), whole.Total, whole.Next)
		}
		for _, limit := range []int{1, 7, len(whole.Items) - 1, len(whole.Items), len(whole.Items) + 1} {
			var got []v1Finding
			pages, after := 0, ""
			for {
				p := findingsOfPage(t, h, query+"&limit="+strconv.Itoa(limit), after)
				if pages++; p.Total != whole.Total || len(p.Items) == 0 || len(p.Items) > limit || pages > whole.Total {
					t.Fatalf("%s, page %d of %d: %d items of %d", query, pages, limit, len(p.Items), p.Total)
				}
				got = append(got, p.Items...)
				if after = p.Next; after == "" {
					break
				}
			}
			if !slices.Equal(ids(got), ids(whole.Items)) || pages != (whole.Total+limit-1)/limit {
				t.Errorf("%s, by %d: %d findings in %d pages, want %d", query, limit, len(got), pages, whole.Total)
			}
		}
	}
	for _, bad := range []string{"1", "CVE-2099-0007", "e30"} {
		if code, body := get(h, "/api/v1/findings?env=prod&after="+bad); code != http.StatusBadRequest {
			t.Errorf("after=%s: %d %s", bad, code, body)
		}
	}
}

// The findings that go away between two pages, the last one that was read
// included, make nothing be missed nor told twice.
func TestFindingsPagesWhileItChanges(t *testing.T) {
	s := demoServer(t)
	whole := findingsOfPage(t, s.Handler(), "env=prod&limit=5000", "")
	first := findingsOfPage(t, s.Handler(), "env=prod&limit=10", "")
	gone := map[string]bool{first.Items[2].ID: true, first.Items[9].ID: true, whole.Items[12].ID: true}
	ds := *s.all()
	ds.Findings = map[string][]model.FindingRow{}
	for digest, rows := range s.all().Findings {
		ds.Findings[digest] = slices.DeleteFunc(slices.Clone(rows), func(f model.FindingRow) bool { return gone[f.VulnID] })
	}
	s.use(&ds)
	want := slices.DeleteFunc(slices.Clone(whole.Items[10:]), func(f v1Finding) bool { return gone[f.ID] })
	rest := findingsOfPage(t, s.Handler(), "env=prod&limit=5000", first.Next)
	if !slices.Equal(ids(rest.Items), ids(want)) || rest.Next != "" {
		t.Errorf("%d findings after the first page, want %d", len(rest.Items), len(want))
	}
}

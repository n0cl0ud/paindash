package view

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

// The findings below are in order: each one differs from the one before by what
// decides next.
func placed() []model.Finding {
	f := func(change func(*model.Finding)) model.Finding {
		x := model.Finding{VulnID: "CVE-2", Severity: model.High, Exposure: model.ExposureInternal, EPSS: ptr(0.5), Linked: true, FixedIn: []string{"2"}, Package: model.Package{Name: "lib", Type: "npm"}}
		change(&x)
		return x
	}
	long := strings.Repeat("a", maxPlaceName-1) + "é" // cut in the middle of a character
	return []model.Finding{
		f(func(x *model.Finding) { x.KEV, x.Severity = true, model.Low }),
		f(func(x *model.Finding) { x.Severity = model.Critical; x.Linked = false }),
		f(func(x *model.Finding) { x.Exposure, x.EPSS = model.ExposureInternet, nil }),
		f(func(x *model.Finding) { x.EPSS, x.FixedIn = ptr(0.6), nil }),
		f(func(x *model.Finding) { x.VulnID = "CVE-1"; x.Package.Name = "z" }),
		f(func(x *model.Finding) { x.Package.Name = long + "1" }),
		f(func(x *model.Finding) { x.Package.Name = long + "2" }),
		f(func(*model.Finding) {}),
		f(func(x *model.Finding) { x.Package.Type = "deb" }),
		f(func(x *model.Finding) { x.FixedIn = nil }),
		f(func(x *model.Finding) { x.EPSS = ptr(0.0) }),
		f(func(x *model.Finding) { x.EPSS = nil }),
		f(func(x *model.Finding) { x.Exposure = model.ExposureNone }),
		f(func(x *model.Finding) { x.Linked = false }),
		f(func(x *model.Finding) { x.Severity = model.Unknown }),
	}
}

func TestPlaces(t *testing.T) {
	want := placed()
	// Between two that a hash tells apart, either comes first, always the same.
	for _, i := range []int{5, 7} {
		if PlaceOf(&want[i]).Compare(PlaceOf(&want[i+1])) > 0 {
			want[i], want[i+1] = want[i+1], want[i]
		}
	}
	got := slices.Clone(want)
	for range 20 {
		rand.Shuffle(len(got), func(i, j int) { got[i], got[j] = got[j], got[i] })
		SortByUrgency(got)
		for i := range got {
			if a, b := got[i], want[i]; a.VulnID != b.VulnID || a.Package != b.Package || PlaceOf(&a).Compare(PlaceOf(&b)) != 0 {
				t.Fatalf("%d: %+v, want %+v", i, a, b)
			}
		}
	}
	// A place read from its cursor is the same, seen from all the others.
	for i := range want {
		p, err := ParsePlace(PlaceOf(&want[i]).Cursor())
		if err != nil {
			t.Fatal(err)
		}
		for j := range want {
			if a, b := p.Compare(PlaceOf(&want[j])), PlaceOf(&want[j]).Compare(p); sign(a) != sign(i-j) || sign(b) != sign(j-i) {
				t.Errorf("%d from its cursor, and %d: %d %d", i, j, a, b)
			}
		}
	}
}

func sign(n int) int { return max(-1, min(1, n)) }

func TestCursor(t *testing.T) {
	f := placed()[0]
	f.Package.Name = strings.Repeat("x", 100_000)
	if c := PlaceOf(&f).Cursor(); len(c) > 600 || strings.ContainsAny(c, "+/=&? ") {
		t.Errorf("%d characters: %.80s", len(c), c)
	}
	for _, bad := range []string{"x", "e30", "bnVsbA", "eyJ2IjoiQ1ZFLTEiLCJwIjoiISJ9", "eyJ2IjoxfQ", "[]", "CVE-2099-0007"} {
		if p, err := ParsePlace(bad); err == nil {
			t.Errorf("%s: %+v", bad, p)
		}
	}
}

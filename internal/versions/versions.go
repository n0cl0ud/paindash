// Package versions orders package versions, whatever their ecosystem, well
// enough to pick the fix of an installed one.
package versions

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	prefixRe = regexp.MustCompile(`^(?i:v|go)(\d)`)
	tokenRe  = regexp.MustCompile(`\d+|[A-Za-z]+`)
)

func tokens(v string) []string { return tokenRe.FindAllString(prefixRe.ReplaceAllString(v, "$1"), -1) }

// Compare is a loose version order: semver, Go, apk -rN, Debian revisions...
func Compare(a, b string) int {
	x, y := tokens(a), tokens(b)
	for i := range min(len(x), len(y)) {
		if c := compareToken(x[i], y[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(x), len(y))
}

func compareToken(a, b string) int {
	n, err1 := strconv.ParseUint(a, 10, 64)
	m, err2 := strconv.ParseUint(b, 10, 64)
	if err1 == nil && err2 == nil {
		return cmp.Compare(n, m)
	}
	// Numbers before words: 1.0.1 < 1.0.a. Words without regard to case.
	if (err1 == nil) != (err2 == nil) {
		if err1 == nil {
			return -1
		}
		return 1
	}
	return cmp.Or(strings.Compare(strings.ToLower(a), strings.ToLower(b)), strings.Compare(a, b))
}

// Target returns the version to move an installed one to. Advisories list one
// fix per release line (e.g. 1.10.28, 2.2.28, 2.9.8): it is the lowest one
// above the installed version, never the first of the list. "" when none is
// above it.
func Target(installed string, fixes []string) string {
	best := ""
	for _, f := range fixes {
		if Compare(f, installed) > 0 && (best == "" || Compare(f, best) < 0) {
			best = f
		}
	}
	return best
}

// Sort orders versions, oldest first.
func Sort(vs []string) { slices.SortStableFunc(vs, Compare) }

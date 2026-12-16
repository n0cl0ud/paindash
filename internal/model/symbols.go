package model

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MergeSymbols adds up lists of Go functions ("net/http.Client.Do"), those of
// public APIs first: they tell which feature is concerned.
func MergeSymbols(lists ...[]string) []string {
	all := slices.Concat(lists...)
	slices.SortFunc(all, func(a, b string) int {
		switch pa, pb := public(a), public(b); {
		case pa && !pb:
			return -1
		case pb && !pa:
			return 1
		}
		return strings.Compare(a, b)
	})
	return slices.Compact(all)
}

// public tells whether a program can name the function: no part of it starts
// with a lowercase letter ("http.Client.Do", not "http.http2Transport.RoundTrip").
func public(symbol string) bool {
	_, name, _ := strings.Cut(symbol[strings.LastIndex(symbol, "/")+1:], ".")
	for part := range strings.SplitSeq(name, ".") {
		if r, _ := utf8.DecodeRuneInString(part); !unicode.IsUpper(r) {
			return false
		}
	}
	return true
}

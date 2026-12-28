package scan

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/n0cl0ud/paindash/internal/model"
)

// PackagesVersion changes when Packages lists something else for the same
// SBOM: the stored ones are then read again.
const PackagesVersion = 1

// An image is made by anybody: what it declares is bounded, well above what
// the largest ones have.
const (
	maxPackages  = 50_000
	maxLocations = 5
	maxText      = 512 // bytes of a name, a version, a type or a path
)

// Packages lists what an SBOM says that the image contains, less the guesses
// that the matching leaves out too. The same package at several places is one,
// with the first of them. more tells that there were too many to list.
func Packages(sbom []byte) (pkgs []model.InstalledPackage, more bool, err error) {
	d, err := decode(sbom)
	if err != nil {
		return nil, false, err
	}
	d.pruneShadowedBinaries()
	type key struct{ name, version, typ string }
	at := map[key]int{}
	for _, p := range d.packages {
		k := key{text(p.Name), text(p.Version), text(p.Type)}
		if k.name == "" {
			continue
		}
		i, seen := at[k]
		if !seen {
			if len(pkgs) == maxPackages {
				more = true
				continue
			}
			i = len(pkgs)
			at[k] = i
			pkgs = append(pkgs, model.InstalledPackage{Name: k.name, Version: k.version, Type: k.typ, Locations: []string{}})
		}
		for _, l := range p.Locations {
			if path := text(l.Path); path != "" && len(pkgs[i].Locations) < maxLocations && !slices.Contains(pkgs[i].Locations, path) {
				pkgs[i].Locations = append(pkgs[i].Locations, path)
			}
		}
	}
	return pkgs, more, nil
}

// text is what PostgreSQL stores of a string of an SBOM: without NUL, and cut.
func text(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) <= maxText {
		return s
	}
	n := maxText
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

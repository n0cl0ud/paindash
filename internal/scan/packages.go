package scan

import (
	"errors"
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
	maxVersions  = 100 // of one name, whatever its case and its type: they are answered together
	maxLocations = 5
	maxText      = 512      // bytes of a name, a version, a type or a path
	maxTexts     = 16 << 20 // bytes of them all
)

// Packages lists what an SBOM says that the image contains, less the guesses
// that the matching leaves out too. The same package at several places is one,
// with the first of them. partial tells that there were too many to list.
func Packages(sbom []byte) (pkgs []model.InstalledPackage, partial bool, err error) {
	d, err := decode(sbom)
	if err != nil {
		return nil, false, err
	}
	if d.raw == nil { // syft writes the list even when it is empty
		return nil, false, errors.New("an sbom without a list of packages")
	}
	d.pruneShadowedBinaries()
	type key struct{ name, version, typ string }
	at := map[key]int{}
	versions := map[string]int{}
	size := 0
	for _, p := range d.packages {
		k := key{text(p.Name), text(p.Version), text(p.Type)}
		if k.name == "" {
			continue
		}
		i, seen := at[k]
		if !seen {
			name := strings.ToLower(k.name)
			size += len(k.name) + len(k.version) + len(k.typ)
			if len(pkgs) == maxPackages || versions[name] == maxVersions || size > maxTexts {
				partial = true
				continue
			}
			versions[name]++
			i = len(pkgs)
			at[k] = i
			pkgs = append(pkgs, model.InstalledPackage{Name: k.name, Version: k.version, Type: k.typ, Locations: []string{}})
		}
		for _, l := range p.Locations {
			if path := text(l.Path); path != "" && len(pkgs[i].Locations) < maxLocations && !slices.Contains(pkgs[i].Locations, path) {
				if size += len(path); size > maxTexts {
					partial = true
					break
				}
				pkgs[i].Locations = append(pkgs[i].Locations, path)
			}
		}
	}
	return pkgs, partial, nil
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

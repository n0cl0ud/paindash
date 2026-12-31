package view

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Place is where a finding stands among the others: KEV first, then by
// severity, exposure (internet first), EPSS, with a fix, and by name. In a list
// that has them, the ones that are not linked come after the others of the same
// severity. No two findings of an environment have the same one, so that a list
// can be read again from a place, whether its finding is still there or not.
type Place struct {
	KEV      bool    `json:"k,omitempty"`
	Severity int     `json:"s,omitempty"`
	Linked   bool    `json:"l,omitempty"`
	Exposure int     `json:"x,omitempty"`
	EPSS     float64 `json:"e"` // -1: unknown
	Fixable  bool    `json:"f,omitempty"`
	Vuln     string  `json:"v"`
	Package  string  `json:"p"` // the start of its name
	Hash     string  `json:"h"` // of its name and type

	pkg *model.Package // to make Hash of, only when it is needed
}

// maxPlaceName keeps a cursor short, whatever name an image gives to a package.
const maxPlaceName = 100

func PlaceOf(f *model.Finding) Place {
	p := Place{KEV: f.KEV, Severity: f.Severity.Rank(), Linked: f.Linked, Exposure: model.ExposureRank(f.Exposure), EPSS: -1,
		Fixable: len(f.FixedIn) > 0, Vuln: f.VulnID, Package: f.Package.Name[:min(len(f.Package.Name), maxPlaceName)], pkg: &f.Package}
	if f.EPSS != nil {
		p.EPSS = *f.EPSS
	}
	return p
}

// Compare is negative when p comes before q.
func (p Place) Compare(q Place) int {
	if c := cmp.Or(
		first(p.KEV, q.KEV),
		cmp.Compare(q.Severity, p.Severity),
		first(p.Linked, q.Linked),
		cmp.Compare(q.Exposure, p.Exposure),
		cmp.Compare(q.EPSS, p.EPSS),
		first(p.Fixable, q.Fixable),
		cmp.Compare(p.Vuln, q.Vuln),
		cmp.Compare(p.Package, q.Package),
	); c != 0 {
		return c
	}
	return cmp.Compare(p.hash(), q.hash())
}

// first puts what has a quality before what does not.
func first(p, q bool) int {
	switch {
	case p == q:
		return 0
	case p:
		return -1
	}
	return 1
}

func (p Place) hash() string {
	if p.pkg == nil {
		return p.Hash
	}
	h := sha256.Sum256([]byte(p.pkg.Name + "\x00" + p.pkg.Type))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Cursor is the place as a text for the clients, who have nothing to read in it.
func (p Place) Cursor() string {
	p.Hash = p.hash()
	p.Package = base64.RawURLEncoding.EncodeToString([]byte(p.Package)) // cut anywhere, it may not be UTF-8
	b, _ := json.Marshal(p)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ParsePlace reads a Cursor.
func ParsePlace(cursor string) (Place, error) {
	var p Place
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	name, nameErr := base64.RawURLEncoding.DecodeString(p.Package)
	if err != nil || nameErr != nil || p.Vuln == "" {
		return Place{}, errors.New("not a cursor: want the next of an answer")
	}
	p.Package = string(name)
	return p, nil
}

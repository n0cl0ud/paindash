package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// When a Go module comes with the functions that its binary links, grype drops
// the vulnerabilities whose advisory names functions that are not among them.
// They are kept here, as matches that are not linked (model.Match.NotLinked):
// each of these modules is matched twice in the same run, with its functions
// and, as a twin, without them. A twin stands where its module stands in the
// SBOM, so what grype finds for the twin alone is what the functions made it
// drop.

const unlinkedPrefix = "unlinked-"

// addUnlinked gives each Go module that has functions a twin without them,
// that grype matches by its version alone, with the relationships of the
// module. It returns the packages that the twins stand for, by twin ID, none
// when twins cannot be told from the packages or placed like them: the modules
// are then matched as grype does alone. The twins are never stored.
func (d *document) addUnlinked() map[string]sbomPackage {
	twins := map[string]sbomPackage{}
	var raws []json.RawMessage
	for i, p := range d.packages {
		if strings.HasPrefix(p.ID, unlinkedPrefix) {
			return nil // syft names no package so: its matches would pass for the ones of a twin
		}
		if p.FoundBy != goBinaries {
			continue
		}
		if raw, ok := withoutSymbols(d.raw[i], unlinkedPrefix+p.ID); ok {
			twins[unlinkedPrefix+p.ID] = p
			raws = append(raws, raw)
		}
	}
	if len(twins) == 0 {
		return nil
	}
	relationships, ok := d.twinRelationships(twins)
	if !ok {
		return nil
	}
	if relationships != nil {
		d.fields["artifactRelationships"] = relationships
	}
	d.raw, d.changed = append(d.raw, raws...), true
	return twins
}

// twinRelationships copies for the twins the relationships of the packages
// they stand for. grype ignores the vulnerabilities of a module that the
// package of the distribution owning its binary has fixed: a twin without that
// owner would keep them, as if its functions had made the difference. It
// returns the relationships to give to grype, nil when they are the same, and
// false when they cannot be read.
func (d *document) twinRelationships(twins map[string]sbomPackage) (json.RawMessage, bool) {
	field, there := d.fields["artifactRelationships"]
	if !there || string(bytes.TrimSpace(field)) == "null" {
		return nil, true // none to copy: the twins are placed like their modules, whatever grype makes of that
	}
	var raws []json.RawMessage
	var ends []struct {
		Parent string `json:"parent"`
		Child  string `json:"child"`
	}
	if json.Unmarshal(field, &raws) != nil || json.Unmarshal(field, &ends) != nil {
		return nil, false
	}
	n := len(raws)
	for i, e := range ends {
		_, parent := twins[unlinkedPrefix+e.Parent]
		_, child := twins[unlinkedPrefix+e.Child]
		if !parent && !child {
			continue
		}
		var rel map[string]json.RawMessage
		if json.Unmarshal(raws[i], &rel) != nil {
			return nil, false
		}
		if parent {
			rel["parent"], _ = json.Marshal(unlinkedPrefix + e.Parent)
		}
		if child {
			rel["child"], _ = json.Marshal(unlinkedPrefix + e.Child)
		}
		raw, err := json.Marshal(rel)
		if err != nil {
			return nil, false
		}
		raws = append(raws, raw)
	}
	if len(raws) == n {
		return nil, true
	}
	out, err := json.Marshal(raws)
	return out, err == nil
}

// withoutSymbols copies a package of an SBOM under another ID, without the
// functions of its binary. ok is false when it has none: grype then matches it
// by its version already.
func withoutSymbols(raw json.RawMessage, id string) (twin json.RawMessage, ok bool) {
	var pkg, meta map[string]json.RawMessage
	if json.Unmarshal(raw, &pkg) != nil || json.Unmarshal(pkg["metadata"], &meta) != nil || !hasMembers(meta["symbols"]) {
		return nil, false
	}
	delete(meta, "symbols")
	var err error
	if pkg["metadata"], err = json.Marshal(meta); err != nil {
		return nil, false
	}
	pkg["id"], _ = json.Marshal(id)
	twin, err = json.Marshal(pkg)
	return twin, err == nil
}

// hasMembers tells a JSON object that is not empty, without reading it all.
func hasMembers(object json.RawMessage) bool {
	dec := json.NewDecoder(bytes.NewReader(object))
	open, err := dec.Token()
	return err == nil && open == json.Delim('{') && dec.More()
}

// advisory is the record of the vulnerability DB behind a match that is not
// linked: the functions it names are there, not in what grype says of a match.
type advisory struct {
	match      int    // in Result.Matches
	id, pkg    string // as grype names them: GHSA-2wrh-6pvc-2jm9, golang.org/x/net
	constraint string // the versions of the record: "<0.13.0"
}

// functions are what the vulnerability DB says of the functions of an
// advisory for a module.
type functions struct {
	found   bool     // its record for the versions of the match is there
	symbols []string // the ones it names (MergeSymbols), none when it names none
}

// advisoryCache keeps the functions of the advisories already read from a
// vulnerability DB: the images of a rematch share most of them, and reading
// them takes as long as matching the twins.
type advisoryCache struct {
	mu    sync.Mutex
	built time.Time // of the DB they come from
	read  map[advisoryKey]functions

	failed    bool // a DB could not be read, and it was said
	failedFor time.Time
}

type advisoryKey struct{ id, pkg, constraint string }

func (a advisory) key() advisoryKey { return advisoryKey{a.id, a.pkg, a.constraint} }

// known returns what is known of the advisories of the DB built at that time,
// and the advisories that are still to read. Another DB forgets the previous one.
func (c *advisoryCache) known(built time.Time, wanted []advisory) (known map[advisoryKey]functions, missing []advisory) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.built.Equal(built) || c.read == nil {
		c.built, c.read = built, map[advisoryKey]functions{}
	}
	known = map[advisoryKey]functions{}
	for _, a := range wanted {
		if f, ok := c.read[a.key()]; ok {
			known[a.key()] = f
		} else {
			missing = append(missing, a)
		}
	}
	return known, missing
}

// firstFailure tells whether nobody was told yet that the DB built at that
// time cannot be read: once is enough for the images of a rematch.
func (c *advisoryCache) firstFailure(built time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	first := !c.failed || !c.failedFor.Equal(built)
	c.failed, c.failedFor = true, built
	return first
}

// learn keeps what was read from the DB built at that time, unless another
// one came meanwhile.
func (c *advisoryCache) learn(built time.Time, read map[advisoryKey]functions) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.built.Equal(built) && c.read != nil {
		maps.Copy(c.read, read)
	}
}

// dbSearch is the subset of `grype db search -o json` that paindash uses.
type dbSearch []struct {
	Vulnerability struct {
		ID string `json:"id"`
	} `json:"vulnerability"`
	Packages []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Detail struct {
			Ranges []struct {
				Version struct {
					Constraint string `json:"constraint"`
				} `json:"version"`
			} `json:"ranges"`
			Qualifiers struct {
				GoImports []struct {
					Path    string   `json:"path"`
					Symbols []string `json:"symbols"` // none: the whole package
				} `json:"go_imports"`
			} `json:"qualifiers"`
		} `json:"detail"`
	} `json:"packages"`
}

// A command line has a maximum length: these bound the vulnerabilities and
// the modules of one `grype db search`. It answers within a second: one that
// takes a minute is given up, and the match goes on without it.
const (
	searchVulns   = 200
	searchModules = 100
)

var searchTimeout = time.Minute

// advisorySymbols gives the matches that are not linked the functions that
// their advisories name, read from the vulnerability DB that matched them. It
// drops the ones whose advisory names none: grype did not leave the module out
// for its functions, and nothing says why. When the DB cannot be read, they
// stay without their functions, which only tell the reader why: the rest of the
// match does not wait for them.
func (c *CLI) advisorySymbols(ctx context.Context, res *Result, wanted []advisory) error {
	known, missing := c.advisories.known(res.DBBuilt, wanted)
	if len(missing) > 0 {
		search, cancel := context.WithTimeout(ctx, searchTimeout)
		read, err := c.searchAdvisories(search, missing)
		cancel()
		switch {
		case ctx.Err() != nil: // given up by who asked for the match, not by the search
			return ctx.Err()
		case err != nil:
			if c.Warn != nil && c.advisories.firstFailure(res.DBBuilt) {
				c.Warn("the functions of advisories cannot be read from the vulnerability DB: what is not linked is listed without them until the next match", "err", err)
			}
		default:
			maps.Copy(known, read)
			if !res.DBBuilt.IsZero() { // else nothing tells one DB from the next
				c.advisories.learn(res.DBBuilt, read)
			}
		}
	}
	unexplained := map[int]bool{}
	for _, a := range wanted {
		f := known[a.key()]
		unexplained[a.match] = f.found && len(f.symbols) == 0
		res.Matches[a.match].Symbols = f.symbols
	}
	kept := res.Matches[:0]
	for i, m := range res.Matches {
		if !unexplained[i] {
			kept = append(kept, m)
		}
	}
	res.Matches = kept
	return nil
}

// searchAdvisories reads from the vulnerability DB what advisories say of the
// functions of their modules.
func (c *CLI) searchAdvisories(ctx context.Context, wanted []advisory) (map[advisoryKey]functions, error) {
	var ids, pkgs []string
	for _, a := range wanted {
		ids, pkgs = append(ids, a.id), append(pkgs, a.pkg)
	}
	slices.Sort(ids)
	slices.Sort(pkgs)
	ids, pkgs = slices.Compact(ids), slices.Compact(pkgs)
	type key struct{ id, pkg string }
	type record struct {
		constraint string
		symbols    []string
	}
	records := map[key][]record{}
	search := func(ids, pkgs []string) error {
		// Every record of these vulnerabilities for these modules. Their names
		// come from images: each stays the value of its flag.
		args := []string{"db", "search", "--ecosystem=go", "--limit=0", "-o", "json"}
		for _, id := range ids {
			args = append(args, "--vuln="+id)
		}
		for _, p := range pkgs {
			args = append(args, "--pkg="+p)
		}
		out, err := c.run(ctx, []string{"GRYPE_DB_AUTO_UPDATE=false"}, or(c.Grype, "grype"), args...)
		if err != nil {
			return err
		}
		var found dbSearch
		if err := json.Unmarshal(out, &found); err != nil {
			return fmt.Errorf("grype db search: %w", err)
		}
		for _, v := range found {
			for _, p := range v.Packages {
				var r record
				var ranges []string
				for _, x := range p.Detail.Ranges {
					ranges = append(ranges, x.Version.Constraint)
				}
				r.constraint = strings.ReplaceAll(strings.Join(ranges, "||"), " ", "")
				for _, imp := range p.Detail.Qualifiers.GoImports {
					if len(imp.Symbols) == 0 {
						r.symbols = append(r.symbols, imp.Path)
					}
					for _, s := range imp.Symbols {
						r.symbols = append(r.symbols, imp.Path+"."+s)
					}
				}
				k := key{v.Vulnerability.ID, strings.ToLower(p.Package.Name)}
				records[k] = append(records[k], r)
			}
		}
		return nil
	}
	for ids := range slices.Chunk(ids, searchVulns) {
		for pkgs := range slices.Chunk(pkgs, searchModules) {
			if err := search(ids, pkgs); err != nil {
				return nil, err
			}
		}
	}
	read := map[advisoryKey]functions{}
	for _, a := range wanted {
		// An advisory can have a record for each range of versions, with other
		// functions: the one that matched has the constraint of the match.
		all := records[key{a.id, strings.ToLower(a.pkg)}]
		rs := all
		if len(rs) > 1 {
			rs = slices.DeleteFunc(slices.Clone(rs), func(r record) bool { return r.constraint != a.constraint })
		}
		var lists [][]string
		for _, r := range rs {
			lists = append(lists, r.symbols)
		}
		// Whichever record matched, when none of them names a function.
		nameless := len(all) > 0 && !slices.ContainsFunc(all, func(r record) bool { return len(r.symbols) > 0 })
		read[a.key()] = functions{len(rs) > 0 || nameless, model.MergeSymbols(lists...)}
	}
	return read, nil
}

// constraintOf is the constraint of a match as the ranges of a record of the DB
// give it, without spaces: "<0.13.0" in "<0.13.0 (go)", "" in "none (unknown)".
func constraintOf(found string) string {
	if i := strings.LastIndex(found, " ("); i >= 0 {
		found = found[:i]
	}
	if found == "none" {
		return ""
	}
	return strings.ReplaceAll(found, " ", "")
}

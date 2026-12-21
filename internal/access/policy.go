package access

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"
)

// Binding gives the groups it names a role on what its selector names, or a
// grant on the instance. It is a line of a policy file.
type Binding struct {
	Name string `json:"name"`
	// Who: the members of one of the groups, or anyone who signed in.
	Groups        []string `json:"groups,omitempty"`
	Authenticated bool     `json:"authenticated,omitempty"`
	// What: one of Roles, on the selector, and Grants, without a selector.
	Role  string   `json:"role,omitempty"`
	Grant []string `json:"grant,omitempty"`
	Selector
}

// Bounds of a policy: beyond them, nobody reads it anymore.
const (
	MaxBindings = 500
	MaxPatterns = 50
	maxName     = 200
)

// Policy is who may do what: bindings, each for some groups. Nobody else gets
// in, and there is no way to take back what a binding gives.
type Policy struct {
	id       string
	bindings []*binding
	gate     []string        // FromGroups: the groups that get in at all, nil for anyone
	named    map[string]bool // the groups it looks at
}

// Parse reads a policy file: strict JSON, version 1. The warnings are what a
// reader probably did not mean.
func Parse(data []byte) (p *Policy, warnings []string, err error) {
	var f struct {
		Version  int       `json:"version"`
		Bindings []Binding `json:"bindings"`
	}
	// What encoding/json lets through: a field written twice (the last one would
	// win), in another case, or something after the document.
	if err := strictKeys(data); err != nil {
		return nil, nil, fmt.Errorf("not a policy: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, nil, fmt.Errorf("not a policy: %w", err)
	}
	switch {
	case f.Version != 1:
		return nil, nil, fmt.Errorf("version %d: this paindash reads version 1", f.Version)
	case len(f.Bindings) == 0:
		return nil, nil, errors.New("no binding: nobody would get in")
	case len(f.Bindings) > MaxBindings:
		return nil, nil, fmt.Errorf("%d bindings: %d at most", len(f.Bindings), MaxBindings)
	}
	sum := sha256.Sum256(data)
	p = &Policy{id: hex.EncodeToString(sum[:8]), named: map[string]bool{}}
	names := map[string]bool{}
	for i, b := range f.Bindings {
		c, warned, err := b.check()
		if err != nil {
			return nil, nil, fmt.Errorf("binding %d (%q): %w", i+1, b.Name, err)
		}
		if names[b.Name] {
			return nil, nil, fmt.Errorf("binding %d: another one is named %q", i+1, b.Name)
		}
		names[b.Name] = true
		for _, w := range warned {
			warnings = append(warnings, fmt.Sprintf("binding %q: %s", b.Name, w))
		}
		for _, g := range c.groups {
			p.named[g] = true
		}
		p.bindings = append(p.bindings, c)
	}
	return p, warnings, nil
}

func (b Binding) check() (c *binding, warnings []string, err error) {
	c = &binding{name: b.Name, groups: b.Groups, authenticated: b.Authenticated, grants: b.Grant, Selector: b.Selector}
	switch {
	case b.Name == "" || len(b.Name) > maxName || strings.ContainsFunc(b.Name, unicode.IsControl):
		return nil, nil, fmt.Errorf("a name of 1 to %d characters tells it in the log", maxName)
	case len(b.Groups) == 0 && !b.Authenticated:
		return nil, nil, errors.New("for nobody: groups, or authenticated")
	case len(b.Groups) > 0 && b.Authenticated:
		return nil, nil, errors.New("for groups and for everybody: one or the other")
	case len(b.Groups) > MaxPatterns:
		return nil, nil, fmt.Errorf("%d groups: %d at most", len(b.Groups), MaxPatterns)
	case b.Role == "" && len(b.Grant) == 0:
		return nil, nil, errors.New("gives nothing: a role, or a grant")
	case len(b.Grant) > 0 && !b.Everything():
		return nil, nil, errors.New("a grant is about the instance: in a binding of its own, without envs, clusters, namespaces or workloads")
	}
	for _, g := range b.Groups {
		if g == "" || len(g) > maxName || strings.ContainsFunc(g, unicode.IsControl) {
			return nil, nil, fmt.Errorf("group %q: 1 to %d characters", g, maxName)
		}
	}
	if b.Role != "" {
		var known bool
		if c.level, known = ParseLevel(b.Role); !known {
			return nil, nil, fmt.Errorf("role %q: one of %s", b.Role, strings.Join(Roles, ", "))
		}
	}
	if b.Authenticated && c.level >= Reader {
		warnings = append(warnings, fmt.Sprintf("gives the role %s to anyone who signs in, on %s", c.level, b.Selector.describe()))
	}
	for _, g := range b.Grant {
		if !slices.Contains(Grants, g) {
			return nil, nil, fmt.Errorf("grant %q: one of %s", g, strings.Join(Grants, ", "))
		}
	}
	for _, d := range []struct {
		name     string
		patterns []string
		workload bool
	}{{"envs", b.Envs, false}, {"clusters", b.Clusters, false}, {"namespaces", b.Namespaces, false}, {"workloads", b.Workloads, true}} {
		if d.patterns != nil && len(d.patterns) == 0 {
			// Left out, a dimension names everything: an empty list would too, which
			// is not what a generated file that lost its names means.
			return nil, nil, fmt.Errorf("%s: an empty list: leave it out to name all of them", d.name)
		}
		if len(d.patterns) > MaxPatterns {
			return nil, nil, fmt.Errorf("%s: %d patterns, %d at most", d.name, len(d.patterns), MaxPatterns)
		}
		for _, p := range d.patterns {
			if err := checkPattern(p, d.workload); err != nil {
				return nil, nil, fmt.Errorf("%s: %q: %w", d.name, p, err)
			}
			if i := strings.Index(p, "*"); i > 0 && !strings.ContainsRune("-_./", rune(p[i-1])) && p != "*" {
				warnings = append(warnings, fmt.Sprintf("%s: %q also names what merely starts like it (%s): end the name before the *, as in %q",
					d.name, p, strings.Replace(p, "*", "x", 1), p[:i]+"-*"))
			}
		}
	}
	return c, warnings, nil
}

// The fields of a policy file, as they are written.
var fields = []string{"version", "bindings", "name", "groups", "authenticated", "role", "grant", "envs", "clusters", "namespaces", "workloads"}

// strictKeys refuses what the decoder accepts and that is no policy: a field
// in another case than its own, the same field twice in an object, and
// anything after the document.
func strictKeys(data []byte) error {
	type object struct {
		keys map[string]bool // nil for an array
		key  bool            // the next string is a key
	}
	var open []object
	valued := func() { // a value ended: in an object, a key comes next
		if n := len(open); n > 0 && open[n-1].keys != nil {
			open[n-1].key = true
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for started := false; ; started = true {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if started && len(open) == 0 {
			return errors.New("something follows it")
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				open = append(open, object{keys: map[string]bool{}, key: true})
			case '[':
				open = append(open, object{})
			default:
				open = open[:len(open)-1]
				valued()
			}
		case string:
			if n := len(open); n > 0 && open[n-1].key {
				switch {
				case !slices.Contains(fields, t):
					return fmt.Errorf("unknown field %q", t)
				case open[n-1].keys[t]:
					return fmt.Errorf("the field %q is there twice", t)
				}
				open[n-1].keys[t], open[n-1].key = true, false
				continue
			}
			valued()
		case nil:
			// Left out, a list names everything: null would too, without saying so.
			return errors.New("null: leave the field out")
		default:
			valued()
		}
	}
}

// checkPattern accepts a name with * for any run of characters, and nothing
// that another syntax would read otherwise. A workload is namespace/name.
func checkPattern(p string, workload bool) error {
	switch {
	case p == "" || len(p) > maxName:
		return fmt.Errorf("1 to %d characters", maxName)
	case strings.ContainsFunc(p, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.*", r) || workload && r == '/')
	}):
		return errors.New("letters, digits, - _ . and * for any run of characters")
	case workload && strings.Count(p, "/") != 1:
		return errors.New("a workload is namespace/name")
	}
	return nil
}

// FromGroups is the policy of a paindash without a policy file, as it always
// was: the allowed groups get in (anyone who signed in when there is none),
// read everything, claim fix tasks and make API tokens; the editor groups among
// them record exceptions (all of them when there is none).
func FromGroups(allowed, editors []string) *Policy {
	p := &Policy{id: "groups", gate: allowed, named: map[string]bool{}}
	in := &binding{name: "PAINDASH_ALLOWED_GROUPS", groups: allowed, authenticated: len(allowed) == 0, level: Fixer, grants: []string{TokensCreate}}
	if len(editors) == 0 {
		in.level = Editor
	} else {
		p.bindings = append(p.bindings, &binding{name: "PAINDASH_EDITOR_GROUPS", groups: editors, level: Editor})
	}
	p.bindings = append(p.bindings, in)
	for _, g := range slices.Concat(allowed, editors) {
		p.named[g] = true
	}
	return p
}

// Source is where the policy in force comes from: it can be replaced while
// paindash runs, when its file changes.
type Source struct{ current atomic.Pointer[Policy] }

// NewSource starts with a policy.
func NewSource(p *Policy) *Source {
	s := &Source{}
	s.current.Store(p)
	return s
}

// Policy is the one in force.
func (s *Source) Policy() *Policy { return s.current.Load() }

// Set puts another policy in force, for the requests that follow.
func (s *Source) Set(p *Policy) { s.current.Store(p) }

// Nobody is the policy that lets nobody in: what is in force when none was
// given.
func Nobody() *Policy { return &Policy{id: "nobody", named: map[string]bool{}} }

// ID tells a policy from the next one.
func (p *Policy) ID() string { return p.id }

// For is the access of the members of these groups, with the API token they
// use if any.
func (p *Policy) For(groups []string, token *Restriction) Access {
	if p.gate != nil && !slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(p.gate, g) }) {
		return Access{}
	}
	a := Access{token: token}
	var key strings.Builder
	key.WriteString(p.id)
	for i, b := range p.bindings {
		if b.concerns(groups) {
			a.bindings = append(a.bindings, b)
			fmt.Fprintf(&key, " %d", i)
		}
	}
	if token != nil {
		restriction, _ := json.Marshal(token)
		key.WriteString(" token ")
		key.Write(restriction)
	}
	a.key = key.String()
	return a
}

// Relevant keeps the groups that the policy looks at: a session cookie stays
// small whatever the number of groups the identity provider returns.
func (p *Policy) Relevant(groups []string) []string {
	var out []string
	for _, g := range groups {
		if p.named[g] {
			out = append(out, g)
		}
	}
	return out
}

// Restrict reads what an API token asks to keep: a role, and a selector with
// the patterns of a policy. A token is never an editor.
func Restrict(role string, s Selector) (*Restriction, error) {
	level, known := ParseLevel(role)
	if !known || level > Fixer {
		return nil, fmt.Errorf("role %q: one of %s", role, strings.Join(Roles[:Fixer], ", "))
	}
	if _, _, err := (Binding{Name: "token", Authenticated: true, Role: role, Selector: s}).check(); err != nil {
		return nil, err
	}
	return &Restriction{Level: level, Selector: s}, nil
}

package access

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Provider gives the policy in force: a Source, or a File that is read again.
type Provider interface{ Policy() *Policy }

// File is a policy that comes from a file, read again when the file changes:
// a mounted Secret or ConfigMap is updated without a restart.
type File struct {
	path string
	warn func(msg string, args ...any)
	info func(msg string, args ...any)
	now  func() time.Time

	mu      sync.Mutex
	current *Policy
	checked time.Time
	modTime time.Time
	valid   bool
}

// fileCheck is how often a file is looked at, as the accounts file is.
const fileCheck = 10 * time.Second

// FromFile reads the policy of a file. An error means that paindash does not
// start: a policy that cannot be read lets nobody in, and none is guessed.
func FromFile(path string, info, warn func(msg string, args ...any)) (*File, error) {
	f := &File{path: path, info: info, warn: warn, now: time.Now}
	warnings, err := f.read()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, w := range warnings {
		warn("access policy: "+w, "file", path)
	}
	return f, nil
}

func (f *File) read() (warnings []string, err error) {
	st, err := os.Stat(f.path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(f.path)
	if err != nil {
		return nil, err
	}
	p, warnings, err := Parse(data)
	if err != nil {
		return nil, err
	}
	f.current, f.modTime, f.valid, f.checked = p, st.ModTime(), true, f.now()
	return warnings, nil
}

// Policy is the one in force: the one of the file as it is now, looked at
// every ten seconds at most. A file that is gone, or that is no policy
// anymore, changes nothing: the previous one stays, and the log says so at
// each look until the file is one again. Never more open than what was read.
func (f *File) Policy() *Policy {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.now().Sub(f.checked) < fileCheck {
		return f.current
	}
	f.checked = f.now()
	st, err := os.Stat(f.path)
	if err == nil && st.ModTime().Equal(f.modTime) && f.valid {
		return f.current
	}
	before := f.current
	warnings, err := f.read()
	if err != nil {
		f.valid, f.checked = false, f.now()
		f.warn("access policy not read again: the previous one stays in force", "file", f.path, "err", err)
		return f.current
	}
	if f.current.id != before.id {
		added, removed := before.changes(f.current)
		f.info("access policy read again", "file", f.path, "bindings", len(f.current.bindings), "added", strings.Join(added, ", "), "removed", strings.Join(removed, ", "))
		for _, w := range warnings {
			f.warn("access policy: "+w, "file", f.path)
		}
	}
	return f.current
}

// Valid tells whether the file was a policy the last time it was looked at.
func (f *File) Valid() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.valid
}

// changes names the bindings that another policy adds and removes, by what
// they say: one whose content changed is both.
func (p *Policy) changes(next *Policy) (added, removed []string) {
	// Field by field: a binding has the String of its selector.
	says := func(b *binding) string {
		return fmt.Sprintf("%q %q %t %d %q %q %q %q %q", b.name, b.groups, b.authenticated, b.level, b.grants, b.Envs, b.Clusters, b.Namespaces, b.Workloads)
	}
	had, has := map[string]bool{}, map[string]bool{}
	for _, b := range p.bindings {
		had[says(b)] = true
	}
	for _, b := range next.bindings {
		if has[says(b)] = true; !had[says(b)] {
			added = append(added, b.name)
		}
	}
	for _, b := range p.bindings {
		if !has[says(b)] {
			removed = append(removed, b.name)
		}
	}
	return added, removed
}

// Describe tells a policy in a line per binding, for whoever checks a file
// before it is put in force.
func (p *Policy) Describe() []string {
	var lines []string
	for _, b := range p.bindings {
		who := "anyone who signed in"
		if !b.authenticated {
			who = "the groups " + strings.Join(b.groups, ", ")
		}
		var what []string
		if b.level > None {
			what = append(what, b.level.String()+" on "+b.Selector.describe())
		}
		if len(b.grants) > 0 {
			what = append(what, "granted "+strings.Join(b.grants, ", "))
		}
		lines = append(lines, fmt.Sprintf("%s: %s: %s", b.name, who, strings.Join(what, "; ")))
	}
	return lines
}

// String tells a selector as the policy is told: "everything" when it leaves
// nothing out.
func (s Selector) String() string { return s.describe() }

// SelectorOf is the selector of what an API token is limited to.
func SelectorOf(scope *model.TokenScope) Selector {
	if scope == nil {
		return Selector{}
	}
	return Selector{Envs: scope.Envs, Clusters: scope.Clusters, Namespaces: scope.Namespaces, Workloads: scope.Workloads}
}

func (s Selector) describe() string {
	if s.Everything() {
		return "everything"
	}
	var parts []string
	for _, d := range []struct {
		name     string
		patterns []string
	}{{"envs", s.Envs}, {"clusters", s.Clusters}, {"namespaces", s.Namespaces}, {"workloads", s.Workloads}} {
		if len(d.patterns) > 0 {
			parts = append(parts, d.name+" "+strings.Join(d.patterns, ", "))
		}
	}
	return strings.Join(parts, ", in ")
}

// Explain tells what the members of some groups may do: the bindings that are
// about them, what these give, and what they may do with one workload when
// one is named. In the words of the policy: it is what somebody reads to know
// why they see, or do not see, something.
func (p *Policy) Explain(groups []string, env, cluster, namespace, workload string) []string {
	a := p.For(groups, nil)
	if !a.Enters() {
		return []string{"no binding gives these groups a role: they do not get in"}
	}
	lines := []string{"bindings: " + strings.Join(a.Bindings(), ", ")}
	for _, b := range a.bindings {
		if b.level > None {
			lines = append(lines, fmt.Sprintf("  %s on %s (%s)", b.level, b.Selector.describe(), b.name))
		}
	}
	var grants []string
	for _, g := range Grants {
		if a.Grants(g) {
			grants = append(grants, g)
		}
	}
	lines = append(lines, "highest role: "+a.Max().String(), "grants: "+cmpOr(strings.Join(grants, ", "), "none"))
	if _, ok := a.MayExcept("", ""); ok {
		lines = append(lines, "exceptions: records and revokes them for all workloads")
	} else if editors := slices.DeleteFunc(slices.Clone(a.bindings), func(b *binding) bool { return b.level < Editor || len(b.Envs)+len(b.Clusters) > 0 }); len(editors) > 0 {
		for _, b := range editors {
			lines = append(lines, "exceptions: records and revokes them for "+b.Selector.describe()+" ("+b.name+")")
		}
	} else if a.Max() >= Editor {
		lines = append(lines, "exceptions: none, although an editor: an exception applies in every environment and cluster, and each of its editor bindings names some")
	}
	if namespace != "" {
		lines = append(lines, fmt.Sprintf("on %s/%s/%s/%s: %s", env, cluster, namespace, workload, a.Level(env, cluster, namespace, workload)))
	}
	return lines
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

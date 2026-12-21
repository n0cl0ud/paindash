// Package access decides what each user and API token may read and do: roles
// given to groups, on the environments, clusters, namespaces and workloads that
// a selector names. Root holds the complete dataset and hands out the part of
// it that somebody may read: nothing else reaches the views.
package access

import (
	"slices"
	"strings"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Level is what somebody may do with a container. Each level includes the ones
// before it: there is no other combination to reason about.
type Level int

const (
	None    Level = iota
	Summary       // the numbers of what runs, and their history
	Reader        // findings, workloads, images, events, prompts, fix tasks, exceptions
	Fixer         // and claims fix tasks
	Editor        // and records and revokes exceptions
)

// Roles are the names of the levels in a policy, in their order.
var Roles = []string{"summary", "reader", "fixer", "editor"}

func (l Level) String() string {
	if l < Summary || l > Editor {
		return "none"
	}
	return Roles[l-1]
}

// ParseLevel reads the name of a role.
func ParseLevel(role string) (Level, bool) {
	i := slices.Index(Roles, role)
	return Level(i + 1), i >= 0
}

// What a binding can grant besides a role: these are about the instance, not
// about what runs.
const (
	TokensCreate = "tokens:create" // make API tokens of one's own
	TokensAdmin  = "tokens:admin"  // see and revoke the tokens of the others
)

// Grants are the ones a policy may name.
var Grants = []string{TokensCreate, TokensAdmin}

// Selector names what a binding is about. A dimension without patterns is all
// of it; a container is selected when every dimension has a pattern for it.
type Selector struct {
	Envs       []string `json:"envs,omitempty"`
	Clusters   []string `json:"clusters,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
	Workloads  []string `json:"workloads,omitempty"` // namespace/name, whatever its kind
}

// Everything tells whether the selector leaves nothing out.
func (s Selector) Everything() bool {
	return len(s.Envs)+len(s.Clusters)+len(s.Namespaces)+len(s.Workloads) == 0
}

func (s Selector) selects(env, cluster, namespace, name string) bool {
	return among(s.Envs, env) && among(s.Clusters, cluster) && among(s.Namespaces, namespace) && among(s.Workloads, namespace+"/"+name)
}

func among(patterns []string, s string) bool {
	return len(patterns) == 0 || slices.ContainsFunc(patterns, func(p string) bool { return Match(p, s) })
}

// Match tells whether s is what a pattern names: itself, or with a * for any
// run of characters. Nothing else is special.
func Match(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, last)
}

// binding is a Binding of a policy, checked.
type binding struct {
	name          string
	groups        []string
	authenticated bool
	level         Level
	grants        []string
	Selector
}

func (b *binding) concerns(groups []string) bool {
	return b.authenticated || slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(b.groups, g) })
}

// Restriction is what an API token keeps of the access of its owner: a level
// at most, on what its selector names.
type Restriction struct {
	Level Level
	Selector
}

// Access is what somebody may read and do: the bindings of a policy that are
// about their groups, less what their API token leaves out. The zero value
// may nothing.
type Access struct {
	key      string
	bindings []*binding
	token    *Restriction
	open     bool // no authentication: everything, as an editor
}

// Open is the access of whoever reaches a paindash without authentication.
func Open() Access { return Access{key: "open", open: true} }

// Key identifies the access among those of the same policy: two users with
// the same bindings and the same restriction share what is computed for it.
func (a Access) Key() string { return a.key }

// Enters tells whether the access is one at all: a role, on something. A
// grant alone lets nobody in.
func (a Access) Enters() bool {
	return a.open || slices.ContainsFunc(a.bindings, func(b *binding) bool { return b.level > None })
}

// Level is what the access may do with a container, at most.
func (a Access) Level(env, cluster, namespace, name string) Level {
	if a.open {
		return Editor
	}
	level := None
	for _, b := range a.bindings {
		if b.level > level && b.selects(env, cluster, namespace, name) {
			level = b.level
		}
	}
	if a.token != nil {
		if !a.token.selects(env, cluster, namespace, name) {
			return None
		}
		level = min(level, a.token.Level)
	}
	return level
}

// Of is the Level of a container.
func (a Access) Of(c *model.Container) Level { return a.Level(c.Env, c.Cluster, c.Namespace, c.Name) }

// Max is the highest level that the access has on anything.
func (a Access) Max() Level {
	if a.open {
		return Editor
	}
	level := None
	for _, b := range a.bindings {
		level = max(level, b.level)
	}
	if a.token != nil {
		level = min(level, a.token.Level)
	}
	return level
}

// Everything tells whether the access has that level on all that runs and
// will run: nothing to leave out for it.
func (a Access) Everything(level Level) bool {
	if a.open {
		return true
	}
	if a.token != nil && (a.token.Level < level || !a.token.Everything()) {
		return false
	}
	return slices.ContainsFunc(a.bindings, func(b *binding) bool { return b.level >= level && b.Everything() })
}

// ReachesEnv tells whether the access can have that level on something of an
// environment, whatever runs there today: the environments that it may know of.
func (a Access) ReachesEnv(env string, level Level) bool {
	if a.open {
		return true
	}
	if a.token != nil && (a.token.Level < level || !among(a.token.Envs, env)) {
		return false
	}
	return slices.ContainsFunc(a.bindings, func(b *binding) bool { return b.level >= level && among(b.Envs, env) })
}

// WholeEnv tells whether the access has that level on all that runs in an
// environment: what is said of the environment as a whole is for it.
func (a Access) WholeEnv(env string, level Level) bool {
	whole := func(s Selector) bool {
		return among(s.Envs, env) && len(s.Clusters)+len(s.Namespaces)+len(s.Workloads) == 0
	}
	if a.open {
		return true
	}
	if a.token != nil && (a.token.Level < level || !whole(a.token.Selector)) {
		return false
	}
	return slices.ContainsFunc(a.bindings, func(b *binding) bool { return b.level >= level && whole(b.Selector) })
}

// Restricted tells whether something that runs is out of its reach.
func (a Access) Restricted() bool { return !a.Everything(Summary) }

// Grants tells whether the access was granted something of the instance. An
// API token is granted nothing: it does not make tokens, nor revoke any.
func (a Access) Grants(grant string) bool {
	if a.open {
		return true
	}
	return a.token == nil && slices.ContainsFunc(a.bindings, func(b *binding) bool { return slices.Contains(b.grants, grant) })
}

// Bindings names the bindings that the access comes from, for the log.
func (a Access) Bindings() []string {
	names := make([]string, 0, len(a.bindings))
	for _, b := range a.bindings {
		names = append(names, b.name)
	}
	return names
}

// MayExcept tells whether the access may record or revoke an exception for a
// namespace and a workload of it ("" for all of them), and names the binding
// that says so. An exception applies in every environment and cluster: only an
// editor binding without any of them, whose patterns cover what the exception
// names, can answer for it. An API token never does.
func (a Access) MayExcept(namespace, workload string) (by string, ok bool) {
	if a.open {
		return "no authentication", true
	}
	if a.token != nil {
		return "", false
	}
	for _, b := range a.bindings {
		if b.level < Editor || len(b.Envs)+len(b.Clusters) > 0 {
			continue
		}
		switch {
		case namespace == "":
			ok = b.Everything()
		case workload == "":
			ok = len(b.Workloads) == 0 && among(b.Namespaces, namespace)
		default:
			ok = among(b.Namespaces, namespace) && among(b.Workloads, namespace+"/"+workload)
		}
		if ok {
			return b.name, true
		}
	}
	return "", false
}

// Excepts tells how far the exceptions that the access records may reach:
// "all" workloads, "some" namespaces or workloads, or "" when it records none.
func (a Access) Excepts() string {
	if _, ok := a.MayExcept("", ""); ok {
		return "all"
	}
	if a.token == nil && slices.ContainsFunc(a.bindings, func(b *binding) bool { return b.level >= Editor && len(b.Envs)+len(b.Clusters) == 0 }) {
		return "some"
	}
	return ""
}

// Sees tells whether an exception is one that the access may read: the ones
// for everything, and the ones for a namespace or a workload that one of its
// bindings can select as a reader, whatever runs today. An exception that
// covers a container it reads is always one of them.
func (a Access) Sees(e model.Exception) bool { return a.concerns(e, Reader) }

// concerns tells whether an exception can cover a container on which the
// access has that level: what it counts must not depend on what it may read.
func (a Access) concerns(e model.Exception, level Level) bool {
	if a.open {
		return true
	}
	if a.token != nil && (a.token.Level < level || !reaches(a.token.Selector, e.Namespace, e.Workload)) {
		return false
	}
	return slices.ContainsFunc(a.bindings, func(b *binding) bool {
		return b.level >= level && reaches(b.Selector, e.Namespace, e.Workload)
	})
}

// reaches tells whether a selector can select something of a namespace, or a
// workload of it, in some environment and cluster.
func reaches(s Selector, namespace, workload string) bool {
	switch {
	case namespace == "":
		return true
	case !among(s.Namespaces, namespace):
		return false
	case workload != "":
		return among(s.Workloads, namespace+"/"+workload)
	}
	// A workload of that namespace: what precedes the / of a pattern is about it.
	return len(s.Workloads) == 0 || slices.ContainsFunc(s.Workloads, func(p string) bool {
		ns, _, cut := strings.Cut(p, "/")
		return !cut || Match(ns, namespace)
	})
}

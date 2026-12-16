package fix

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Kinds of tasks.
const (
	Source = "source" // fix the code or the Dockerfile of one of our images
	Pin    = "pin"    // deploy the image that an earlier env already runs
	Bump   = "bump"   // deploy a newer release of a third-party image
)

// Task is the work of one pull request in one repository.
type Task struct {
	// ID stays the same as long as the same images run, whatever is found in
	// them, and is gone when they change.
	ID    string `json:"id"`
	Env   string `json:"env"`
	Scope Scope  `json:"scope"`
	Kind  string `json:"kind"`
	// Repo is where the pull request goes: our source repository, or the GitOps
	// one ("" when paindash does not know it). Guessed: from the image name.
	Repo    string `json:"repo"`
	Guessed bool   `json:"guessed"`
	// Image is the repository of the image to deploy, for a pin or a bump.
	Image string `json:"image"`
	// Upstream is the project of a third-party image, "" if unknown.
	Upstream string   `json:"upstream"`
	Priority Priority `json:"priority"`
	Changes  []Change `json:"changes"`
}

// Priority is the one of the most urgent vulnerability of a task.
type Priority struct {
	KEV      bool           `json:"kev"`
	Severity model.Severity `json:"severity"`
	Exposure string         `json:"exposure"`
}

func (p Priority) before(q Priority) bool { return p.compare(q) < 0 }

// compare orders by urgency, like the lists: KEV, severity, exposure.
func (p Priority) compare(q Priority) int {
	if p.KEV != q.KEV {
		if p.KEV {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(q.Severity.Rank(), p.Severity.Rank()), cmp.Compare(exposureRank(p.Exposure), exposureRank(q.Exposure)))
}

// Urgent tells what does not wait: exploited, or critical and reachable from
// the internet.
func (p Priority) Urgent() bool {
	return p.KEV || p.Severity == model.Critical && p.Exposure == model.ExposureInternet
}

// Tasks groups the work of an env into pull requests, most urgent first: one
// per source repository, and one per image to pin or bump in the manifests.
func Tasks(workloads iter.Seq[model.WorkloadDetail], env string, scope Scope, s Settings) []Task {
	byKey := map[string]*Task{}
	var keys []string
	for d := range workloads {
		work, _ := Scoped(d.Findings, scope)
		for _, c := range changes(d, work, s.Promotion) {
			t := Task{Env: env, Scope: scope, Kind: Bump, Repo: s.GitOpsRepo, Image: safe(repository(c.Image), 200)}
			switch {
			case c.Promote != nil:
				t.Kind = Pin
			case ours(c.origin):
				t.Kind, t.Repo, t.Image, t.Guessed = Source, safe(c.origin.Repo, 100), "", c.origin.Guessed
			}
			if c.origin != nil && !c.origin.FirstParty {
				t.Upstream = safe(c.origin.Repo, 100)
			}
			key := strings.Join([]string{t.Kind, t.Repo, t.Image}, "|")
			have, ok := byKey[key]
			if !ok {
				have = &t
				have.Priority = c.top
				byKey[key] = have
				keys = append(keys, key)
			}
			have.Guessed = have.Guessed && t.Guessed // one label is enough to know
			have.Upstream = cmp.Or(have.Upstream, t.Upstream)
			if c.top.before(have.Priority) {
				have.Priority = c.top
			}
			have.Changes = append(have.Changes, c)
		}
	}
	out := make([]Task, 0, len(keys))
	for _, key := range keys {
		t := byKey[key]
		slices.SortStableFunc(t.Changes, func(a, b Change) int { return strings.Compare(a.place(), b.place()) })
		t.ID = taskID(*t, key)
		out = append(out, *t)
	}
	slices.SortFunc(out, func(a, b Task) int {
		return cmp.Or(a.Priority.compare(b.Priority), strings.Compare(a.Repo, b.Repo), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Image, b.Image))
	})
	return out
}

// place is where a change goes: "prod-1/shop/Deployment/api/app@sha256:…".
func (c Change) place() string { return c.Workload.Key() + "/" + c.Container + "@" + c.Digest }

// Places lists the images to change, where they run.
func (t Task) Places() []string {
	out := make([]string, len(t.Changes))
	for i, c := range t.Changes {
		out[i] = c.place()
	}
	return out
}

func taskID(t Task, key string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s\n", t.Env, t.Scope, key)
	for _, c := range t.Changes {
		fmt.Fprintln(h, c.place())
	}
	return fmt.Sprintf("fx_%x", h.Sum(nil)[:8])
}

// Workloads lists the components of a task ("namespace/name").
func (t Task) Workloads() []string {
	var out []string
	for _, c := range t.Changes {
		out = appendNew(out, c.Workload.Namespace+"/"+c.Workload.Name)
	}
	return out
}

func (t Task) title() string {
	env := text(t.Env)
	switch t.Kind {
	case Source:
		return fmt.Sprintf("Fix the vulnerabilities of %s (%s)", t.Repo, env)
	case Pin:
		return fmt.Sprintf("Pin %s in %s to a fixed image", t.Image, env)
	}
	return fmt.Sprintf("Bump %s in %s", t.Image, env)
}

// TaskPrompt is the work of one task: one pull request.
func TaskPrompt(t Task, s Settings, pageURL string, at time.Time) string {
	repo := "the repository of the manifests"
	if t.Repo != "" {
		repo = "`" + t.Repo + "`"
	}
	out := intro(t.title(), fmt.Sprintf("One pull request on %s. %s (scope: %s).", repo, amount(t.Changes), t.Scope.hint()), pageURL, at)
	name := func(c Change) string {
		return fmt.Sprintf("%s, container `%s`", code(c.Workload.Namespace+"/"+c.Workload.Name, maxText), c.Container)
	}
	for _, c := range t.Changes {
		out = append(append(out, ""), dataSection(fmt.Sprintf("%s on %s", name(c), text(c.Workload.Cluster)), c)...)
	}
	out = append(out, "", "## Task", "")
	if t.Kind != Source {
		for _, c := range t.Changes {
			out = append(out, taskSection(name(c), c, t.Env, s)...)
		}
		return strings.Join(append(out, outro...), "\n") + "\n"
	}

	var pkgs []Package
	var revs, rebase, partial []string
	for _, c := range t.Changes {
		pkgs = append(pkgs, c.Packages...)
		if c.Revision != "" {
			revs = appendNew(revs, "`"+c.Revision+"`")
		}
		if c.EOL != "" {
			rebase = appendNew(rebase, fmt.Sprintf("`%s`: %s", c.Image, rebaseLine(c.EOL)))
		}
		for _, p := range c.partial {
			partial = appendNew(partial, fmt.Sprintf("%s already runs `%s`, without %d of the vulnerabilities of %s: check how it differs, it may show the way.", p.hint.Env, p.hint.Image, p.fixes, name(c)))
		}
	}
	line := fmt.Sprintf("- Fix the containers above in %s. Branch from the default branch", cloneLine(&model.ImageOrigin{Repo: t.Repo, Guessed: t.Guessed}))
	if len(revs) > 0 {
		line += fmt.Sprintf("; the images were built from %s, so if the default branch already fixes some of these, say so instead of redoing it", strings.Join(revs, ", "))
	}
	out = append(append(append(out, line+"."), indent(bumpHints(pkgs))...), indent(rebase)...)
	out = append(append(out, deployLine), indent(partial)...)
	return strings.Join(append(out, outro...), "\n") + "\n"
}

package fix

import (
	"cmp"
	"slices"

	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/versions"
)

// Change is what to do in one container. Its strings are safe in a prompt.
type Change struct {
	Workload  model.WorkloadRef `json:"workload"`
	Container string            `json:"container"`
	Image     string            `json:"image"`
	Digest    string            `json:"digest"`
	Revision  string            `json:"revision"` // commit the image was built from, "" if unknown
	// EOL is the distribution of the image when it is past its end of life: only
	// a supported base image fixes its packages.
	EOL string `json:"eol"`
	// Promote is the image of an earlier env without any of the vulnerabilities.
	Promote *model.PromotionHint `json:"promote"`
	// GitOpsPath is where the manifests are, when the GitOps repository is laid
	// out by cluster and namespace.
	GitOpsPath string    `json:"gitopsPath"`
	Packages   []Package `json:"packages"`

	origin  *model.ImageOrigin
	partial []candidate // images of earlier envs without some of the vulnerabilities
	stuck   []string    // severe ones that no fix will come for, with EOL
	vulns   int         // how many there are to fix
	top     Priority
}

// Package is a package to bump.
type Package struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Version  string `json:"version"`
	Target   string `json:"target"`   // the lowest version without any of Vulns
	Location string `json:"location"` // file it was found in
	Vulns    []Vuln `json:"vulns"`
}

type Vuln struct {
	ID       string         `json:"id"`
	Severity model.Severity `json:"severity"`
	KEV      bool           `json:"kev"`
	FixedIn  []string       `json:"fixedIn"` // one version per release line
}

type candidate struct {
	hint  model.PromotionHint
	fixes int // how many of the vulnerabilities its image does not have
}

func safeHint(h model.PromotionHint) model.PromotionHint {
	return model.PromotionHint{Env: text(h.Env), Cluster: text(h.Cluster), Image: safe(h.Image, 200), Digest: safe(h.Digest, 80)}
}

// latestFirst orders hints: the API keeps the ones of earlier envs only, and
// the latest of them in the chain (test before dev for prod) is the closest.
func latestFirst(chain []string) func(a, b model.PromotionHint) int {
	return func(a, b model.PromotionHint) int { return slices.Index(chain, b.Env) - slices.Index(chain, a.Env) }
}

// changes lists the containers of a workload that have some of the findings to
// work on.
func changes(d model.WorkloadDetail, work []model.Finding, chain []string) []Change {
	var out []Change
	for _, c := range d.Workload.Containers {
		here := func(a model.AffectedContainer) bool {
			return a.WorkloadRef == d.Workload.WorkloadRef && a.Container == c.Name && a.Digest == c.Digest
		}
		ch := Change{
			Workload:  d.Workload.WorkloadRef,
			Container: text(c.Name), Image: safe(c.Image, 200), Digest: safe(c.Digest, 80),
			GitOpsPath: text(d.Workload.Cluster) + "/" + text(d.Workload.Namespace) + "/",
			origin:     c.Origin,
		}
		if c.Origin != nil {
			ch.Revision = text(c.Origin.Revision)
		}
		if c.DistroEOL {
			ch.EOL = distro(c.Distro)
		}
		var hints []candidate
		var targeted []string // of Packages, as the advisories give them
		for _, f := range work {
			i := slices.IndexFunc(f.Workloads, here)
			if i < 0 {
				continue
			}
			if ch.vulns++; ch.vulns == 1 { // the most urgent: work is sorted
				ch.top = Priority{f.KEV, f.Severity, f.Workloads[i].Exposure}
			}

			p := Package{Name: text(f.Package.Name), Type: safe(f.Package.Type, 30), Version: installed(f.Workloads[i : i+1]), Location: text(f.Location)}
			k := slices.IndexFunc(ch.Packages, func(x Package) bool {
				return x.Name == p.Name && x.Version == p.Version && x.Type == p.Type && x.Location == p.Location
			})
			if k < 0 {
				k = len(ch.Packages)
				ch.Packages, targeted = append(ch.Packages, p), append(targeted, "")
			}
			ch.Packages[k].Vulns = append(ch.Packages[k].Vulns, Vuln{safe(f.VulnID, 40), f.Severity, f.KEV, fixes(f)})
			if ts := targets(f); len(ts) > 0 {
				if t := ts[len(ts)-1]; targeted[k] == "" || versions.Compare(t, targeted[k]) > 0 {
					targeted[k], ch.Packages[k].Target = t, safe(t, 60)
				}
			}

			// Images of the same repository running elsewhere without it.
			for _, h := range f.Promotion {
				if repository(h.Image) != repository(c.Image) {
					continue
				}
				j := slices.IndexFunc(hints, func(x candidate) bool { return x.hint.Digest == h.Digest })
				if j < 0 {
					j = len(hints)
					hints = append(hints, candidate{hint: h})
				}
				hints[j].fixes++
			}
		}
		if ch.vulns == 0 {
			continue
		}
		var stuck []model.Finding
		for _, f := range d.Findings {
			if live(f) && !hasFix(f) && (f.KEV || severe(f)) && slices.ContainsFunc(f.Workloads, func(a model.AffectedContainer) bool { return here(a) && a.EOLDistro != "" }) {
				stuck = append(stuck, f)
			}
		}
		slices.SortStableFunc(stuck, byPriority)
		for _, f := range stuck {
			ch.stuck = appendNew(ch.stuck, safe(f.VulnID, 40))
		}
		// Most fixes first, then the closest env.
		slices.SortStableFunc(hints, func(a, b candidate) int {
			return cmp.Or(cmp.Compare(b.fixes, a.fixes), latestFirst(chain)(a.hint, b.hint))
		})
		for i := range hints {
			hints[i].hint = safeHint(hints[i].hint)
		}
		if i := slices.IndexFunc(hints, func(x candidate) bool { return x.fixes == ch.vulns }); i >= 0 {
			ch.Promote = &hints[i].hint
		} else {
			ch.partial = hints[:min(len(hints), 2)]
		}
		out = append(out, ch)
	}
	return out
}

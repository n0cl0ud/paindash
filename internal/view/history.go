package view

import (
	"slices"
	"sort"

	"github.com/n0cl0ud/paindash/internal/model"
)

// HistoryFacts lists what the history numbers of env are made of: one fact per
// (vulnerability, package, workload), aggregated over the workload's
// containers that carry it. Only the (vulnerability, package) that can count
// somewhere are kept: KEV, critical, high, or covered by an exception on a
// workload. The order is deterministic.
func HistoryFacts(ds *model.Dataset, env string) []model.HistoryFact {
	type key struct {
		vuln, pkg, typ string
		wl             model.WorkloadRef
	}
	type group struct{ vuln, pkg, typ string }
	facts := map[key]*model.HistoryFact{}
	counts := map[group]bool{}
	// An exception can cover some containers of a workload only: the others then
	// decide alone of its severity and exposure, as in applyExceptions.
	covered := func(c model.Container, rows []model.FindingRow, r *model.FindingRow) bool {
		if len(ds.Exceptions) == 0 {
			return false
		}
		a := model.AffectedContainer{WorkloadRef: c.WorkloadRef, Container: c.Container}
		for i := range rows {
			if x := &rows[i]; x.VulnID == r.VulnID && x.Pkg.Name == r.Pkg.Name && x.Pkg.Type == r.Pkg.Type {
				a.Versions = append(a.Versions, x.Pkg.Version)
			}
		}
		return slices.ContainsFunc(ds.Exceptions, func(e model.Exception) bool { return e.Covers(r.VulnID, r.Pkg.Name, a) })
	}
	for _, c := range ds.Containers {
		if c.Env != env {
			continue
		}
		rows := ds.Findings[c.Digest]
		for i := range rows {
			r := &rows[i]
			k := key{r.VulnID, r.Pkg.Name, r.Pkg.Type, c.WorkloadRef}
			sev, isCovered := rowSeverity(ds, r), covered(c, rows, r)
			f, ok := facts[k]
			if !ok {
				v := ds.Vulns[r.VulnID]
				f = &model.HistoryFact{
					Env: env, WorkloadRef: c.WorkloadRef, VulnID: r.VulnID, PkgName: r.Pkg.Name, PkgType: r.Pkg.Type,
					Severity: sev, KEV: v.KEV != nil && *v.KEV, Exposure: model.ExposureNone, Covered: isCovered,
				}
				facts[k] = f
			}
			if f.Covered && !isCovered {
				f.Covered, f.Severity, f.Exposure = false, sev, model.ExposureNone
			}
			if f.Covered == isCovered {
				if sev.Rank() > f.Severity.Rank() {
					f.Severity = sev // the worst of the workload's rows
				}
				f.Exposure = model.WiderExposure(f.Exposure, c.Exposure)
			}
			f.HasFix = f.HasFix || len(r.FixedIn) > 0
			f.Suspect = f.Suspect || Suspect(r.Pkg.Name, r.Pkg.Version, c.Image)
			g := group{r.VulnID, r.Pkg.Name, r.Pkg.Type}
			counts[g] = counts[g] || f.KEV || f.Severity == model.Critical || f.Severity == model.High || f.Covered
		}
	}
	out := make([]model.HistoryFact, 0, len(facts))
	for _, f := range facts {
		if counts[group{f.VulnID, f.PkgName, f.PkgType}] {
			out = append(out, *f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.VulnID != b.VulnID {
			return a.VulnID < b.VulnID
		}
		if a.PkgName != b.PkgName {
			return a.PkgName < b.PkgName
		}
		if a.PkgType != b.PkgType {
			return a.PkgType < b.PkgType
		}
		return a.WorkloadRef.Key() < b.WorkloadRef.Key()
	})
	return out
}

// InScope applies the filter of Scope to a fact: namespace, "namespace/name"
// and exposure in their lists (an empty list keeps all), combined with AND.
func InScope(f model.HistoryFact, namespaces, workloads, exposures []string) bool {
	return (len(namespaces) == 0 || slices.Contains(namespaces, f.Namespace)) &&
		(len(workloads) == 0 || slices.Contains(workloads, f.Namespace+"/"+f.Name)) &&
		(len(exposures) == 0 || slices.Contains(exposures, model.WiderExposure(model.ExposureNone, f.Exposure)))
}

// CountFacts counts the history numbers of facts exactly like Summary counts
// the findings of the same scope. Per (vulnerability, package): suspect on any
// workload, it is not counted at all; covered on every workload, it counts once
// as excepted; otherwise a fix on any workload, and the worst severity and
// widest exposure of the uncovered workloads decide. KEV, critical and high
// count distinct vulnerabilities. Any counting change in Summary goes here too
// (TestCountFactsMatchesSummary).
func CountFacts(facts []model.HistoryFact) (kev, criticalFixable, highFixableInternet, excepted int) {
	type key struct{ vuln, pkg, typ string }
	type group struct {
		sev                     model.Severity
		kev, fix, suspect, open bool
		exposure                string
	}
	groups := map[key]*group{}
	for _, f := range facts {
		k := key{f.VulnID, f.PkgName, f.PkgType}
		g := groups[k]
		if g == nil {
			g = &group{exposure: model.ExposureNone}
			groups[k] = g
		}
		g.kev = g.kev || f.KEV
		g.fix = g.fix || f.HasFix
		g.suspect = g.suspect || f.Suspect
		if !f.Covered {
			g.open = true
			if f.Severity.Rank() > g.sev.Rank() {
				g.sev = f.Severity
			}
			g.exposure = model.WiderExposure(g.exposure, f.Exposure)
		}
	}
	kevs, crit, high := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for k, g := range groups {
		switch {
		case g.suspect:
			continue
		case !g.open:
			excepted++
			continue
		}
		if g.kev {
			kevs[k.vuln] = true
		}
		if g.sev == model.Critical && g.fix {
			crit[k.vuln] = true
		}
		if g.sev == model.High && g.fix && g.exposure == model.ExposureInternet {
			high[k.vuln] = true
		}
	}
	return len(kevs), len(crit), len(high), excepted
}

// Package view derives the API read models (findings, summary, workloads) of
// one environment from a store Dataset.
package view

import (
	"iter"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/versions"
)

// Scope restricts a dataset to some namespaces and/or workloads ("ns/name").
// The filter is env-independent, so promotion hints still compare the same
// workloads across envs. Empty lists mean no restriction.
func Scope(ds *model.Dataset, namespaces, workloads, exposures []string) *model.Dataset {
	if len(namespaces) == 0 && len(workloads) == 0 && len(exposures) == 0 {
		return ds
	}
	scoped := *ds
	scoped.Containers = nil
	scoped.Unscoped = ds
	for _, c := range ds.Containers {
		if len(namespaces) > 0 && !slices.Contains(namespaces, c.Namespace) {
			continue
		}
		if len(workloads) > 0 && !slices.Contains(workloads, c.Namespace+"/"+c.Name) {
			continue
		}
		if len(exposures) > 0 && !slices.Contains(exposures, model.WiderExposure(model.ExposureNone, c.Exposure)) {
			continue
		}
		scoped.Containers = append(scoped.Containers, c)
	}
	return &scoped
}

// Findings groups the findings of the containers running in env by
// (vuln, package name), most urgent first. Different versions of the same
// package are one row to fix, so they are merged ("1.4.0, 1.5.0"); what each
// version and each container has of its own is kept.
func Findings(ds *model.Dataset, env string) []model.Finding {
	return newFinder(ds).find(env, containersOf(ds, env), true)
}

// NotLinked lists what Findings leaves out because the Go binaries have none
// of the functions that the advisory names: grouped the same way, with these
// functions, for whoever reviews that. A vulnerability that some containers
// link and others do not is in both lists, each with its containers. Nothing
// else reads them: they are in no count, no history and no fix task.
func NotLinked(ds *model.Dataset, env string) []model.Finding {
	return newFinder(ds).find(env, containersOf(ds, env), false)
}

func containersOf(ds *model.Dataset, env string) []*model.Container {
	var cs []*model.Container
	for i := range ds.Containers {
		if ds.Containers[i].Env == env {
			cs = append(cs, &ds.Containers[i])
		}
	}
	return cs
}

// EachWorkload yields the workloads of env with their own findings (neither
// suspect nor excepted), as if each was alone in scope, and where their images
// come from; not their counts. One at a time: together, the findings of a large
// env take much more room than merged.
func EachWorkload(ds *model.Dataset, env string, chain []string, fp FirstParty) iter.Seq[model.WorkloadDetail] {
	return func(yield func(model.WorkloadDetail) bool) {
		containers := map[model.WorkloadRef][]*model.Container{}
		var order []model.WorkloadRef
		for i := range ds.Containers {
			c := &ds.Containers[i]
			if c.Env != env {
				continue
			}
			if containers[c.WorkloadRef] == nil {
				order = append(order, c.WorkloadRef)
			}
			containers[c.WorkloadRef] = append(containers[c.WorkloadRef], c)
		}
		finder := newFinder(ds)
		for _, ref := range order {
			d := model.WorkloadDetail{Workload: model.Workload{WorkloadRef: ref, Env: env, Exposure: model.ExposureNone}}
			for _, c := range containers[ref] {
				o := Origin(c.Image, c.Source, c.Revision, fp)
				d.Workload.Exposure = model.WiderExposure(d.Workload.Exposure, c.Exposure)
				d.Workload.Containers = append(d.Workload.Containers, model.WorkloadContainer{Name: c.Container, Image: c.Image, Digest: c.Digest, Distro: c.Distro, DistroEOL: c.DistroEOL, Origin: &o})
			}
			sort.SliceStable(d.Workload.Containers, func(i, j int) bool { return d.Workload.Containers[i].Name < d.Workload.Containers[j].Name })
			d.Findings = slices.DeleteFunc(finder.find(env, containers[ref], true), func(f model.Finding) bool { return !(Filter{}).Match(f) })
			KeepPromotions(d.Findings, env, chain)
			if !yield(d) {
				return
			}
		}
	}
}

// finder turns rows into findings. Its indexes cover every env.
type finder struct {
	ds      *model.Dataset
	hasVuln map[string]map[string]bool
	promo   map[string][]model.Container
}

func newFinder(ds *model.Dataset) finder { return finder{ds, vulnIndex(ds), promotionIndex(ds)} }

// find returns the findings of containers of env, most urgent first: the ones
// that they link, or the others (NotLinked).
func (fd finder) find(env string, containers []*model.Container, linked bool) []model.Finding {
	type key struct{ vuln, pkg, typ string }
	groups := map[key]*group{}
	var order []key
	of := fd.ds.Findings
	if !linked {
		of = fd.ds.NotLinked
	}
	for _, c := range containers {
		rows := of[c.Digest]
		for i := range rows {
			f := &rows[i]
			k := key{f.VulnID, f.Pkg.Name, f.Pkg.Type}
			g, ok := groups[k]
			if !ok {
				g = &group{containers: map[string]int{}, fixes: map[string][]string{}, targets: map[string]string{}}
				groups[k] = g
				order = append(order, k)
			}
			g.add(*c, f, rowSeverity(fd.ds, f))
		}
	}

	out := make([]model.Finding, 0, len(order))
	for _, k := range order {
		f := groups[k].finding(fd.ds.Vulns[k.vuln])
		f.Linked = linked
		applyExceptions(&f, fd.ds.Exceptions)
		f.Exposure, f.Severity = model.ExposureNone, f.Workloads[0].Severity
		for _, w := range f.Workloads {
			f.Exposure = model.WiderExposure(f.Exposure, w.Exposure)
			if w.Severity.Rank() > f.Severity.Rank() {
				f.Severity = w.Severity
			}
		}
		if linked { // nothing to ship for the others
			f.Promotion = promotionHints(env, &f, fd.promo, fd.hasVuln)
		}
		sort.Slice(f.Workloads, func(i, j int) bool {
			return f.Workloads[i].WorkloadRef.Key()+f.Workloads[i].Container < f.Workloads[j].WorkloadRef.Key()+f.Workloads[j].Container
		})
		out = append(out, f)
	}
	SortByUrgency(out)
	return out
}

// rowSeverity is the severity of a vulnerability in the package of a row, or
// the last one known for it when the image has not been rematched since rows
// have their own.
func rowSeverity(ds *model.Dataset, f *model.FindingRow) model.Severity {
	sev := f.Severity
	if sev == "" {
		sev = ds.Vulns[f.VulnID].Severity
	}
	if sev == "" {
		sev = model.Unknown
	}
	return sev
}

// group merges the rows of a vulnerability in a package.
type group struct {
	lead      *model.FindingRow // the most severe row: its purl, location and advisory are shown
	severity  model.Severity    // of lead, the worst
	suspect   bool
	firstSeen time.Time

	workloads  []model.AffectedContainer
	containers map[string]int // container key -> index in workloads

	versions, unfixed []string
	fixes             map[string][]string // version -> its fixes
	targets           map[string]string   // version -> the one to move to
	wontFix, notFixed bool

	symbols     []string
	symbolCount int
}

func (g *group) add(c model.Container, f *model.FindingRow, sev model.Severity) {
	if g.lead == nil || sev.Rank() > g.severity.Rank() || sev.Rank() == g.severity.Rank() && f.Pkg.PURL < g.lead.Pkg.PURL {
		g.lead, g.severity = f, sev
	}
	// Each container with its own version and image: the flag must not depend
	// on which other containers are in scope.
	g.suspect = g.suspect || Suspect(f.Pkg.Name, f.Pkg.Version, c.Image)
	if first := latest(f.FirstSeen, c.FirstSeen); g.firstSeen.IsZero() || first.Before(g.firstSeen) {
		g.firstSeen = first
	}

	i, ok := g.containers[c.Key()]
	if !ok {
		i = len(g.workloads)
		g.containers[c.Key()] = i
		g.workloads = append(g.workloads, model.AffectedContainer{
			WorkloadRef: c.WorkloadRef, Exposure: model.WiderExposure(model.ExposureNone, c.Exposure),
			Container: c.Container, Image: c.Image, Digest: c.Digest, Severity: sev,
		})
	}
	w := &g.workloads[i]
	if c.DistroEOL && f.Source == model.SourceOS {
		w.EOLDistro = c.Distro
	}
	w.Versions = appendUnique(w.Versions, f.Pkg.Version)
	if sev.Rank() > w.Severity.Rank() {
		w.Severity = sev
	}

	if f.SymbolCount > 0 && !slices.Equal(f.Symbols, g.symbols) {
		g.symbols = model.MergeSymbols(g.symbols, f.Symbols)
	}
	g.symbolCount = max(g.symbolCount, f.SymbolCount, len(g.symbols))

	v := f.Pkg.Version
	g.versions = appendUnique(g.versions, v)
	if len(f.FixedIn) == 0 {
		g.unfixed = appendUnique(g.unfixed, v)
		g.wontFix = g.wontFix || f.FixState == model.WontFix
		g.notFixed = g.notFixed || f.FixState == model.NotFixed
		return
	}
	g.fixes[v] = appendUnique(g.fixes[v], f.FixedIn...)
	target := cmpOr(f.FixTarget, versions.Target(v, f.FixedIn))
	if versions.Compare(target, g.targets[v]) > 0 { // two packages of this version: the fix of both
		g.targets[v] = target
	}
}

func (g *group) finding(v model.Vuln) model.Finding {
	versions.Sort(g.versions)
	versions.Sort(g.unfixed)
	fixed := []string{}
	for _, fs := range g.fixes {
		fixed = appendUnique(fixed, fs...)
	}
	versions.Sort(fixed)
	state := model.FixUnknown
	switch {
	case len(fixed) > 0:
		state = model.Fixed
	case g.notFixed:
		state = model.NotFixed
	case g.wontFix:
		state = model.WontFix
	}
	pkg := g.lead.Pkg
	pkg.Version = strings.Join(g.versions, ", ")
	for k, t := range g.targets {
		if t == "" {
			delete(g.targets, k)
		}
	}
	return model.Finding{
		VulnID:           g.lead.VulnID,
		Aliases:          nonNil(v.Aliases),
		CVSS:             v.CVSS,
		CVSSSource:       v.CVSSSource,
		CVSSScorer:       v.CVSSScorer,
		EPSS:             v.EPSS,
		EPSSPercentile:   v.EPSSPercentile,
		KEV:              v.KEV != nil && *v.KEV,
		KEVAddedAt:       v.KEVAddedAt,
		Description:      v.Description,
		URL:              cmpOr(g.lead.URL, v.URL),
		Package:          pkg,
		FixedIn:          fixed,
		FixedInByVersion: g.fixes,
		FixTargets:       g.targets,
		UnfixedVersions:  nonNil(g.unfixed),
		FixState:         state,
		FirstSeen:        g.firstSeen,
		Workloads:        g.workloads,
		Promotion:        []model.PromotionHint{},
		Source:           cmpOr(g.lead.Source, model.SourceUnknown),
		Location:         g.lead.Location,
		Symbols:          nonNil(g.symbols[:min(len(g.symbols), model.ShownSymbols)]),
		SymbolCount:      g.symbolCount,
		Suspect:          g.suspect,
	}
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// applyExceptions drops the workloads covered by an active exception. When
// they all are, the finding keeps them and carries the exception instead.
func applyExceptions(f *model.Finding, exceptions []model.Exception) {
	var open []model.AffectedContainer
	var by *model.Exception
	for _, w := range f.Workloads {
		i := slices.IndexFunc(exceptions, func(e model.Exception) bool { return e.Covers(f.VulnID, f.Package.Name, w) })
		if i < 0 {
			open = append(open, w)
		} else if by == nil {
			by = &exceptions[i]
		}
	}
	switch {
	case by == nil:
	case len(open) == 0:
		e := *by
		f.Exception = &e
	default:
		f.Workloads = open
	}
}

var (
	majorRe    = regexp.MustCompile(`^\d+`)
	modMajorRe = regexp.MustCompile(`^v\d+$`)
)

// Suspect reports a package named like the image it was found in (e.g.
// "traefik" in .../traefik:v3.4.1) whose major version differs from the image
// tag's: the scanner most likely misidentified it.
func Suspect(pkgName, version, image string) bool {
	repo := image
	if i := strings.Index(repo, "@"); i >= 0 {
		repo = repo[:i]
	}
	slash := strings.LastIndex(repo, "/")
	colon := strings.LastIndex(repo, ":")
	if colon <= slash {
		return false // no tag to compare with
	}
	tag, repo := repo[colon+1:], repo[slash+1:colon]

	parts := strings.Split(pkgName, "/")
	name := parts[len(parts)-1]
	if len(parts) > 1 && modMajorRe.MatchString(name) { // Go module major suffix: .../traefik/v3
		name = parts[len(parts)-2]
	}
	if !strings.EqualFold(name, repo) {
		return false
	}
	tagMajor, ok1 := major(tag)
	pkgMajor, ok2 := major(version)
	return ok1 && ok2 && tagMajor != pkgMajor
}

func major(v string) (string, bool) {
	v = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "go"), "v")
	m := majorRe.FindString(v)
	return strings.TrimLeft(m, "0"), m != ""
}

func appendUnique(list []string, vals ...string) []string {
	for _, v := range vals {
		if v != "" && !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}

// vulnIndex returns digest -> set of vuln IDs.
func vulnIndex(ds *model.Dataset) map[string]map[string]bool {
	idx := make(map[string]map[string]bool, len(ds.Findings))
	for d, rows := range ds.Findings {
		set := make(map[string]bool, len(rows))
		for _, r := range rows {
			set[r.VulnID] = true
		}
		idx[d] = set
	}
	return idx
}

// promotionIndex groups the scanned containers of every env by workload
// container (namespace/kind/name/container), the candidates of promotion hints.
func promotionIndex(ds *model.Dataset) map[string][]model.Container {
	root := ds
	if ds.Unscoped != nil {
		root = ds.Unscoped
	}
	idx := map[string][]model.Container{}
	for _, c := range root.Containers {
		if root.ImageStatus[c.Digest] == "scanned" {
			idx[c.PromotionKey()] = append(idx[c.PromotionKey()], c)
		}
	}
	return idx
}

// promotionHints lists other envs where the same workload container runs a
// scanned image that does not have this vuln: the fix exists, ship it.
func promotionHints(env string, f *model.Finding, idx map[string][]model.Container, hasVuln map[string]map[string]bool) []model.PromotionHint {
	seen := map[string]bool{}
	hints := []model.PromotionHint{}
	for _, a := range f.Workloads {
		for _, c := range idx[a.Namespace+"/"+a.Kind+"/"+a.Name+"/"+a.Container] {
			if c.Env == env || hasVuln[c.Digest][f.VulnID] {
				continue
			}
			if k := c.Env + c.Digest; !seen[k] {
				seen[k] = true
				hints = append(hints, model.PromotionHint{Env: c.Env, Cluster: c.Cluster, Image: c.Image, Digest: c.Digest})
			}
		}
	}
	sort.Slice(hints, func(i, j int) bool { return hints[i].Env+hints[i].Image < hints[j].Env+hints[j].Image })
	return hints
}

// KeepPromotions drops the promotion hints that would not move a fix forward
// along chain (e.g. dev, test, prod): an image from a later env is a rollback,
// one from an env outside the chain is unrelated. An empty chain keeps all.
func KeepPromotions(fs []model.Finding, env string, chain []string) {
	at := slices.Index(chain, env)
	if len(chain) == 0 {
		return
	}
	for i := range fs {
		kept := []model.PromotionHint{}
		for _, h := range fs[i].Promotion {
			if j := slices.Index(chain, h.Env); at >= 0 && j >= 0 && j < at {
				kept = append(kept, h)
			}
		}
		fs[i].Promotion = kept
	}
}

// SortByUrgency orders findings: KEV, then severity, then exposure (internet
// first), then EPSS, then fixable. In a list that has them, the ones that are
// not linked come after the others of the same severity.
func SortByUrgency(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if ra, rb := a.Severity.Rank(), b.Severity.Rank(); ra != rb {
			return ra > rb
		}
		if a.Linked != b.Linked {
			return a.Linked
		}
		if ea, eb := model.ExposureRank(a.Exposure), model.ExposureRank(b.Exposure); ea != eb {
			return ea > eb
		}
		if ea, eb := epss(a), epss(b); ea != eb {
			return ea > eb
		}
		if fa, fb := len(a.FixedIn) > 0, len(b.FixedIn) > 0; fa != fb {
			return fa
		}
		return a.VulnID < b.VulnID
	})
}

func epss(f model.Finding) float64 {
	if f.EPSS == nil {
		return -1
	}
	return *f.EPSS
}

type Filter struct {
	Severities      []model.Severity // empty: all
	KEV             bool
	Fixable         bool
	Query           string
	IncludeSuspect  bool // suspect and fully excepted findings are left out unless asked for
	IncludeExcepted bool
}

func (flt Filter) Match(f model.Finding) bool {
	if (f.Suspect && !flt.IncludeSuspect) || (f.Exception != nil && !flt.IncludeExcepted) {
		return false
	}
	if flt.KEV && !f.KEV {
		return false
	}
	if flt.Fixable && len(f.FixedIn) == 0 {
		return false
	}
	if len(flt.Severities) > 0 {
		ok := false
		for _, s := range flt.Severities {
			ok = ok || s == f.Severity
		}
		if !ok {
			return false
		}
	}
	if q := strings.ToLower(strings.TrimSpace(flt.Query)); q != "" {
		hay := []string{f.VulnID, f.Package.Name, f.Package.PURL}
		hay = append(hay, f.Aliases...)
		for _, w := range f.Workloads {
			hay = append(hay, w.Namespace+"/"+w.Name, w.Image)
		}
		found := false
		for _, h := range hay {
			if strings.Contains(strings.ToLower(h), q) {
				found = true
				break
			}
		}
		return found
	}
	return true
}

func Summary(ds *model.Dataset, env string, findings []model.Finding) model.Summary {
	s := model.Summary{Env: env, BySeverity: model.SeverityCounts()}
	kev, critFix, highFixNet := map[string]bool{}, map[string]bool{}, map[string]bool{}
	affected, internet := map[string]bool{}, map[string]bool{}
	for _, f := range findings {
		if f.Suspect {
			s.Suspect++
			continue
		}
		if f.Exception != nil {
			s.Excepted++
			continue
		}
		s.BySeverity[f.Severity]++
		if f.KEV {
			kev[f.VulnID] = true
		}
		if f.Severity == model.Critical && len(f.FixedIn) > 0 {
			critFix[f.VulnID] = true
		}
		if f.Severity == model.High && len(f.FixedIn) > 0 && f.Exposure == model.ExposureInternet {
			highFixNet[f.VulnID] = true
		}
		for _, w := range f.Workloads {
			if w.Severity.Rank() < model.High.Rank() {
				continue // less severe in the package of this one
			}
			affected[w.WorkloadRef.Key()] = true
			if w.Exposure == model.ExposureInternet {
				internet[w.WorkloadRef.Key()] = true
			}
		}
	}
	s.KEV, s.CriticalFixable, s.WorkloadsAffected, s.InternetAffected = len(kev), len(critFix), len(affected), len(internet)
	s.HighFixableInternet = len(highFixNet)

	all, digests := map[string]bool{}, map[string]bool{}
	notLinked := map[[3]string]bool{} // the ones that NotLinked lists, suspect and excepted included
	for _, c := range ds.Containers {
		if c.Env == env {
			all[c.WorkloadRef.Key()] = true
			if !digests[c.Digest] {
				for _, r := range ds.NotLinked[c.Digest] {
					notLinked[[3]string{r.VulnID, r.Pkg.Name, r.Pkg.Type}] = true
				}
			}
			digests[c.Digest] = true
		}
	}
	s.WorkloadsTotal, s.NotLinked = len(all), len(notLinked)
	now := time.Now()
	for _, e := range ds.Exceptions {
		if e.StateAt(now) == "expiring" {
			s.ExceptionsExpiring++
		}
	}
	for d := range digests {
		s.Images.Total++
		switch ds.ImageStatus[d] {
		case "scanned":
			s.Images.Scanned++
		case "failed":
			s.Images.Failed++
		default:
			s.Images.Pending++
		}
	}
	return s
}

// Images lists the images running in env whose scan status is one of
// statuses, with the workloads running them; failed ones first.
func Images(ds *model.Dataset, env string, statuses []string) []model.ImageScan {
	byDigest := map[string]*model.ImageScan{}
	var order []string
	for _, c := range ds.Containers {
		st := ds.ImageStatus[c.Digest]
		if c.Env != env || !slices.Contains(statuses, st) {
			continue
		}
		img, ok := byDigest[c.Digest]
		if !ok {
			e := ds.ImageErrors[c.Digest]
			img = &model.ImageScan{Image: c.Image, Digest: c.Digest, Status: st, Error: e.Error, Attempts: e.Attempts, Workloads: []model.AffectedContainer{}}
			byDigest[c.Digest] = img
			order = append(order, c.Digest)
		}
		img.Workloads = append(img.Workloads, model.AffectedContainer{WorkloadRef: c.WorkloadRef, Container: c.Container, Image: c.Image, Digest: c.Digest})
	}
	out := make([]model.ImageScan, 0, len(order))
	for _, d := range order {
		out = append(out, *byDigest[d])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Status == "failed") != (out[j].Status == "failed") {
			return out[i].Status == "failed"
		}
		return out[i].Image < out[j].Image
	})
	return out
}

// Workloads lists the workloads of env with their vulnerability counts. The
// counts come from Findings, so suspect and excepted findings are left out,
// like everywhere else.
func Workloads(ds *model.Dataset, env string) []model.Workload {
	return WorkloadsFrom(ds, env, Findings(ds, env))
}

// Detail is a workload with its findings (neither suspect nor excepted) and
// where its images come from, out of the views of its env.
func Detail(ds *model.Dataset, ref model.WorkloadRef, findings []model.Finding, workloads []model.Workload, fp FirstParty) model.WorkloadDetail {
	d := model.WorkloadDetail{Findings: []model.Finding{}}
	for _, w := range workloads {
		if w.WorkloadRef == ref {
			d.Workload = w
		}
	}
	d.Workload.Containers = slices.Clone(d.Workload.Containers) // the views are shared
	for i, wc := range d.Workload.Containers {
		for _, c := range ds.Containers {
			if c.WorkloadRef == ref && c.Container == wc.Name && c.Digest == wc.Digest {
				o := Origin(c.Image, c.Source, c.Revision, fp)
				d.Workload.Containers[i].Origin = &o
				break
			}
		}
	}
	for _, f := range findings {
		if (Filter{}).Match(f) && slices.ContainsFunc(f.Workloads, func(a model.AffectedContainer) bool { return a.WorkloadRef == ref }) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d
}

// WorkloadsFrom is Workloads with the findings of env already computed.
func WorkloadsFrom(ds *model.Dataset, env string, findings []model.Finding) []model.Workload {
	byKey := map[string]*model.Workload{}
	for _, c := range ds.Containers {
		if c.Env != env {
			continue
		}
		k := c.WorkloadRef.Key()
		w, ok := byKey[k]
		if !ok {
			w = &model.Workload{WorkloadRef: c.WorkloadRef, Env: env, Exposure: model.ExposureNone, Counts: model.SeverityCounts(), Containers: []model.WorkloadContainer{}}
			byKey[k] = w
		}
		w.Exposure = model.WiderExposure(w.Exposure, c.Exposure)
		w.Containers = append(w.Containers, model.WorkloadContainer{Name: c.Container, Image: c.Image, Digest: c.Digest, Distro: c.Distro, DistroEOL: c.DistroEOL})
		if c.FirstSeen.After(w.LastChangeAt) {
			w.LastChangeAt = c.FirstSeen
		}
	}
	type vulnInfo struct {
		sev          model.Severity
		kev, fixable bool
	}
	vulns := map[string]map[string]vulnInfo{} // workload -> vuln id
	for _, f := range findings {
		if f.Suspect || f.Exception != nil {
			continue
		}
		for _, a := range f.Workloads {
			k := a.WorkloadRef.Key()
			if vulns[k] == nil {
				vulns[k] = map[string]vulnInfo{}
			}
			v := vulns[k][f.VulnID]
			if a.Severity.Rank() > v.sev.Rank() {
				v.sev = a.Severity
			}
			v.kev = v.kev || f.KEV
			v.fixable = v.fixable || slices.ContainsFunc(a.Versions, func(v string) bool { return len(f.FixedInByVersion[v]) > 0 })
			vulns[k][f.VulnID] = v
		}
	}
	out := make([]model.Workload, 0, len(byKey))
	for k, w := range byKey {
		for _, v := range vulns[k] {
			sev := v.sev
			if sev == "" {
				sev = model.Unknown
			}
			w.Counts[sev]++
			if v.kev {
				w.KEV++
			}
			if v.fixable {
				w.Fixable++
			}
		}
		sort.Slice(w.Containers, func(i, j int) bool { return w.Containers[i].Name < w.Containers[j].Name })
		out = append(out, *w)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.KEV != b.KEV {
			return a.KEV > b.KEV
		}
		if a.Counts[model.Critical] != b.Counts[model.Critical] {
			return a.Counts[model.Critical] > b.Counts[model.Critical]
		}
		if a.Counts[model.High] != b.Counts[model.High] {
			return a.Counts[model.High] > b.Counts[model.High]
		}
		return a.WorkloadRef.Key() < b.WorkloadRef.Key()
	})
	return out
}

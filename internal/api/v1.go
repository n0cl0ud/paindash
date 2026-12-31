package api

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/fix"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/view"
)

// /api/v1 is for scripts and agents (docs/api.md). Unlike the API of the UI, it
// is a contract: read-only but for the claims of fix tasks, and fields and
// parameters are only ever added. The
// types below, and fix.Task, are separate from the internal ones so that a
// change of these does not slip into it; testdata/v1 shows the ones that do.
//
// Texts written by others than the scanners (advisory descriptions, exception
// statements) are left out: agents read these answers.

type v1Meta struct {
	Envs       []model.EnvInfo `json:"envs"`
	Promotion  []string        `json:"promotion"`
	GitOpsRepo string          `json:"gitopsRepo"`
	VulnDB     struct {
		BuiltAt   *time.Time `json:"builtAt"`
		CheckedAt *time.Time `json:"checkedAt"`
	} `json:"vulnDb"`
	Inventory struct {
		LastSyncAt *time.Time `json:"lastSyncAt"`
	} `json:"inventory"`
	User   string   `json:"user"` // who is asking, "" without authentication
	Access v1Access `json:"access"`
}

// v1Access is what the one who asks may read: Role is the highest they have
// somewhere, and Restricted tells that a part of what runs is out of their reach.
type v1Access struct {
	Role       string `json:"role"`
	Restricted bool   `json:"restricted"`
}

type v1Summary struct {
	Env             string                 `json:"env"`
	KEV             int                    `json:"kev"`
	CriticalFixable int                    `json:"criticalFixable"`
	BySeverity      map[model.Severity]int `json:"bySeverity"`
	Workloads       int                    `json:"workloads"`
	Affected        int                    `json:"workloadsAffected"`
	InternetFacing  int                    `json:"workloadsAffectedInternet"`
	Images          model.ImageCounts      `json:"images"`
	Suspect         int                    `json:"suspect"`
	Excepted        int                    `json:"excepted"`
	NotLinked       int                    `json:"notLinked"`
}

type v1Finding struct {
	ID             string            `json:"id"`
	Aliases        []string          `json:"aliases"`
	URL            string            `json:"url"` // advisory
	Severity       model.Severity    `json:"severity"`
	CVSS           *float64          `json:"cvss"`
	EPSS           *float64          `json:"epss"`
	EPSSPercentile *float64          `json:"epssPercentile"`
	KEV            bool              `json:"kev"`
	KEVAddedAt     *time.Time        `json:"kevAddedAt"`
	Package        model.Package     `json:"package"`
	FixedIn        []string          `json:"fixedIn"`
	FixTargets     map[string]string `json:"fixTargets"` // installed version -> the one to move to
	FixState       string            `json:"fixState"`
	Exposure       string            `json:"exposure"`
	FirstSeen      time.Time         `json:"firstSeen"`
	Location       string            `json:"location"`
	Symbols        []string          `json:"symbols"`
	Linked         bool              `json:"linked"`
	Suspect        bool              `json:"suspect"`
	ExceptedUntil  *time.Time        `json:"exceptedUntil"`
	Containers     []v1Container     `json:"containers"`
	// FixedElsewhere are the images that earlier envs run without it.
	FixedElsewhere []model.PromotionHint `json:"fixedElsewhere"`
}

// v1Container is a container that has a finding.
type v1Container struct {
	model.WorkloadRef
	Container string         `json:"container"`
	Image     string         `json:"image"`
	Digest    string         `json:"digest"`
	Exposure  string         `json:"exposure"`
	Severity  model.Severity `json:"severity"`
	Versions  []string       `json:"versions"`
	EOLDistro string         `json:"eolDistro"`
}

type v1Workload struct {
	Env string `json:"env"`
	model.WorkloadRef
	URL          string                    `json:"url"`
	Exposure     string                    `json:"exposure"`
	LastChangeAt time.Time                 `json:"lastChangeAt"`
	BySeverity   map[model.Severity]int    `json:"bySeverity"`
	KEV          int                       `json:"kev"`
	Fixable      int                       `json:"fixable"`
	Containers   []model.WorkloadContainer `json:"containers"`
	Findings     []v1Finding               `json:"findings"`
}

type v1Task struct {
	fix.Task
	URL    string   `json:"url"`
	Claim  *v1Claim `json:"claim"`            // who works on it, null when nobody does
	Prompt string   `json:"prompt,omitempty"` // one task at a time
}

// v1Image is a container whose image comes from a repository.
type v1Image struct {
	Env string `json:"env"`
	model.WorkloadRef
	Container  string `json:"container"`
	Image      string `json:"image"`
	Digest     string `json:"digest"`
	Exposure   string `json:"exposure"`
	FirstParty bool   `json:"firstParty"`
	Revision   string `json:"revision"`
	Guessed    bool   `json:"guessed"`
}

func (s *Server) v1Meta(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.load(w, r)
	if !ok {
		return
	}
	a := callerOf(r).access
	m := v1Meta{Envs: s.envInfos(ds, a), Promotion: s.promotion(a), GitOpsRepo: s.GitOpsRepo, Access: v1Access{Role: a.Max().String(), Restricted: a.Restricted()}}
	m.VulnDB.BuiltAt, m.VulnDB.CheckedAt = stateTime(ds, store.StateVulnDBBuilt), stateTime(ds, store.StateVulnDBChecked)
	if t, err := s.Store.StateTime(r.Context(), store.StateInventorySync); err == nil && !t.IsZero() {
		m.Inventory.LastSyncAt = &t
	}
	if u := auth.UserFrom(r.Context()); u != nil {
		m.User = u.Email
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) v1Summary(w http.ResponseWriter, r *http.Request) {
	ds, env, sc, ok := s.scoped(w, r)
	if !ok {
		return
	}
	x := s.envView(ds, env, sc).summary
	writeJSON(w, http.StatusOK, v1Summary{Env: env, KEV: x.KEV, CriticalFixable: x.CriticalFixable, BySeverity: x.BySeverity,
		Workloads: x.WorkloadsTotal, Affected: x.WorkloadsAffected, InternetFacing: x.InternetAffected, Images: x.Images, Suspect: x.Suspect, Excepted: x.Excepted, NotLinked: x.NotLinked})
}

func toV1Finding(f model.Finding) v1Finding {
	out := v1Finding{ID: f.VulnID, Aliases: nonNilStrings(f.Aliases), URL: f.URL, Severity: f.Severity, CVSS: f.CVSS, EPSS: f.EPSS, EPSSPercentile: f.EPSSPercentile,
		KEV: f.KEV, KEVAddedAt: f.KEVAddedAt, Package: f.Package, FixedIn: nonNilStrings(f.FixedIn), FixTargets: f.FixTargets, FixState: f.FixState, Exposure: f.Exposure,
		FirstSeen: f.FirstSeen, Location: f.Location, Symbols: nonNilStrings(f.Symbols), Linked: f.Linked, Suspect: f.Suspect, Containers: []v1Container{}, FixedElsewhere: f.Promotion}
	if f.Exception != nil {
		out.ExceptedUntil = &f.Exception.ExpiresAt
	}
	for _, a := range f.Workloads {
		out.Containers = append(out.Containers, v1Container{a.WorkloadRef, a.Container, a.Image, a.Digest, a.Exposure, a.Severity, nonNilStrings(a.Versions), a.EOLDistro})
	}
	return out
}

func (s *Server) v1Findings(w http.ResponseWriter, r *http.Request) {
	ds, env, sc, ok := s.scoped(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	for _, sev := range csv(q.Get("severity")) {
		if model.ParseSeverity(sev) == model.Unknown && !strings.EqualFold(sev, string(model.Unknown)) {
			badRequest(w, fmt.Errorf("unknown severity %q", sev))
			return
		}
	}
	for _, x := range csv(q.Get("include")) {
		if x != includeSuspect && x != includeExcepted && x != includeNotLinked {
			badRequest(w, fmt.Errorf("unknown include %q: want %s, %s or %s", x, includeSuspect, includeExcepted, includeNotLinked))
			return
		}
	}
	var after *view.Place
	if c := q.Get("after"); c != "" {
		p, err := view.ParsePlace(c)
		if err != nil {
			badRequest(w, fmt.Errorf("after: %w", err))
			return
		}
		after = &p
	}
	flt, notLinked := findingsFilter(q)
	items, total, next := []v1Finding{}, 0, ""
	limit := intParam(q.Get("limit"), 100, 5000)
	var last view.Place
	all := s.findingsOf(ds, env, sc, notLinked)
	for i := range all {
		if !flt.Match(all[i]) {
			continue
		}
		total++
		switch p := view.PlaceOf(&all[i]); {
		case next != "", after != nil && p.Compare(*after) <= 0:
		case len(items) == limit:
			next = last.Cursor()
		default:
			items, last = append(items, toV1Finding(all[i])), p
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "next": next})
}

func (s *Server) v1Workload(w http.ResponseWriter, r *http.Request) {
	ds, env, ref, ok := s.runningWorkload(w, r)
	if !ok {
		return
	}
	d := s.workloadDetail(ds, env, ref)
	out := v1Workload{Env: env, WorkloadRef: ref, URL: s.page(r, workloadPath(ref), url.Values{"env": {env}}), Exposure: d.Workload.Exposure,
		LastChangeAt: d.Workload.LastChangeAt, BySeverity: d.Workload.Counts, KEV: d.Workload.KEV, Fixable: d.Workload.Fixable,
		Containers: d.Workload.Containers, Findings: []v1Finding{}}
	for _, f := range d.Findings {
		out.Findings = append(out.Findings, toV1Finding(f))
	}
	writeJSON(w, http.StatusOK, out)
}

// tasks groups the work of an env into pull requests, once per dataset.
func (s *Server) tasks(ds *model.Dataset, env string, scope fix.Scope) []fix.Task {
	v := s.envView(ds, env, noScope)
	t := &v.todo
	if scope == fix.Fixable {
		t = &v.fixable
	}
	t.once.Do(func() {
		t.tasks = fix.Tasks(view.EachWorkload(ds, env, s.Promotion, s.FirstParty), env, scope, s.fixSettings())
	})
	return t.tasks
}

// v1TaskOf adds the page of a task: the one of its workload, or the list
// scoped to them.
func (s *Server) v1TaskOf(r *http.Request, t fix.Task, claims []model.FixClaim) v1Task {
	out := v1Task{Task: t, Claim: claimOf(claims, t)}
	if ref := t.Changes[0].Workload; !slices.ContainsFunc(t.Changes, func(c fix.Change) bool { return c.Workload != ref }) {
		out.URL = s.page(r, workloadPath(ref), url.Values{"env": {t.Env}})
	} else {
		out.URL = s.page(r, "/", url.Values{"env": {t.Env}, "wl": {strings.Join(t.Workloads(), ",")}})
	}
	return out
}

// v1Tasks lists the fix tasks of an env, without their prompts: ?scope=todo or
// fixable, &repo=owner/name, &kind=, &urgent=1.
func (s *Server) v1Tasks(w http.ResponseWriter, r *http.Request) {
	ds, env, _, ok := s.scoped(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	scope, err := parseFixScope(q.Get("scope"))
	kind, repo := q.Get("kind"), q.Get("repo")
	if err == nil && kind != "" && !slices.Contains([]string{fix.Source, fix.Pin, fix.Bump}, kind) {
		err = fmt.Errorf("unknown kind %q: want source, pin or bump", kind)
	}
	if err != nil {
		badRequest(w, err)
		return
	}
	claims, err := s.fixClaims(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	items := []v1Task{}
	for _, t := range s.tasks(ds, env, scope) {
		if (kind == "" || t.Kind == kind) && (repo == "" || strings.EqualFold(t.Repo, repo)) && (q.Get("urgent") != "1" || t.Priority.Urgent()) {
			items = append(items, s.v1TaskOf(r, t, claims))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// v1TaskByID is a task with its prompt. The ID of a task whose images changed,
// or that has nothing left to fix, is not found.
func (s *Server) v1TaskByID(w http.ResponseWriter, r *http.Request) {
	t, ok := s.taskByID(w, r)
	if !ok {
		return
	}
	claims, err := s.fixClaims(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	x := s.v1TaskOf(r, t, claims)
	x.Prompt = fix.TaskPrompt(t, s.fixSettings(), x.URL, s.now())
	writeJSON(w, http.StatusOK, x)
}

// v1Repo tells what runs from a repository, in every env, and the tasks whose
// pull request goes there.
func (s *Server) v1Repo(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.load(w, r)
	if !ok {
		return
	}
	scope, err := parseFixScope(r.URL.Query().Get("scope"))
	if err != nil {
		badRequest(w, err)
		return
	}
	claims, err := s.fixClaims(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	repo := r.PathValue("owner") + "/" + r.PathValue("name")
	images, tasks := []v1Image{}, []v1Task{}
	for _, c := range ds.Containers {
		if o := view.Origin(c.Image, c.Source, c.Revision, s.FirstParty); strings.EqualFold(o.Repo, repo) {
			images = append(images, v1Image{c.Env, c.WorkloadRef, c.Container, c.Image, c.Digest, model.WiderExposure(model.ExposureNone, c.Exposure), o.FirstParty, o.Revision, o.Guessed})
		}
	}
	for _, e := range s.envInfos(ds, callerOf(r).access) {
		for _, t := range s.tasks(ds, e.Name, scope) {
			if strings.EqualFold(t.Repo, repo) {
				tasks = append(tasks, s.v1TaskOf(r, t, claims))
			}
		}
	}
	if len(images)+len(tasks) == 0 && !strings.EqualFold(repo, s.GitOpsRepo) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "nothing runs from this repository"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"repo": repo, "images": images, "tasks": tasks})
}

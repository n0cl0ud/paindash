package api

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/fix"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/view"
)

// scope is what a request restricts an env to: ?ns=a,b&wl=ns/name&exp=internet.
// The lists are sorted and without duplicates, so that equal scopes share
// their views.
type scope struct{ ns, wl, exp []string }

var noScope scope

func parseScope(q url.Values) (scope, error) {
	sc := scope{set(q.Get("ns")), set(q.Get("wl")), set(q.Get("exp"))}
	for _, e := range sc.exp {
		if !slices.Contains([]string{model.ExposureInternet, model.ExposureInternal, model.ExposureNone}, e) {
			return scope{}, fmt.Errorf("unknown exposure %q", e)
		}
	}
	return sc, nil
}

func (sc scope) empty() bool { return len(sc.ns)+len(sc.wl)+len(sc.exp) == 0 }

// query adds the scope to the parameters of a page.
func (sc scope) query(q url.Values) url.Values {
	for k, v := range map[string][]string{"ns": sc.ns, "wl": sc.wl, "exp": sc.exp} {
		if len(v) > 0 {
			q.Set(k, strings.Join(v, ","))
		}
	}
	return q
}

func (sc scope) apply(ds *model.Dataset) *model.Dataset { return view.Scope(ds, sc.ns, sc.wl, sc.exp) }

// set splits a comma-separated list, sorted and without duplicates.
func set(s string) []string {
	out := csv(s)
	slices.Sort(out)
	return slices.Compact(out)
}

// maxViews bounds the views kept for a dataset: a few users going through the
// pages of a large inventory fit, a script trying every scope does not.
const maxViews = 200

// A page loads the summary, two findings lists and the workloads of the same
// env and scope, and prefetches the other envs: compute each (dataset, env,
// scope) once and serve every request from it.
type viewKey struct {
	ds               *model.Dataset // of an access: the whole, or its part
	env, ns, wl, exp string
}

type envView struct {
	once      sync.Once
	used      int64 // when it was last asked for, to drop the least recently used
	findings  []model.Finding
	summary   model.Summary
	workloads []model.Workload

	todo, fixable taskList // of the whole env

	// The findings, and the ones whose functions the Go binaries do not link
	// (view.NotLinked): made for the few requests that ask for them.
	withNotLinked struct {
		once     sync.Once
		findings []model.Finding
	}
}

type taskList struct {
	once  sync.Once
	tasks []fix.Task
}

// envView returns the views of env under a scope.
func (s *Server) envView(ds *model.Dataset, env string, sc scope) *envView {
	key := viewKey{ds, env, strings.Join(sc.ns, ","), strings.Join(sc.wl, ","), strings.Join(sc.exp, ",")}
	s.viewsMu.Lock()
	if s.views == nil {
		s.views = map[viewKey]*envView{}
	}
	v, ok := s.views[key]
	if !ok {
		if len(s.views) >= maxViews {
			var oldest viewKey
			for k, x := range s.views {
				if o := s.views[oldest]; o == nil || x.used < o.used {
					oldest = k
				}
			}
			delete(s.views, oldest)
		}
		v = &envView{}
		s.views[key] = v
	}
	s.viewUses++
	v.used = s.viewUses
	s.viewsMu.Unlock()
	v.once.Do(func() {
		sds := sc.apply(ds)
		v.findings = view.Findings(sds, env)
		view.KeepPromotions(v.findings, env, s.Promotion)
		v.summary = view.Summary(sds, env, v.findings)
		v.workloads = view.WorkloadsFrom(sds, env, v.findings)
	})
	return v
}

// findingsOf returns the findings of env under a scope, most urgent first: the
// ones to count and to fix, or with notLinked all of them, each telling which
// it is (model.Finding.Linked).
func (s *Server) findingsOf(ds *model.Dataset, env string, sc scope, notLinked bool) []model.Finding {
	v := s.envView(ds, env, sc)
	if !notLinked {
		return v.findings
	}
	v.withNotLinked.once.Do(func() {
		all := slices.Concat(v.findings, view.NotLinked(sc.apply(ds), env))
		view.SortByUrgency(all)
		v.withNotLinked.findings = all
	})
	return v.withNotLinked.findings
}

// env returns the ?env= of a request, the first configured one by default. ok
// is false when it is neither configured nor in the inventory.
func (s *Server) env(r *http.Request, ds *model.Dataset) (env string, ok bool) {
	envs := s.envs(callerOf(r).access)
	env = r.URL.Query().Get("env")
	switch {
	case env == "" && len(envs) > 0:
		return envs[0], true
	case env == "":
		return "prod", true
	}
	return env, slices.Contains(envs, env) || slices.ContainsFunc(ds.Containers, func(c model.Container) bool { return c.Env == env })
}

// scoped loads the dataset and reads the env and scope of a request. ok is
// false once it has answered: an error, or 400 for an unknown env or exposure.
func (s *Server) scoped(w http.ResponseWriter, r *http.Request) (ds *model.Dataset, env string, sc scope, ok bool) {
	if ds, ok = s.load(w, r); !ok {
		return nil, "", scope{}, false
	}
	if env, ok = s.env(r, ds); !ok {
		badRequest(w, fmt.Errorf("unknown env %q", env))
		return nil, "", scope{}, false
	}
	sc, err := parseScope(r.URL.Query())
	if err != nil {
		badRequest(w, err)
		return nil, "", scope{}, false
	}
	// The numbers of a namespace or of a workload tell of it: a scope is for
	// what the caller may read, not for all that it may count.
	if !sc.empty() && callerOf(r).level <= access.Summary {
		if ds, ok = s.loadAs(w, r, access.Reader); !ok {
			return nil, "", scope{}, false
		}
	}
	return ds, env, sc, true
}

func badRequest(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
}

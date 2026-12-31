// Package api serves the JSON API, the SSE live stream and the embedded UI.
package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/limit"
	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/view"
)

type Server struct {
	Store  *store.Store
	Hub    *live.Hub
	Envs   []string // switcher order; envs seen in the inventory are appended
	Source string
	Demo   bool
	Auth   func(http.Handler) http.Handler // nil: no authentication (local dev)
	UI     fs.FS                           // built web/dist, nil if absent
	Log    *slog.Logger

	// FirstParty tells the images we build, GitOpsRepo is the repo of the
	// cluster manifests ("owner/name"): where the fix prompt sends fixes.
	FirstParty view.FirstParty
	GitOpsRepo string
	// Promotion is the order fixes travel through the envs (e.g. dev, test,
	// prod): only an earlier env's image can be promoted to a later one.
	Promotion []string
	// Tokens let scripts read /api/v1, next to Auth (nil without it).
	Tokens *auth.Tokens
	// Policy is the access policy in force, the one that Auth lets people in
	// with. It tells what each of them reads and does: without it, nothing.
	Policy func() *access.Policy
	// AccessValid tells whether the file of the policy is still one (nil: the
	// policy comes from no file).
	AccessValid func() bool
	// AuthDisabled: anyone reaching the port is served, the UI says so.
	AuthDisabled bool
	// SignOut: Auth keeps its own session cookie (oidc, local), ended by
	// POST /auth/logout.
	SignOut bool
	// PublicURL is the one browsers use, for the links in prompts ("": the one
	// of the request). Over https, they are told to never do otherwise (HSTS).
	PublicURL string

	// Skipped counts the containers left out of the inventory, by reason (nil:
	// not known).
	Skipped func() map[string]int
	// ScansOnHold tells whether the scans wait for the vulnerability DB or for
	// their scanner (nil: no scans, as in the tests).
	ScansOnHold func() bool

	// HistoryEvery coalesces history points (default 5 min).
	HistoryEvery time.Duration
	// HistoryBackfill, when set, invents the past of an env without history
	// (demo only), ending at its first real point.
	HistoryBackfill func(env string, first model.HistoryPoint) []model.HistoryPoint

	mu         sync.Mutex
	cached     *access.Root    // everything that runs: handlers read it through load
	cachedAt   int64           // store version of the cached dataset
	cachedTime time.Time       // when it was loaded
	unlisted   map[string]bool // registries already told about, see hintRegistries

	closeOnce sync.Once
	closing   chan struct{}

	writeTimeout time.Duration                                   // WriteTimeout, except in tests
	pingEvery    time.Duration                                   // of the stream: 15 s, except in tests
	fixClaims    func(context.Context) ([]model.FixClaim, error) // of the store, except in tests
	now          func() time.Time                                // time.Now, except in tests

	streams  *limit.Each[string] // open, by subject
	searches *limit.Each[string] // of packages, likewise

	viewsMu  sync.Mutex
	views    map[viewKey]*envView // of the datasets of the cached root
	viewUses int64
}

func (s *Server) closingCh() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing == nil {
		s.closing = make(chan struct{})
	}
	return s.closing
}

// CloseStreams ends the long-lived /api/stream responses so that a graceful
// shutdown does not wait for them; browsers reconnect to the new pod.
func (s *Server) CloseStreams() {
	s.closeOnce.Do(func() { close(s.closingCh()) })
}

func (s *Server) Handler() http.Handler {
	if s.now == nil {
		s.now = time.Now
	}
	if s.fixClaims == nil {
		s.fixClaims = s.Store.FixClaims
	}
	if s.streams == nil {
		s.streams, s.searches = limit.NewEach[string](maxStreams), limit.NewEach[string](1)
	}
	api := http.NewServeMux()
	for _, rt := range s.routes() {
		api.HandleFunc(rt.pattern, s.guard(rt))
	}
	api.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	})

	root := http.NewServeMux()
	root.Handle("/api/", api)
	root.Handle("/", s.ui())
	var h http.Handler = root
	if s.Auth != nil {
		h = s.Auth(h)
	}
	if s.Tokens != nil {
		h = s.Tokens.Middleware(root, h)
	}
	return s.harden(h)
}

// root returns the read model, reloaded only after a store write. It holds
// everything: load gives a handler the part of its caller.
func (s *Server) root(ctx context.Context) (*access.Root, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.Store.Version()
	// During a scan the store changes every second or so: reload at most every
	// 2 s, so that a burst of requests (an SSE invalidation reaching every
	// browser) costs one load.
	if s.cached != nil && (s.cachedAt == v || time.Since(s.cachedTime) < 2*time.Second) {
		return s.cached, nil
	}
	ds, err := s.Store.Dataset(ctx)
	if err != nil {
		return nil, err
	}
	s.cached, s.cachedAt, s.cachedTime = access.NewRoot(ds), v, time.Now()
	s.viewsMu.Lock()
	s.views = nil // of the previous datasets
	s.viewsMu.Unlock()
	s.hintRegistries(ds)
	return s.cached, nil
}

// hintRegistries tells once about each place, not listed as ours, that images
// under the name of one of our GitHub owners come from.
func (s *Server) hintRegistries(ds *model.Dataset) {
	for _, c := range ds.Containers {
		prefix, ok := s.FirstParty.Unlisted(c.Image)
		if !ok || s.unlisted[prefix] {
			continue
		}
		if s.unlisted == nil {
			s.unlisted = map[string]bool{}
		}
		s.unlisted[prefix] = true
		s.Log.Warn("images named like ours come from a registry that is not listed, treated as third-party: "+
			"if it caches yours, add it to PAINDASH_PULL_THROUGH_PREFIXES, or to PAINDASH_FIRST_PARTY_REGISTRIES if you push there",
			"prefix", prefix, "image", c.Image)
	}
}

// envInfos lists the environments of a dataset with their clusters, and the
// configured ones where the access can have something to count: the others
// are not to know of.
func (s *Server) envInfos(ds *model.Dataset, a access.Access) []model.EnvInfo {
	clusters := map[string]map[string]bool{}
	for _, e := range s.envs(a) {
		clusters[e] = map[string]bool{}
	}
	for _, c := range ds.Containers {
		if clusters[c.Env] == nil {
			clusters[c.Env] = map[string]bool{}
		}
		clusters[c.Env][c.Cluster] = true
	}
	names := s.envs(a)
	var extra []string
	for e := range clusters {
		if !slices.Contains(names, e) {
			extra = append(extra, e)
		}
	}
	sort.Strings(extra)
	names = append(names, extra...)

	out := make([]model.EnvInfo, 0, len(names))
	for _, e := range names {
		cl := make([]string, 0, len(clusters[e]))
		for c := range clusters[e] {
			cl = append(cl, c)
		}
		sort.Strings(cl)
		out = append(out, model.EnvInfo{Name: e, Clusters: cl})
	}
	return out
}

func csv(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.load(w, r)
	if !ok {
		return
	}
	var m model.Meta
	a := callerOf(r).access
	m.Envs = s.envInfos(ds, a)
	m.Access = accessInfo(a)
	if u := auth.UserFrom(r.Context()); u != nil {
		who := *u
		who.CanEdit = a.Excepts() != "" // for something: each exception tells whether it is theirs
		m.User = &who
	}
	m.VulnDB.BuiltAt = stateTime(ds, store.StateVulnDBBuilt)
	m.VulnDB.CheckedAt = stateTime(ds, store.StateVulnDBChecked)
	m.Inventory.Source = s.Source
	// Read live: an inventory sync that changed nothing does not reload ds.
	if t, err := s.Store.StateTime(r.Context(), store.StateInventorySync); err == nil && !t.IsZero() {
		m.Inventory.LastSyncAt = &t
	}
	m.ExposureAvailable = ds.State[store.StateExposure] == "1"
	m.Demo = s.Demo
	m.GitOpsRepo = s.GitOpsRepo
	m.Promotion = s.promotion(a)
	m.AuthDisabled = s.AuthDisabled
	m.SignOut = s.SignOut
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	ds, env, sc, ok := s.scoped(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.envView(ds, env, sc).summary)
}

// What ?include= adds to a list of findings.
const (
	includeSuspect   = "suspect"
	includeExcepted  = "excepted"
	includeNotLinked = "not-linked" // model.Finding.Linked
)

// findingsFilter reads the filter of a list of findings, and whether it asks
// for the ones that are not linked too (findingsOf).
func findingsFilter(q url.Values) (flt view.Filter, notLinked bool) {
	include := csv(q.Get("include"))
	flt = view.Filter{
		KEV: q.Get("kev") == "1", Fixable: q.Get("fixable") == "1", Query: q.Get("q"),
		IncludeSuspect: slices.Contains(include, includeSuspect), IncludeExcepted: slices.Contains(include, includeExcepted),
	}
	for _, sev := range csv(q.Get("severity")) {
		flt.Severities = append(flt.Severities, model.ParseSeverity(sev))
	}
	return flt, slices.Contains(include, includeNotLinked)
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	ds, env, sc, ok := s.scoped(w, r)
	if !ok {
		return
	}
	flt, notLinked := findingsFilter(r.URL.Query())
	limit := intParam(r.URL.Query().Get("limit"), 500, 5000)

	items := []model.Finding{}
	total := 0
	for _, f := range s.findingsOf(ds, env, sc, notLinked) {
		if !flt.Match(f) {
			continue
		}
		total++
		if len(items) < limit {
			items = append(items, f)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) workloads(w http.ResponseWriter, r *http.Request) {
	ds, env, sc, ok := s.scoped(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": s.envView(ds, env, sc).workloads})
}

func (s *Server) workload(w http.ResponseWriter, r *http.Request) {
	if ds, env, ref, ok := s.runningWorkload(w, r); ok {
		writeJSON(w, http.StatusOK, s.workloadDetail(ds, env, ref))
	}
}

// runningWorkload finds the workload of the path and its env. ok is false once
// it has answered: 404 for one that does not run.
func (s *Server) runningWorkload(w http.ResponseWriter, r *http.Request) (ds *model.Dataset, env string, ref model.WorkloadRef, ok bool) {
	if ds, ok = s.load(w, r); !ok {
		return nil, "", ref, false
	}
	ref = model.WorkloadRef{
		Cluster: r.PathValue("cluster"), Namespace: r.PathValue("namespace"),
		Kind: r.PathValue("kind"), Name: r.PathValue("name"),
	}
	for _, c := range ds.Containers {
		if c.WorkloadRef == ref {
			return ds, c.Env, ref, true
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "workload not running"})
	return nil, "", ref, false
}

// workloadDetail is scoped to the workload: package versions and locations are
// its own, not merged with the other workloads of the env.
func (s *Server) workloadDetail(ds *model.Dataset, env string, ref model.WorkloadRef) model.WorkloadDetail {
	ev := s.envView(ds, env, scope{wl: []string{ref.Namespace + "/" + ref.Name}})
	return view.Detail(ds, ref, ev.findings, ev.workloads, s.FirstParty)
}

// images lists the failed (default) or pending images of an env, so that a
// failure can be traced to its image, cause and workloads.
func (s *Server) images(w http.ResponseWriter, r *http.Request) {
	ds, env, sc, ok := s.scoped(w, r)
	if !ok {
		return
	}
	statuses := []string{"failed"}
	if r.URL.Query().Get("status") == "pending" {
		statuses = []string{"pending", "scanning"}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": view.Images(sc.apply(ds), env, statuses)})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	_, env, _, ok := s.scoped(w, r)
	if !ok {
		return
	}
	limit, a := intParam(r.URL.Query().Get("limit"), 50, 500), callerOf(r).access
	// The last ones that the caller may read: further back than it asks for, when
	// some are not for it, as far as maxEventsRead.
	batch := limit
	if !a.Everything(access.Reader) {
		batch = eventsBatch
	}
	evs := []model.LiveEvent{}
	var before int64
	for read := 0; len(evs) < limit && read < maxEventsRead; {
		all, err := s.Store.EventsBefore(r.Context(), env, before, batch)
		if err != nil {
			s.fail(w, err)
			return
		}
		for i := range all {
			if len(evs) < limit && readsEvent(a, &all[i]) {
				evs = append(evs, all[i])
			}
		}
		if read += len(all); len(all) < batch || batch == limit {
			break // no older one, or all of them are for the caller
		}
		before = all[len(all)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": evs})
}

// stream pushes live events and invalidations as Server-Sent Events. SSE goes
// through reverse proxies (Traefik, Pomerium...) as a plain long-lived HTTP
// response; the ping keeps idle timeouts at bay.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	_, env, _, ok := s.scoped(w, r)
	if !ok {
		return
	}
	if u := auth.UserFrom(r.Context()); u != nil {
		release, ok := s.streams.Try(u.Subject)
		if !ok {
			w.Header().Set("Retry-After", "30")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many live streams open: close some tabs"})
			return
		}
		defer release()
	}
	// harden gave the whole response one write deadline: here, each write gets
	// its own.
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, err := fmt.Fprint(w, "retry: 3000\n\n"); err != nil || rc.Flush() != nil {
		return
	}

	msgs, unsubscribe := s.Hub.Subscribe(env)
	defer unsubscribe()
	ping := time.NewTicker(cmp.Or(s.pingEvery, 15*time.Second))
	defer ping.Stop()
	closing := s.closingCh()
	for {
		var err error
		select {
		case <-r.Context().Done():
			return
		case <-closing:
			return
		case m := <-msgs:
			// By what the caller may read now: a policy can change while it listens.
			a := s.accessOf(r)
			if !a.ReachesEnv(env, access.Summary) {
				return // nothing of this environment is theirs anymore
			}
			if m.Event != nil && !readsEvent(a, m.Event) {
				continue
			}
			_ = rc.SetWriteDeadline(s.writeDeadline())
			if m.Event != nil {
				err = writeSSE(w, "live", m.Event)
			} else {
				err = writeSSE(w, "invalidate", map[string]any{"scopes": m.Invalidate})
			}
		case <-ping.C:
			if !auth.StillSignedIn(r.Context()) {
				return // the browser reconnects, and gets a 401
			}
			_ = rc.SetWriteDeadline(s.writeDeadline())
			_, err = fmt.Fprint(w, ": ping\n\n")
		}
		if err != nil || rc.Flush() != nil {
			return
		}
	}
}

// maxStreams is how many live streams a user has at once: one for each tab.
const maxStreams = 50

// maxEventsRead bounds the events looked at, eventsBatch at a time, for a
// caller who reads a part of an environment: its last ones can be far behind
// those of the others. Past it, the list ends: said in SECURITY.md.
const (
	maxEventsRead = 20000
	eventsBatch   = 1000
)

func writeSSE(w http.ResponseWriter, event string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
	return err
}

// ui serves the built React app, falling back to index.html for client routes.
func (s *Server) ui() http.Handler {
	if s.UI == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "UI not built into this binary: run `make web`, then rebuild.", http.StatusNotFound)
		})
	}
	files := http.FileServerFS(s.UI)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p != "" {
			if _, err := fs.Stat(s.UI, p); err != nil {
				r = r.Clone(r.Context())
				r.URL.Path, p = "/", ""
			}
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, context.Canceled) {
		return // the browser went away (navigation, closed tab): nothing to answer
	}
	s.Log.Error("api", "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func intParam(s string, def, max int) int {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return def
	}
	return min(n, max)
}

func stateTime(ds *model.Dataset, key string) *time.Time {
	t, err := time.Parse(time.RFC3339, ds.State[key])
	if err != nil {
		return nil
	}
	return &t
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

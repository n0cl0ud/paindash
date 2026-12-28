package api

import (
	"context"
	"net/http"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/model"
)

// route is a path of the API with what it takes to be served: every one is
// declared here, and nowhere else.
type route struct {
	pattern string
	// level is the role that the caller needs on something that runs. None:
	// whoever gets in.
	level access.Level
	// grant, when set, is what the caller needs on the instance.
	grant string
	// public: for a caller who has not signed in, and proves otherwise who it
	// is. Nothing is read from the dataset there.
	public bool
	handle func(*Server, http.ResponseWriter, *http.Request)
}

func (s *Server) routes() []route {
	const workload = "/{cluster}/{namespace}/{kind}/{name}"
	routes := []route{
		{pattern: "GET /api/meta", level: access.None, handle: (*Server).meta},
		{pattern: "GET /api/summary", level: access.Summary, handle: (*Server).summary},
		{pattern: "GET /api/history", level: access.Summary, handle: (*Server).history},
		{pattern: "GET /api/stream", level: access.Summary, handle: (*Server).stream},
		{pattern: "GET /api/findings", level: access.Reader, handle: (*Server).findings},
		{pattern: "GET /api/workloads", level: access.Reader, handle: (*Server).workloads},
		{pattern: "GET /api/workloads" + workload, level: access.Reader, handle: (*Server).workload},
		{pattern: "GET /api/workloads" + workload + "/prompt", level: access.Reader, handle: (*Server).workloadPrompt},
		{pattern: "GET /api/images", level: access.Reader, handle: (*Server).images},
		{pattern: "GET /api/prompt", level: access.Reader, handle: (*Server).vulnPrompt},
		{pattern: "GET /api/events", level: access.Reader, handle: (*Server).events},
		{pattern: "GET /api/exceptions", level: access.Reader, handle: (*Server).exceptions},
		{pattern: "GET /api/exceptions/openvex", level: access.Reader, handle: (*Server).openVEX},
		{pattern: "POST /api/exceptions", level: access.Editor, handle: (*Server).addException},
		{pattern: "POST /api/exceptions/{id}/revoke", level: access.Editor, handle: (*Server).revokeException},

		{pattern: "GET /api/v1/meta", level: access.None, handle: (*Server).v1Meta},
		{pattern: "GET /api/v1/summary", level: access.Summary, handle: (*Server).v1Summary},
		{pattern: "GET /api/v1/findings", level: access.Reader, handle: (*Server).v1Findings},
		{pattern: "GET /api/v1/workloads" + workload, level: access.Reader, handle: (*Server).v1Workload},
		{pattern: "GET /api/v1/fix-tasks", level: access.Reader, handle: (*Server).v1Tasks},
		{pattern: "GET /api/v1/fix-tasks/{id}", level: access.Reader, handle: (*Server).v1TaskByID},
		{pattern: "POST /api/v1/fix-tasks/{id}/claim", level: access.Fixer, handle: (*Server).claimTask},
		{pattern: "POST /api/v1/fix-tasks/{id}/release", level: access.Fixer, handle: (*Server).releaseTask},
		{pattern: "GET /api/v1/packages", level: access.Reader, handle: (*Server).v1Packages},
		{pattern: "GET /api/v1/repos/{owner}/{name}", level: access.Reader, handle: (*Server).v1Repo},
	}
	// The API tokens of the signed-in user. Without authentication there is
	// nobody to make one for, and no need for it.
	if s.Tokens != nil {
		routes = append(routes,
			route{pattern: "GET /api/tokens", level: access.None, handle: (*Server).listTokens},
			route{pattern: "POST /api/tokens", level: access.None, grant: access.TokensCreate, handle: (*Server).addToken},
			route{pattern: "POST /api/tokens/authorize", level: access.None, grant: access.TokensCreate, handle: (*Server).authorizeToken},
			route{pattern: "POST /api/tokens/{id}/revoke", level: access.None, handle: (*Server).revokeToken},
			route{pattern: "POST " + auth.ExchangePath, public: true, handle: (*Server).exchangeToken},
		)
	}
	return routes
}

// caller is who a request is served for: its access, and the level of the
// route that it reached.
type caller struct {
	access access.Access
	level  access.Level
}

type callerKey struct{}

// guard serves a route to who may reach it. What it takes on a given workload
// or exception is for its handler to check: here, somebody who has that role
// nowhere is told so, whatever they ask about.
func (s *Server) guard(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rt.public {
			rt.handle(s, w, r)
			return
		}
		a := s.accessOf(r)
		u := auth.UserFrom(r.Context())
		switch {
		case s.Auth != nil && u == nil:
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no identity"})
		case u != nil && u.Token && (rt.level >= access.Editor || rt.grant != ""):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "an API token only reads"})
		case !a.Enters():
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "no access: nothing is granted to your groups"})
		case a.Max() < rt.level:
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "not allowed: it takes the role " + rt.level.String() + ", and yours is " + a.Max().String()})
		case rt.grant != "" && !a.Grants(rt.grant):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "not allowed: it takes the grant " + rt.grant})
		default:
			rt.handle(s, w, r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{a, rt.level})))
		}
	}
}

// accessOf is what the caller of a request may read and do: everything
// without authentication, else what the policy gives to its groups, less what
// its API token leaves out.
func (s *Server) accessOf(r *http.Request) access.Access {
	if s.Auth == nil {
		return access.Open()
	}
	u := auth.UserFrom(r.Context())
	if u == nil {
		return access.Access{}
	}
	var token *access.Restriction
	if u.Token {
		// A role that is none anymore leaves it nothing.
		level, _ := access.ParseLevel(u.TokenRole)
		token = &access.Restriction{Level: min(level, access.Fixer), Selector: access.SelectorOf(u.TokenScope)}
	}
	return s.policy().For(u.Groups, token)
}

// policy is the access policy in force: the one of the authentication, which
// lets in the same people. An authentication without it grants nothing.
func (s *Server) policy() *access.Policy {
	if s.Policy != nil {
		return s.Policy()
	}
	return access.Nobody()
}

// envs are the configured environments that an access can know of: the ones
// where it can have something to count, in their order.
func (s *Server) envs(a access.Access) []string {
	envs := make([]string, 0, len(s.Envs))
	for _, e := range s.Envs {
		if a.ReachesEnv(e, access.Summary) {
			envs = append(envs, e)
		}
	}
	return envs
}

// promotion is the chain of the environments that an access can know of.
func (s *Server) promotion(a access.Access) []string {
	chain := []string{}
	for _, e := range s.Promotion {
		if a.ReachesEnv(e, access.Summary) {
			chain = append(chain, e)
		}
	}
	return chain
}

// accessInfo tells a caller what its access is, in the words of a policy: a
// partial view must say that it is one.
func accessInfo(a access.Access) model.AccessInfo {
	return model.AccessInfo{Role: a.Max().String(), Restricted: a.Restricted(), Tokens: a.Grants(access.TokensCreate), TokensAdmin: a.Grants(access.TokensAdmin), Exceptions: a.Excepts()}
}

// readsEvent tells whether an access may read an event: by what the event is
// about, never by its text. The events of an environment as a whole, with its
// totals, are for who reads all of it.
func readsEvent(a access.Access, ev *model.LiveEvent) bool {
	switch {
	case a.Everything(access.Reader):
		return true
	case ev.Scope != nil: // of an exception
		return (ev.Env == model.AllEnvs || a.ReachesEnv(ev.Env, access.Reader)) && a.Sees(model.Exception{Namespace: ev.Scope.Namespace, Workload: ev.Scope.Workload})
	case ev.Env == model.AllEnvs:
		return false
	case ev.Workload != nil:
		return a.Level(ev.Env, ev.Workload.Cluster, ev.Workload.Namespace, ev.Workload.Name) >= access.Reader
	}
	return a.WholeEnv(ev.Env, access.Reader)
}

// callerOf returns the caller that guard found for a request: nobody for a
// request that did not come through it.
func callerOf(r *http.Request) caller {
	c, _ := r.Context().Value(callerKey{}).(caller)
	return c
}

// load returns the dataset of the caller of a request: what it may count for a
// route that takes the numbers, what it may read for the others. Nothing else
// of what runs reaches a handler. ok is false once it has answered an error.
func (s *Server) load(w http.ResponseWriter, r *http.Request) (*model.Dataset, bool) {
	level := access.Reader
	if callerOf(r).level <= access.Summary {
		level = access.Summary
	}
	return s.loadAs(w, r, level)
}

// everything returns the whole dataset, for the few things that are told from
// all that runs whoever asks. Its callers are listed in a test: a handler
// answers from load.
func (s *Server) everything(ctx context.Context) (*model.Dataset, error) {
	root, err := s.root(ctx)
	if err != nil {
		return nil, err
	}
	return root.Unrestricted(), nil
}

func (s *Server) loadAs(w http.ResponseWriter, r *http.Request, level access.Level) (*model.Dataset, bool) {
	root, err := s.root(r.Context())
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	return root.For(callerOf(r).access, level), true
}

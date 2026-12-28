package api

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/fix"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
)

// v1Claim tells who works on a task. It hides nothing: the vulnerabilities
// stay in every list until the images change.
type v1Claim struct {
	State       string    `json:"state"` // claimed, or pr_open
	By          string    `json:"by"`
	Via         string    `json:"via"` // name of the API token, "" from the UI
	At          time.Time `json:"at"`
	ExpiresAt   time.Time `json:"expiresAt"`
	PullRequest string    `json:"pullRequest"`
}

func toV1Claim(c model.FixClaim) *v1Claim {
	out := &v1Claim{State: "claimed", By: c.By, Via: c.Via, At: c.At, ExpiresAt: c.ExpiresAt, PullRequest: c.PullRequest}
	if c.PullRequest != "" {
		out.State = "pr_open"
	}
	return out
}

func claimKey(t fix.Task) model.FixClaim {
	return model.FixClaim{Env: t.Env, Kind: t.Kind, Repo: t.Repo, Image: t.Image, Places: t.Places()}
}

// claimOf finds the claim of a task among the current ones: for the same pull
// request, whatever its scope, and while one of its images still runs.
func claimOf(claims []model.FixClaim, t fix.Task) *v1Claim {
	for _, c := range claims {
		if c.Concerns(claimKey(t)) {
			return toV1Claim(c)
		}
	}
	return nil
}

var pullRequest = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9-]+/[A-Za-z0-9._-]+)/pull/[0-9]{1,9}$`)

// claimant is who claims a task: a user, or a token that its owner allowed to.
func (s *Server) claimant(w http.ResponseWriter, r *http.Request) (u model.User, ok bool) {
	if !sameSiteJSON(w, r) {
		return u, false
	}
	if s.Auth == nil {
		return model.User{Email: "anonymous", CanEdit: true}, true
	}
	switch user := auth.UserFrom(r.Context()); {
	case user == nil || user.Email == "":
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no identity"})
	case user.Token && user.TokenRole != access.Fixer.String():
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "this API token may not claim fix tasks: its owner did not allow it"})
	default:
		return *user, true
	}
	return u, false
}

// claimTask reserves a task, extends a claim, or adds its pull request.
func (s *Server) claimTask(w http.ResponseWriter, r *http.Request) {
	u, ok := s.claimant(w, r)
	if !ok {
		return
	}
	var in struct {
		PullRequest string `json:"pullRequest"`
	}
	if !decodeInput(w, r, &in) {
		return
	}
	t, ok := s.taskByID(w, r)
	if !ok {
		return
	}
	if !mayOn(callerOf(r).access, t, access.Fixer) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not allowed: claiming this task takes the role fixer on each of its workloads"})
		return
	}
	if in.PullRequest != "" {
		if t.Repo == "" {
			badRequest(w, errors.New("pullRequest: paindash does not know the repository of this task (PAINDASH_GITOPS_REPO)"))
			return
		}
		if m := pullRequest.FindStringSubmatch(in.PullRequest); m == nil || !strings.EqualFold(m[1], t.Repo) {
			badRequest(w, fmt.Errorf("pullRequest: want https://github.com/%s/pull/<number>", t.Repo))
			return
		}
	}
	c := claimKey(t)
	c.By, c.Subject, c.Via, c.PullRequest = u.Email, u.Subject, u.TokenName, in.PullRequest
	got, mine, err := s.Store.ClaimFix(r.Context(), c)
	switch {
	case errors.Is(err, store.ErrTooManyClaims):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
	case err != nil:
		s.fail(w, err)
	case !mine:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "already claimed by somebody else", "claim": toV1Claim(got)})
	default:
		s.Log.Info("fix task claimed", "user", u.Email, "token", u.TokenName, "task", t.ID, "pull_request", got.PullRequest)
		s.Hub.Invalidate(t.Env)
		writeJSON(w, http.StatusOK, map[string]any{"claim": toV1Claim(got)})
	}
}

// releaseTask ends a claim: one's own, or anybody's for an editor.
func (s *Server) releaseTask(w http.ResponseWriter, r *http.Request) {
	u, ok := s.claimant(w, r)
	if !ok {
		return
	}
	t, ok := s.taskByID(w, r)
	if !ok {
		return
	}
	c := claimKey(t)
	if !mayOn(callerOf(r).access, t, access.Editor) {
		c.By, c.Subject = u.Email, u.Subject
	}
	released, err := s.Store.ReleaseFix(r.Context(), c)
	switch {
	case err != nil:
		s.fail(w, err)
	case !released:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no claim of yours on this task"})
	default:
		s.Log.Info("fix task released", "user", u.Email, "token", u.TokenName, "task", t.ID)
		s.Hub.Invalidate(t.Env)
		writeJSON(w, http.StatusOK, map[string]any{"id": t.ID})
	}
}

// mayOn tells whether an access has a level on every workload of a task.
func mayOn(a access.Access, t fix.Task, level access.Level) bool {
	for _, c := range t.Changes {
		if a.Level(t.Env, c.Workload.Cluster, c.Workload.Namespace, c.Workload.Name) < level {
			return false
		}
	}
	return true
}

// taskByID finds a task among the current ones, and answers when there is none.
func (s *Server) taskByID(w http.ResponseWriter, r *http.Request) (fix.Task, bool) {
	ds, ok := s.load(w, r)
	if !ok {
		return fix.Task{}, false
	}
	for _, e := range s.envInfos(ds, callerOf(r).access) {
		for _, scope := range []fix.Scope{fix.Todo, fix.Fixable} {
			for _, t := range s.tasks(ds, e.Name, scope) {
				if t.ID == r.PathValue("id") {
					return t, true
				}
			}
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such task: its images changed, or it has nothing left to fix"})
	return fix.Task{}, false
}

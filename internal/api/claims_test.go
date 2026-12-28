package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store/storetest"
)

func TestClaims(t *testing.T) {
	s := demoServer(t)
	s.Store, s.fixClaims = storetest.Open(t), nil
	s.cachedAt = s.Store.Version()
	who := model.User{}
	s.Policy = func() *access.Policy { return access.FromGroups(nil, []string{"sec"}) } // who edits: by their groups
	s.Auth = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), &who)))
		})
	}
	h := s.Handler()
	type claim struct{ State, By, Via, PullRequest string }
	type answer struct {
		Error, Image string
		Claim        *claim
	}
	post := func(u model.User, path, body string) (int, answer) {
		t.Helper()
		who = u
		req := httptest.NewRequest(http.MethodPost, "/api/v1/fix-tasks/"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var a answer
		if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		return rec.Code, a
	}
	var image string // of the task claimed
	listed := func(query string) *claim {
		t.Helper()
		who = model.User{Email: "reader", Subject: "s|reader"}
		code, body := get(h, "/api/v1/fix-tasks?"+query)
		var a struct{ Items []answer }
		if err := json.Unmarshal([]byte(body), &a); err != nil || code != http.StatusOK || len(a.Items) == 0 {
			t.Fatalf("%d %s", code, body)
		}
		for _, x := range a.Items {
			if x.Image == image {
				return x.Claim
			}
		}
		t.Fatalf("%s is not in %s", image, query)
		return nil
	}
	who = model.User{Email: "reader", Subject: "s|reader"}
	const urgent = "env=prod&kind=bump&urgent=1"
	task := v1List(t, h, urgent)[0]
	image = task.Image
	alice := model.User{Email: "alice", Subject: "s|alice", Token: true, TokenName: "agent on laptop", TokenRole: "fixer", Claims: true}
	bob, carol := model.User{Email: "bob", Subject: "s|bob"}, model.User{Email: "carol", Subject: "s|carol", Groups: []string{"sec"}, CanEdit: true}

	if c := listed(urgent); c != nil {
		t.Errorf("claimed at first: %+v", c)
	}
	if code, a := post(alice, task.ID+"/claim", "{}"); code != http.StatusOK || *a.Claim != (claim{"claimed", "alice", "agent on laptop", ""}) {
		t.Errorf("%d %+v", code, a)
	}
	if c := listed(urgent); c == nil || c.By != "alice" {
		t.Errorf("listed: %+v", c)
	}
	// The same pull request, seen with every vulnerability that has a fix.
	if c := listed(urgent + "&scope=fixable"); c == nil || c.By != "alice" {
		t.Errorf("in the other scope: %+v", c)
	}
	// Somebody else, and another agent of the same user, have to pick another one.
	for _, u := range []model.User{bob, carol, {Email: "alice", Subject: "s|alice", Token: true, TokenName: "agent on desktop", TokenRole: "fixer", Claims: true}} {
		if code, a := post(u, task.ID+"/claim", "{}"); code != http.StatusConflict || a.Claim == nil || a.Claim.By != "alice" || a.Error == "" {
			t.Errorf("%s: %d %+v", u.Email, code, a)
		}
	}
	for _, bad := range []string{"https://evil.example/acme/gitops/pull/1", "https://github.com/acme/other/pull/1", "javascript:alert(1)//github.com/acme/gitops/pull/1",
		"http://github.com/acme/gitops/pull/1", "https://github.com/acme/gitops/pull/1#x", "https://github.com/acme/gitops/pull/1\n", "https://github.com/acme/gitops/issues/1"} {
		body, _ := json.Marshal(map[string]string{"pullRequest": bad})
		if code, _ := post(alice, task.ID+"/claim", string(body)); code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, code)
		}
	}
	const pr = "https://github.com/acme/GitOps/pull/12"
	if code, a := post(alice, task.ID+"/claim", `{"pullRequest": "`+pr+`"}`); code != http.StatusOK || a.Claim.State != "pr_open" || a.Claim.PullRequest != pr {
		t.Errorf("%d %+v", code, a)
	}
	if _, a := post(alice, task.ID+"/claim", "{}"); a.Claim.PullRequest != pr {
		t.Errorf("a renewal forgets the pull request: %+v", a.Claim)
	}

	// Released by its owner, or by an editor.
	if code, _ := post(bob, task.ID+"/release", "{}"); code != http.StatusNotFound {
		t.Errorf("bob releases the claim of alice: %d", code)
	}
	// Nor by somebody else that the provider gives the same name to.
	if code, _ := post(model.User{Email: "alice", Subject: "s|other"}, task.ID+"/release", "{}"); code != http.StatusNotFound {
		t.Errorf("another alice releases the claim: %d", code)
	}
	if code, _ := post(carol, task.ID+"/release", "{}"); code != http.StatusOK {
		t.Errorf("an editor: %d", code)
	}
	if c := listed(urgent); c != nil {
		t.Errorf("released: %+v", c)
	}
	if code, _ := post(bob, task.ID+"/claim", "{}"); code != http.StatusOK {
		t.Errorf("free again: %d", code)
	}
	if code, _ := post(bob, task.ID+"/release", "{}"); code != http.StatusOK {
		t.Errorf("bob releases his: %d", code)
	}

	for name, tc := range map[string]struct {
		u          model.User
		path, body string
		want       int
	}{
		"a token that only reads": {model.User{Email: "alice", Subject: "s|alice", Token: true, TokenRole: "reader"}, task.ID + "/claim", "{}", http.StatusForbidden},
		"a token of no role":      {model.User{Email: "alice", Subject: "s|alice", Token: true, Claims: true}, task.ID + "/claim", "{}", http.StatusForbidden},
		"nobody":                  {model.User{}, task.ID + "/claim", "{}", http.StatusUnauthorized},
		"no such task":            {alice, "fx_0000000000000000/claim", "{}", http.StatusNotFound},
		"unknown field":           {alice, task.ID + "/claim", `{"force": true}`, http.StatusBadRequest},
	} {
		if code, a := post(tc.u, tc.path, tc.body); code != tc.want || a.Error == "" {
			t.Errorf("%s: %d %+v", name, code, a)
		}
	}
	// Without a repository to compare it with, any pull request could be shown.
	s.GitOpsRepo, s.views = "", nil
	who = alice // whoever asked last, in the order of a map, is not who lists
	for _, x := range v1List(t, h, urgent) {
		if x.Repo != "" {
			t.Fatalf("%+v", x)
		}
		if code, _ := post(alice, x.ID+"/claim", `{"pullRequest": "`+pr+`"}`); code != http.StatusBadRequest {
			t.Errorf("a pull request on an unknown repository: %d", code)
		}
	}
	// A page of another site cannot claim for its visitor.
	who = carol
	req := httptest.NewRequest(http.MethodPost, "/api/v1/fix-tasks/"+task.ID+"/claim", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	if h.ServeHTTP(rec, req); rec.Code != http.StatusForbidden {
		t.Errorf("not JSON: %d", rec.Code)
	}
}

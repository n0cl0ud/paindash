package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store/storetest"
)

func TestExceptionInput(t *testing.T) {
	now := time.Now()
	valid := func() exceptionInput {
		return exceptionInput{VulnID: "CVE-2099-0001", Package: "openssl", Justification: "component_not_present",
			Statement: "Not shipped in the image.", ExpiresAt: now.Add(24 * time.Hour)}
	}
	for name, tc := range map[string]struct {
		change func(*exceptionInput)
		err    string // "" when accepted
	}{
		"plain":              {func(*exceptionInput) {}, ""},
		"spaces around":      {func(in *exceptionInput) { in.VulnID, in.Namespace, in.Workload = " CVE-2099-0001\n", " shop ", "api\t" }, ""},
		"lines":              {func(in *exceptionInput) { in.Statement = "Not shipped.\nSee the Dockerfile." }, ""},
		"red hat advisory":   {func(in *exceptionInput) { in.VulnID = "RHSA-2099:0001" }, ""},
		"go module":          {func(in *exceptionInput) { in.Package = "github.com/acme/lib/v2" }, ""},
		"no id":              {func(in *exceptionInput) { in.VulnID = "  " }, "required"},
		"id with a space":    {func(in *exceptionInput) { in.VulnID = "CVE-2099-0001 or 2" }, "not a vulnerability ID"},
		"markup as an id":    {func(in *exceptionInput) { in.VulnID = "<b>CVE</b>" }, "not a vulnerability ID"},
		"long id":            {func(in *exceptionInput) { in.VulnID = strings.Repeat("A", 101) }, "not a vulnerability ID"},
		"long package":       {func(in *exceptionInput) { in.Package = strings.Repeat("a", 301) }, "package is longer"},
		"long namespace":     {func(in *exceptionInput) { in.Namespace = strings.Repeat("a", 64) }, "namespace is longer"},
		"long workload":      {func(in *exceptionInput) { in.Namespace, in.Workload = "shop", strings.Repeat("a", 254) }, "workload is longer"},
		"long statement":     {func(in *exceptionInput) { in.Statement = strings.Repeat("a", 4001) }, "statement is longer"},
		"line in a package":  {func(in *exceptionInput) { in.Package = "open\nssl" }, "control characters"},
		"escape in a name":   {func(in *exceptionInput) { in.Namespace = "sh\x1bop" }, "control characters"},
		"zero in a text":     {func(in *exceptionInput) { in.Statement = "Not shipped\x00 here" }, "control characters"},
		"workload alone":     {func(in *exceptionInput) { in.Workload = "api" }, "needs its namespace"},
		"blank namespace":    {func(in *exceptionInput) { in.Namespace, in.Workload = " ", "api" }, "needs its namespace"},
		"container":          {func(in *exceptionInput) { in.Namespace, in.Workload, in.Container = "shop", "api", "proxy" }, ""},
		"container alone":    {func(in *exceptionInput) { in.Namespace, in.Container = "shop", "proxy" }, "needs its workload"},
		"up to a version":    {func(in *exceptionInput) { in.MaxVersion = " 1:3.0.11-1~deb12u2 " }, ""},
		"not a version":      {func(in *exceptionInput) { in.MaxVersion = "latest" }, "not a version"},
		"no justification":   {func(in *exceptionInput) { in.Justification = "" }, "justification"},
		"padded statement":   {func(in *exceptionInput) { in.Statement = "nope          " }, "10 characters"},
		"already expired":    {func(in *exceptionInput) { in.ExpiresAt = now }, "future"},
		"more than 180 days": {func(in *exceptionInput) { in.ExpiresAt = now.Add(181 * 24 * time.Hour) }, "180 days"},
	} {
		in := valid()
		tc.change(&in)
		in.trim()
		err := in.validate(now)
		if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: %v, want %q", name, err, tc.err)
		}
	}
}

// A name alone identifies nobody: it could be somebody else's.
func TestIdentityNeedsASubject(t *testing.T) {
	s := testServer(testDataset())
	for _, u := range []model.User{{Email: "alice"}, {Subject: "idp|1"}} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		rec := httptest.NewRecorder()
		if _, ok := s.identity(rec, r.WithContext(auth.WithUser(r.Context(), &u))); ok || rec.Code != http.StatusUnauthorized {
			t.Errorf("%+v: %v %d", u, ok, rec.Code)
		}
	}
}

// Authentication that lets a request through without naming anyone signs no
// exception as "anonymous": that is for PAINDASH_AUTH=disabled.
func TestExceptionWithoutIdentity(t *testing.T) {
	s := testServer(testDataset())
	s.Auth = func(next http.Handler) http.Handler { return next }
	req := httptest.NewRequest(http.MethodPost, "/api/exceptions", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}

// Who may record an exception, from the sign-in to the database.
func TestExceptionsEndToEnd(t *testing.T) {
	st := storetest.Open(t)
	users := filepath.Join(t.TempDir(), "users")
	var accounts strings.Builder
	for _, u := range []string{"alice:sec", "bob:dev"} {
		name, group, _ := strings.Cut(u, ":")
		h, err := bcrypt.GenerateFromPassword([]byte(name+" passphrase"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&accounts, "%s:%s:%s\n", name, h, group)
	}
	if err := os.WriteFile(users, []byte(accounts.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	log := testServer(nil).Log
	srv := &Server{Store: st, Hub: live.NewHub(), Envs: []string{"prod"}, Log: log}
	ts := httptest.NewUnstartedServer(nil)
	ts.Start()
	defer ts.Close()
	sessions, err := auth.NewLocal(users, auth.SessionConfig{Key: make([]byte, 32), PublicURL: ts.URL, Policy: auth.Policy{Editors: []string{"sec"}}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	srv.Auth, srv.Policy = sessions.Middleware, auth.Policy{Editors: []string{"sec"}}.Policy
	ts.Config.Handler = srv.Handler()

	client := func(name string) *http.Client {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		if name != "" {
			res, err := c.PostForm(ts.URL+"/auth/login", url.Values{"email": {name}, "password": {name + " passphrase"}, "rd": {"/api/exceptions"}})
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("%s signs in: %v %v", name, res, err)
			}
			res.Body.Close()
		}
		return c
	}
	post := func(c *http.Client, path, body string, hdr map[string]string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	input := func(vuln string) string {
		b, _ := json.Marshal(exceptionInput{VulnID: vuln, Package: "openssl", Namespace: " shop ", Justification: "component_not_present",
			Statement: "Not shipped in the image.", ExpiresAt: time.Now().Add(time.Hour)})
		return string(b)
	}

	alice, bob := client("alice"), client("bob")
	for name, tc := range map[string]struct {
		c    *http.Client
		body string
		hdr  map[string]string
		want int
	}{
		"anonymous":       {client(""), input("CVE-2099-0001"), nil, http.StatusUnauthorized},
		"reader":          {bob, input("CVE-2099-0001"), nil, http.StatusForbidden},
		"another site":    {alice, input("CVE-2099-0001"), map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		"same site":       {alice, input("CVE-2099-0001"), map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		"a form":          {alice, input("CVE-2099-0001"), map[string]string{"Content-Type": "text/plain"}, http.StatusForbidden},
		"unknown field":   {alice, `{"vulnId":"CVE-2099-0001","author":"boss"}`, nil, http.StatusBadRequest},
		"invalid":         {alice, input("<b>"), nil, http.StatusBadRequest},
		"too long a body": {alice, `{"statement":"` + strings.Repeat("a", 17<<10) + `"}`, nil, http.StatusBadRequest},
	} {
		if code, body := post(tc.c, "/api/exceptions", tc.body, tc.hdr); code != tc.want || !strings.Contains(body, `"error"`) {
			t.Errorf("%s: %d %s, want %d", name, code, body, tc.want)
		}
	}
	if items, err := st.Exceptions(t.Context()); err != nil || len(items) != 0 {
		t.Fatalf("recorded by a refused request: %+v %v", items, err)
	}

	code, body := post(alice, "/api/exceptions", input("CVE-2099-0001"), map[string]string{"Sec-Fetch-Site": "same-origin"})
	var e model.Exception
	if err := json.Unmarshal([]byte(body), &e); code != http.StatusCreated || err != nil || e.Author != "alice" || e.Namespace != "shop" || e.State != "expiring" {
		t.Fatalf("editor: %d %s", code, body)
	}
	revoke := fmt.Sprintf("/api/exceptions/%d/revoke", e.ID)
	if code, _ := post(bob, revoke, "", nil); code != http.StatusForbidden {
		t.Errorf("revoked by a reader: %d", code)
	}
	if code, body := post(alice, revoke, "", nil); code != http.StatusOK || !strings.Contains(body, `"revokedBy":"alice"`) {
		t.Errorf("revoked by an editor: %d %s", code, body)
	}
	if code, _ := post(alice, revoke, "", nil); code != http.StatusNotFound {
		t.Errorf("revoked twice: %d", code)
	}
}

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// site is a paindash that gives pd_secret for the code of an authorized sign-in.
func site(t *testing.T, challenge *string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/meta", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pd_secret" {
			answer(w, 401, map[string]string{"error": "sign-in required"})
			return
		}
		answer(w, 200, map[string]string{"user": "alice@example.com"})
	})
	mux.HandleFunc("POST /api/v1/token", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Code, Verifier string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		sum := sha256.Sum256([]byte(in.Verifier))
		if in.Code != "the code" || base64.RawURLEncoding.EncodeToString(sum[:]) != *challenge || r.Header.Get("Content-Type") != "application/json" {
			answer(w, 400, map[string]string{"error": "unknown, expired or already used code"})
			return
		}
		answer(w, 201, map[string]any{"token": "pd_secret", "expiresAt": time.Date(2099, 1, 2, 12, 0, 0, 0, time.UTC)})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func TestLogin(t *testing.T) {
	var challenge string
	ts := site(t, &challenge)
	path := configured(t, Config{})
	browser := func(code string) func(string) error {
		return func(page string) error {
			u, err := url.Parse(page)
			if err != nil || !strings.HasPrefix(page, ts.URL+"/tokens?") {
				t.Errorf("page %s: %v", page, err)
			}
			q := u.Query()
			challenge = q.Get("challenge")
			cb, err := url.Parse(q.Get("callback"))
			if err != nil || cb.Hostname() != "127.0.0.1" || cb.Path != "/callback" || !strings.HasPrefix(q.Get("name"), "paindash-agent") {
				t.Errorf("callback %s, name %s", cb, q.Get("name"))
			}
			visit := func(v url.Values) int {
				res, err := http.Get(cb.String() + "?" + v.Encode())
				if err != nil {
					t.Error(err)
					return 0
				}
				defer res.Body.Close()
				return res.StatusCode
			}
			// Another page that guesses the port is ignored, and the wait goes on.
			for _, forged := range []url.Values{{"code": {"evil"}}, {"code": {"evil"}, "state": {"guess"}}, {"state": {q.Get("state")}}} {
				if status := visit(forged); status != http.StatusBadRequest {
					t.Errorf("%v: %d", forged, status)
				}
			}
			if status := visit(url.Values{"code": {code}, "state": {q.Get("state")}}); status != http.StatusOK {
				t.Errorf("%d", status)
			}
			return errors.New("no browser") // said in the output anyway
		}
	}
	var out strings.Builder
	if err := Login(t.Context(), ts.URL+"/", &out, browser("the code")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "as alice@example.com until 2099-01-02: the token reads ") || strings.Contains(out.String(), "pd_") {
		t.Errorf("%s", out.String())
	}
	if c, err := loadConfig(); err != nil || c != (Config{ts.URL, "pd_secret"}) {
		t.Errorf("%+v %v", c, err)
	}

	// What fails leaves the previous sign-in alone.
	before, _ := os.ReadFile(path)
	if err := Login(t.Context(), ts.URL, &out, browser("another code")); err == nil || !strings.Contains(err.Error(), "already used code") {
		t.Errorf("%v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err := Login(ctx, ts.URL, &out, func(string) error { cancel(); return nil }); err == nil {
		t.Error("signed in without a code")
	}
	if err := Login(t.Context(), "http://paindash.example.com", &out, nil); err == nil {
		t.Error("over plain http")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("%s", after)
	}
}

// Behind a proxy that keeps /api/v1/ for itself, the code could not be exchanged:
// say so before bothering the user.
func TestLoginBehindClosedProxy(t *testing.T) {
	ts := httptest.NewServer(http.RedirectHandler("https://sso.example.com/", http.StatusFound))
	defer ts.Close()
	configured(t, Config{})
	err := Login(t.Context(), ts.URL, &strings.Builder{}, func(string) error { t.Error("opened a browser"); return nil })
	if err == nil || !strings.Contains(err.Error(), "must let /api/v1/ through") {
		t.Errorf("%v", err)
	}
}

// A paindash without authentication needs no token.
func TestLoginWithoutAuthentication(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { answer(w, 200, map[string]string{"user": ""}) }))
	defer ts.Close()
	configured(t, Config{})
	var out strings.Builder
	if err := Login(t.Context(), ts.URL, &out, func(string) error { t.Error("opened a browser"); return nil }); err != nil {
		t.Fatal(err)
	}
	if c, err := loadConfig(); err != nil || c != (Config{URL: ts.URL}) {
		t.Errorf("%+v %v", c, err)
	}
}

// What a token reads is said when it is made: a part of what runs is not all of it.
func TestMetaReads(t *testing.T) {
	for _, tc := range [][2]string{
		{`{"access": {"role": "reader", "restricted": false}}`, "all that runs"},
		{`{"access": {"role": "reader", "restricted": true}}`, "a part of what runs"},
		{`{"access": {"role": "fixer", "restricted": true}}`, "a part of what runs, and reserves fix tasks"},
		{`{"access": {"role": "fixer"}}`, "all that runs, and reserves fix tasks"},
		{`{"access": {"role": "summary", "restricted": false}}`, "the numbers of all that runs"},
		{`{"access": {"role": "summary", "restricted": true}}`, "the numbers of a part of what runs"},
		{`{}`, "all that runs"}, // a paindash of before says nothing of it
	} {
		var m meta
		if err := json.Unmarshal([]byte(tc[0]), &m); err != nil || m.reads() != tc[1] {
			t.Errorf("%s: %q, want %q (%v)", tc[0], m.reads(), tc[1], err)
		}
	}
}

package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/limit"
	"github.com/n0cl0ud/paindash/internal/model"
)

// A user has so many live streams at once, whatever the others have, and a
// closed one gives its place back.
func TestStreamsOfUser(t *testing.T) {
	s := testServer(testDataset())
	s.streams, s.searches = limit.NewEach[string](2), limit.NewEach[string](1)
	s.Policy = auth.Policy{}.Policy
	s.Auth = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			who := r.Header.Get("X-Who")
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), &model.User{Email: who, Subject: "test|" + who})))
		})
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	defer s.CloseStreams()
	at := ts.URL
	open := func(who string) *http.Response {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, at+"/api/stream?env=prod", nil)
		req.Header.Set("X-Who", who)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		return res
	}
	first := open("alice")
	if second := open("alice"); first.StatusCode != http.StatusOK || second.StatusCode != http.StatusOK {
		t.Fatalf("%d %d", first.StatusCode, second.StatusCode)
	}
	if res := open("alice"); res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
		t.Errorf("a third stream: %d", res.StatusCode)
	}
	if res := open("bob"); res.StatusCode != http.StatusOK {
		t.Errorf("the stream of another user: %d", res.StatusCode)
	}
	first.Body.Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if res := open("alice"); res.StatusCode == http.StatusOK {
			break
		} else if time.Now().After(end) {
			t.Fatalf("after one is closed: %d", res.StatusCode)
		}
	}

	// Without authentication, nobody is told from anybody.
	anyone := testServer(testDataset())
	anyone.streams, anyone.searches = limit.NewEach[string](2), limit.NewEach[string](1)
	nobody := httptest.NewServer(anyone.Handler())
	defer nobody.Close()
	defer anyone.CloseStreams()
	at = nobody.URL
	for range 3 {
		if res := open(""); res.StatusCode != http.StatusOK {
			t.Errorf("without authentication: %d", res.StatusCode)
		}
	}
}

// The live stream ends with the session that opened it, in every tab.
func TestStreamEndsWithSession(t *testing.T) {
	h, err := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	users := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(users, fmt.Appendf(nil, "alice:%s\n", h), 0o600); err != nil {
		t.Fatal(err)
	}
	s := testServer(testDataset())
	s.pingEvery = 20 * time.Millisecond
	ts := httptest.NewServer(nil)
	defer ts.Close()
	sessions, err := auth.NewLocal(users, auth.SessionConfig{Key: make([]byte, 32), PublicURL: ts.URL, Log: s.Log})
	if err != nil {
		t.Fatal(err)
	}
	s.Auth, s.Policy = sessions.Middleware, auth.Policy{}.Policy
	ts.Config.Handler = s.Handler()

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	res, err := c.PostForm(ts.URL+"/auth/login", url.Values{"email": {"alice"}, "password": {"correct horse battery"}, "rd": {"/api/summary"}})
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", res, err)
	}
	res.Body.Close()
	stream, err := c.Get(ts.URL + "/api/stream?env=prod")
	if err != nil || stream.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", stream, err)
	}
	defer stream.Body.Close()
	ended := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, stream.Body)
		ended <- err
	}()
	select {
	case err := <-ended:
		t.Fatalf("ended before the sign-out: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	out, err := c.PostForm(ts.URL+"/auth/logout", url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	out.Body.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("still open after the sign-out")
	}
}

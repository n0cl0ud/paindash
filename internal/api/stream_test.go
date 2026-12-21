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
)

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

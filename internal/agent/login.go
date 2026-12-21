package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// loginTimeout leaves the time to go through an identity provider.
const loginTimeout = 5 * time.Minute

type meta struct {
	Envs []struct {
		Name     text   `json:"name"`
		Clusters []text `json:"clusters"`
	} `json:"envs"`
	Promotion  []text `json:"promotion"`
	GitOpsRepo text   `json:"gitopsRepo"`
	VulnDB     struct {
		BuiltAt text `json:"builtAt"`
	} `json:"vulnDb"`
	Inventory struct {
		LastSyncAt text `json:"lastSyncAt"`
	} `json:"inventory"`
	User text `json:"user"`
	// What the token reads. Restricted: a part of what runs only, and every
	// number or list is the one of that part.
	Access struct {
		Role       text `json:"role"`
		Restricted bool `json:"restricted"`
	} `json:"access"`
}

// reads tells what a token reads, in a few words.
func (m meta) reads() string {
	what := map[bool]string{false: "all that runs", true: "a part of what runs"}[m.Access.Restricted]
	switch m.Access.Role {
	case "summary":
		return "the numbers of " + what
	case "fixer":
		return what + ", and reserves fix tasks"
	}
	return what
}

// Login gets a token of the user for this computer: they agree to it in their
// browser, which brings back a code to exchange (docs/api.md, "Authentication").
// open shows them a page.
func Login(ctx context.Context, site string, out io.Writer, open func(url string) error) error {
	site, err := siteURL(site)
	if err != nil {
		return err
	}
	c, m := Config{URL: site}, meta{}
	switch err := c.call(ctx, http.MethodGet, "/api/v1/meta", nil, &m); {
	case err == nil: // no authentication, no token
		path, err := c.save()
		if err == nil {
			fmt.Fprintf(out, "%s has no authentication: nothing to sign in to. Configuration in %s\n", site, path)
		}
		return err
	case !isStatus(err, http.StatusUnauthorized):
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	verifier, state := rand.Text()+rand.Text(), rand.Text()
	codes := make(chan string, 1)
	srv := &http.Server{Handler: callback(state, codes), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()

	sum := sha256.Sum256([]byte(verifier))
	page := site + "/tokens?" + url.Values{
		"name": {clientName()}, "claims": {"1"}, "challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"callback": {"http://" + l.Addr().String() + "/callback"}, "state": {state},
	}.Encode()
	fmt.Fprintf(out, "Opening your browser to allow this computer. If nothing opens, go to:\n\n%s\n\n", page)
	_ = open(page) // the address is there for that
	var code string
	select {
	case code = <-codes:
	case <-ctx.Done():
		return errors.New("nobody allowed it in time")
	}

	body, _ := json.Marshal(map[string]string{"code": code, "verifier": verifier})
	var tok struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/token", bytes.NewReader(body), &tok); err != nil {
		return err
	}
	c.Token = tok.Token
	if err := c.call(ctx, http.MethodGet, "/api/v1/meta", nil, &m); err != nil {
		return err
	}
	path, err := c.save()
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed in to %s as %s until %s: the token reads %s. Configuration in %s\n", site, m.User, tok.ExpiresAt.Local().Format(time.DateOnly), m.reads(), path)
	return nil
}

// callback waits for the browser to bring the code of this sign-in.
func callback(state string, codes chan<- string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		msg := "This computer is connected to paindash. You can close this tab."
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 || q.Get("code") == "" {
			w.WriteHeader(http.StatusBadRequest)
			msg = "This is not the sign-in that paindash-agent waits for."
		} else {
			select {
			case codes <- q.Get("code"):
			default: // loaded again
			}
		}
		fmt.Fprintf(w, `<!doctype html><meta name="color-scheme" content="light dark"><title>paindash-agent</title><p style="font:1rem system-ui;margin:20vh auto;max-width:30rem;text-align:center">%s`, msg)
	})
	return mux
}

// clientName is what the user sees in their list of tokens.
func clientName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "paindash-agent"
	}
	host = strings.Map(func(r rune) rune {
		if r > ' ' && r < 0x7f {
			return r
		}
		return -1
	}, host)
	return "paindash-agent on " + host[:min(len(host), 63)]
}

// OpenBrowser shows a page in the browser of the user.
func OpenBrowser(page string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", page).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", page).Start()
	default:
		return exec.Command("xdg-open", page).Start()
	}
}

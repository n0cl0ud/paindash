// Package agent is the client side of /api/v1: it signs in from a computer, and
// serves the work to do to coding agents, over MCP.
package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config is what a sign-in leaves on the computer.
type Config struct {
	URL   string `json:"url"`
	Token string `json:"token,omitempty"` // none when paindash has no authentication
}

// ConfigPath is where the configuration is kept: PAINDASH_CONFIG, or the
// directory of the user.
func ConfigPath() (string, error) {
	if p := os.Getenv("PAINDASH_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "paindash", "agent.json"), err
}

// loadConfig reads the configuration, under PAINDASH_URL and PAINDASH_TOKEN.
func loadConfig() (Config, error) {
	var c Config
	path, err := ConfigPath()
	if err != nil {
		return c, err
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, &c)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if u := os.Getenv("PAINDASH_URL"); u != "" {
		if u = strings.TrimRight(u, "/"); u != c.URL {
			c = Config{URL: u} // the token of a site is not for another one
		}
	}
	c.Token = cmp.Or(os.Getenv("PAINDASH_TOKEN"), c.Token)
	if c.URL == "" {
		return c, errors.New("not signed in: run paindash-agent login <url>")
	}
	c.URL, err = siteURL(c.URL)
	return c, err
}

// save writes the configuration, for the user only.
func (c Config) save() (path string, err error) {
	if path, err = ConfigPath(); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".agent-*") // mode 0600
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(raw, '\n'))
	if err := errors.Join(err, f.Close()); err != nil {
		return "", err
	}
	return path, os.Rename(f.Name(), path)
}

// siteURL checks the address of paindash: a token only travels over https, or
// within the computer.
func siteURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("%q is not the address of a paindash, such as https://paindash.example.com", raw)
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		return "", fmt.Errorf("%s: plain http would show the token to the network, use https", u)
	}
	return u.String(), nil
}

func loopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || err == nil && ip.IsLoopback()
}

// statusError is an answer that is not a success.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

func isStatus(err error, code int) bool {
	var s *statusError
	return errors.As(err, &s) && s.code == code
}

// maxAnswer is far above the largest answer (5000 findings).
const maxAnswer = 64 << 20

var httpClient = &http.Client{
	Timeout: time.Minute,
	// The API never redirects: that is a proxy, which wants a browser. And the
	// token is for this address only.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// call sends one request, and decodes its answer.
func (c Config) call(ctx context.Context, method, path string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "paindash-agent")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		return &statusError{res.StatusCode, fmt.Sprintf("%s answers %q to %s instead of paindash: is there a proxy in front of it? It must let /api/v1/ through (https://github.com/n0cl0ud/paindash/blob/main/docs/api.md#authentication)",
			c.URL, res.Status, path)}
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, maxAnswer))
	if res.StatusCode >= 300 {
		var e struct {
			Error text
			Claim *claim
		}
		_ = dec.Decode(&e)
		msg := "paindash: " + cmp.Or(string(e.Error), res.Status)
		if e.Claim != nil {
			msg += ", " + e.Claim.String()
		}
		return &statusError{res.StatusCode, msg}
	}
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%s%s: %w", c.URL, path, err)
	}
	return nil
}

// get reads /api/v1.
func get(ctx context.Context, path string, query url.Values, out any) error {
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return send(ctx, http.MethodGet, path, nil, out)
}

// send calls /api/v1 with the configuration of the moment, so that a sign-in
// needs no restart. One that ends during the request is a 401: look again.
func send(ctx context.Context, method, path string, body []byte, out any) error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	reader := func() io.Reader {
		if body == nil {
			return nil
		}
		return bytes.NewReader(body)
	}
	err = c.call(ctx, method, path, reader(), out)
	if isStatus(err, http.StatusUnauthorized) {
		if again, e := loadConfig(); e == nil && again != c {
			c, err = again, again.call(ctx, method, path, reader(), out)
		}
	}
	if isStatus(err, http.StatusUnauthorized) {
		return fmt.Errorf("%w. Ask the user to run: paindash-agent login %s", err, c.URL)
	}
	return err
}

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/scan"
)

// paindash and its scanner, each from its own settings.
func TestScanner(t *testing.T) {
	var logged bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logged, nil))
	dir := t.TempDir()
	file := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, name := range []string{"PAINDASH_UPSTREAM_PACKAGES", "PAINDASH_GRYPE_DB_URL", "PAINDASH_PULL_SECRET", "PAINDASH_ECR_REGISTRIES", "PAINDASH_DATABASE_URL", "PAINDASH_DATABASE_AUTH", "PAINDASH_REGISTRY_ALLOW"} {
		t.Setenv(name, "")
	}

	t.Setenv("PAINDASH_SCANNER_URL", "https://scanner:8443")
	for name, tc := range map[string]struct{ file, want string }{
		"no variable": {"", "need the file"},
		"no file":     {filepath.Join(dir, "missing"), "PAINDASH_SCANNER_TOKEN_FILE: open"},
		"too short":   {file("short", strings.Repeat("t", 31)+"\n"), "32 random characters"},
	} {
		t.Setenv("PAINDASH_SCANNER_TOKEN_FILE", tc.file)
		if _, _, err := scannerFor(log); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("paindash, %s: %v", name, err)
		}
		if _, _, err := scannerServer(log); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("scanner, %s: %v", name, err)
		}
	}
	t.Setenv("PAINDASH_SCANNER_TOKEN_FILE", file("token", strings.Repeat("t", 32)+"\n"))
	for _, u := range []string{"scanner:8443", "ftp://scanner", "https://", "http://", "https://%zz", "/scanner"} {
		t.Setenv("PAINDASH_SCANNER_URL", u)
		if _, _, err := scannerFor(log); err == nil || !strings.Contains(err.Error(), "is not the https URL of a scanner") {
			t.Errorf("%s: %v", u, err)
		}
	}
	// As a scanner was asked until 0.7.1: in clear, where its token crossed.
	for u, want := range map[string]string{
		"http://scanner:8081":                       "https://scanner:8443, with the same token",
		"http://paindash-scanner.paindash.svc:8081": "https://paindash-scanner.paindash.svc:8443, with the same token",
		"HTTP://scanner":                            "https://scanner:8443, with the same token",
	} {
		t.Setenv("PAINDASH_SCANNER_URL", u)
		if _, _, err := scannerFor(log); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", u, err)
		}
	}
	t.Setenv("PAINDASH_SCANNER_URL", "")
	logged.Reset()
	if s, rules, err := scannerFor(log); err != nil || rules != scan.RulesVersion {
		t.Errorf("without a scanner: %s, %v", rules, err)
	} else if _, here := s.(*scan.CLI); !here {
		t.Errorf("without a scanner: %T", s)
	}
	if logged.Len() != 0 {
		t.Errorf("without a scanner: logged %s", logged.String())
	}
	// The IAM role of the database is one more thing that the images could read.
	const iamWarning = "the IAM role of the database"
	t.Setenv("PAINDASH_DATABASE_AUTH", "aws-iam")
	if _, _, err := scannerFor(log); err != nil || !strings.Contains(logged.String(), iamWarning) {
		t.Errorf("IAM without a scanner: %v, logged %s", err, logged.String())
	}
	t.Setenv("PAINDASH_SCANNER_URL", "https://scanner:8443")
	logged.Reset()
	if _, _, err := scannerFor(log); err != nil || strings.Contains(logged.String(), iamWarning) {
		t.Errorf("IAM with a scanner: %v, logged %s", err, logged.String())
	}
	t.Setenv("PAINDASH_DATABASE_AUTH", "")

	// The scanner of these settings, and the paindash that asks it.
	t.Setenv("PAINDASH_REGISTRY_ALLOW", "https://ghcr.io")
	if _, _, err := scannerServer(log); err == nil || !strings.Contains(err.Error(), "PAINDASH_REGISTRY_ALLOW") {
		t.Errorf("a URL for a registry: %v", err)
	}
	t.Setenv("PAINDASH_REGISTRY_ALLOW", "ghcr.io/acme")
	t.Setenv("PAINDASH_SYFT", filepath.Join(dir, "no-syft"))
	t.Setenv("PAINDASH_GRYPE", filepath.Join(dir, "no-grype"))
	t.Setenv("PAINDASH_UPSTREAM_PACKAGES", `[{"name":"grafana","marker":"grafana.com","cpes":["grafana:grafana"]}]`)
	t.Setenv("PAINDASH_DATABASE_URL", "postgres://paindash@db/paindash")
	logged.Reset()
	srv, scanner, err := scannerServer(log)
	if err != nil {
		t.Fatal(err)
	}
	if srv.Addr != ":8443" || !strings.Contains(logged.String(), "PAINDASH_DATABASE_URL is set in the scanner") {
		t.Errorf("listens on %s, logged %s", srv.Addr, logged.String())
	}
	// With TLS, and HTTP/1.1 only: a connection is a call.
	if srv.TLSConfig == nil || srv.TLSConfig.GetCertificate == nil || srv.TLSNextProto == nil || len(srv.TLSNextProto) != 0 {
		t.Errorf("the TLS of the scanner: %+v, %v", srv.TLSConfig, srv.TLSNextProto)
	}
	// It pulls from its own registries only.
	if !slices.Equal(scanner.Registries, []string{"ghcr.io/acme"}) {
		t.Errorf("the registries of the scanner: %q", scanner.Registries)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }() // as serveScanner does
	defer srv.Close()
	t.Setenv("PAINDASH_SCANNER_URL", "https://"+ln.Addr().String())
	t.Setenv("PAINDASH_PULL_SECRET", file("pull", "{}"))
	logged.Reset()
	s, rules, err := scannerFor(log)
	if err != nil {
		t.Fatal(err)
	}
	if remote, there := s.(*scan.Remote); !there || remote.Rules != rules || rules == scan.RulesVersion || os.Getenv("DOCKER_CONFIG") != "" {
		t.Errorf("%T with the rules %s, DOCKER_CONFIG=%s", s, rules, os.Getenv("DOCKER_CONFIG"))
	}
	if !strings.Contains(logged.String(), "PAINDASH_PULL_SECRET is not used here") {
		t.Errorf("logged %s", logged.String())
	}
	if _, err := s.UpdateDB(t.Context()); err == nil || !strings.Contains(err.Error(), "no-grype") {
		t.Errorf("the grype of the scanner: %v", err)
	}
	// Without a grype, it has no vulnerability DB: it scans nothing, and paindash waits.
	const digest = "@sha256:3333333333333333333333333333333333333333333333333333333333333333"
	if _, err := s.SBOM(t.Context(), "ghcr.io/acme/api"+digest); !errors.Is(err, scan.ErrUnavailable) || !strings.Contains(err.Error(), "not ready") {
		t.Errorf("a scanner without a vulnerability DB: %v", err)
	}
	// Its rules are the ones of its own settings: with other ones, it would
	// not have asked its grype.
	if scanner.Rules != rules {
		t.Errorf("the rules of the scanner: %q, of paindash: %q", scanner.Rules, rules)
	}
	t.Setenv("PAINDASH_SCANNER_TOKEN_FILE", file("other", strings.Repeat("o", 32)))
	if s, _, err = scannerFor(log); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateDB(t.Context()); !errors.Is(err, scan.ErrUnavailable) || !strings.Contains(err.Error(), "does not hold the token") {
		t.Errorf("another token: %v", err)
	}
	// A scanner that can no longer read its token says so in its log, and still answers the kubelet.
	logged.Reset()
	file("token", "short")
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("the probe of the kubelet: %v", err)
	}
	conn.Close()
	if !strings.Contains(logged.String(), "the token of the scanner cannot be read") || !strings.Contains(logged.String(), "32 random characters") {
		t.Errorf("logged %s", logged.String())
	}
}

// `paindash scanner` listens with TLS and nothing else, and stops when told to.
func TestServeScanner(t *testing.T) {
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(strings.Repeat("t", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"PAINDASH_SCANNER_TOKEN_FILE": token, "PAINDASH_REGISTRY_ALLOW": "", "PAINDASH_UPSTREAM_PACKAGES": "",
		"PAINDASH_SYFT": filepath.Join(dir, "no-syft"), "PAINDASH_GRYPE": filepath.Join(dir, "no-grype"), "PAINDASH_PULL_SECRET": "", "PAINDASH_ECR_REGISTRIES": "",
	} {
		t.Setenv(name, value)
	}
	// serve starts it on a port that was free a moment before, and waits for its TLS.
	var (
		addr   string
		cancel context.CancelFunc
		done   chan error
		conn   *tls.Conn
	)
	serve := func() error {
		free, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		addr = free.Addr().String()
		free.Close()
		t.Setenv("PAINDASH_SCANNER_LISTEN", addr)
		var ctx context.Context
		ctx, cancel = context.WithCancel(t.Context())
		done = make(chan error, 1)
		go func(done chan error) { done <- serveScanner(ctx, slog.New(slog.DiscardHandler)) }(done)
		for range 200 {
			select {
			case err := <-done: // the port was taken meanwhile
				cancel()
				return err
			default:
			}
			if conn, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}); err == nil {
				return nil
			}
			time.Sleep(25 * time.Millisecond)
		}
		cancel()
		return errors.New("it does not answer")
	}
	var err error
	for range 3 {
		if err = serve(); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("no scanner with TLS on %s: %v", addr, err)
	}
	state := conn.ConnectionState()
	conn.Close()
	if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) != 1 || state.PeerCertificates[0].Subject.CommonName != "paindash scanner" {
		t.Errorf("TLS %x, %d certificates", state.Version, len(state.PeerCertificates))
	}
	// HTTP/1.1 to who would rather have HTTP/2, and nothing below TLS 1.3.
	if conn, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}); err != nil {
		t.Fatal(err)
	}
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != "http/1.1" {
		t.Errorf("the scanner speaks %q", proto)
	}
	conn.Close()
	if conn, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); err == nil {
		conn.Close()
		t.Error("the scanner answers below TLS 1.3")
	}
	// In clear, it answers nothing of a scanner.
	resp, err := http.Get("http://" + addr + "/healthz")
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("the scanner answers in clear")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("stopped with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the scanner went on")
	}
}

// The way to sign in to the database is checked before anything connects.
func TestDatabaseAuth(t *testing.T) {
	t.Setenv("PAINDASH_DATABASE_URL", "postgres://paindash@db.example.com/paindash?sslmode=disable&connect_timeout=1")
	for mode, want := range map[string]string{
		"iam":     `unknown mode "iam" (password or aws-iam)`,
		"aws-iam": "never sent in clear", // refused before any token is made
	} {
		t.Setenv("PAINDASH_DATABASE_AUTH", mode)
		t.Setenv("AWS_REGION", "eu-west-3")
		if _, err := openStore(t.Context(), 1); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

func TestPrivateHosts(t *testing.T) {
	t.Setenv("PAINDASH_REGISTRY_PRIVATE_HOSTS", "auth.example.com, *.example.org:8443")
	if cli, err := scannerCLI(); err != nil || !slices.Equal(cli.PrivateHosts, []string{"auth.example.com", "*.example.org:8443"}) {
		t.Errorf("%v %v", cli, err)
	}
	t.Setenv("PAINDASH_REGISTRY_PRIVATE_HOSTS", "https://auth.example.com")
	if _, err := scannerCLI(); err == nil || !strings.Contains(err.Error(), "PAINDASH_REGISTRY_PRIVATE_HOSTS") {
		t.Errorf("a URL: %v", err)
	}
}

func TestEnvNames(t *testing.T) {
	for in, want := range map[string][]string{
		"":                  {"prod", "test", "dev"},
		" , ":               {"prod", "test", "dev"},
		"prod, test ,,dev ": {"prod", "test", "dev"},
		"live":              {"live"},
	} {
		t.Setenv("PAINDASH_ENVS", in)
		if got := envNames(); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Who gets in comes from the policy file or from the lists of groups, never
// from both, and a file that is no policy stops the start.
func TestAccessPolicy(t *testing.T) {
	log := slog.New(slog.NewTextHandler(new(bytes.Buffer), nil))
	file := filepath.Join(t.TempDir(), "access.json")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const valid = `{"version": 1, "bindings": [{"name": "payments", "groups": ["team-pay"], "role": "editor", "namespaces": ["pay"]}]}`
	for name, tc := range map[string]struct {
		env  map[string]string
		file string
		want string // of the error, "": none
	}{
		"the lists of groups":                {map[string]string{"PAINDASH_ALLOWED_GROUPS": "staff", "PAINDASH_EDITOR_GROUPS": "sec"}, "", ""},
		"nothing":                            {nil, "", ""},
		"a policy file":                      {map[string]string{"PAINDASH_ACCESS_FILE": file, "PAINDASH_AUTH": "oidc"}, valid, ""},
		"a policy file, with Pomerium":       {map[string]string{"PAINDASH_ACCESS_FILE": file}, valid, ""},
		"a file and a list":                  {map[string]string{"PAINDASH_ACCESS_FILE": file, "PAINDASH_EDITOR_GROUPS": "sec"}, valid, "replaces PAINDASH_ALLOWED_GROUPS and PAINDASH_EDITOR_GROUPS"},
		"a file without authentication":      {map[string]string{"PAINDASH_ACCESS_FILE": file, "PAINDASH_AUTH": "disabled"}, valid, "not with PAINDASH_AUTH=disabled"},
		"a file that is no policy":           {map[string]string{"PAINDASH_ACCESS_FILE": file}, `{"version": 1, "bindings": [{"name": "a", "groups": ["g"], "role": "owner"}]}`, `PAINDASH_ACCESS_FILE: ` + file + `: binding 1 ("a"): role "owner"`},
		"a file that is not there":           {map[string]string{"PAINDASH_ACCESS_FILE": file + ".none"}, valid, "PAINDASH_ACCESS_FILE: "},
		"a file that lets everybody in, not": {map[string]string{"PAINDASH_ACCESS_FILE": file}, `{"version": 1, "bindings": []}`, "nobody would get in"},
	} {
		for _, v := range []string{"PAINDASH_ALLOWED_GROUPS", "PAINDASH_EDITOR_GROUPS", "PAINDASH_ACCESS_FILE", "PAINDASH_AUTH"} {
			t.Setenv(v, tc.env[v])
		}
		write(tc.file)
		policy, f, err := accessPolicy(log)
		switch {
		case tc.want != "":
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: %v, want %q", name, err, tc.want)
			}
		case err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.file != "":
			if a := policy.Policy().For([]string{"team-pay"}, nil); f == nil || !f.Valid() || a.Level("prod", "eu-1", "pay", "api").String() != "editor" || a.Level("prod", "eu-1", "shop", "api").String() != "none" ||
				policy.Policy().For([]string{"staff"}, nil).Enters() {
				t.Errorf("%s: the bindings of the file are not in force", name)
			}
		default:
			if f != nil || !policy.Policy().For(list(tc.env["PAINDASH_ALLOWED_GROUPS"]), nil).Enters() {
				t.Errorf("%s: the lists of groups are not in force", name)
			}
		}
	}

	// The command reads the same file, without a database.
	write(`{"version": 1, "bindings": [
		{"name": "payments", "groups": ["team-pay"], "role": "editor", "namespaces": ["pay*"]},
		{"name": "direction", "groups": ["cto"], "role": "summary"}]}`)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := accessCommand(&out, args)
		return out.String(), err
	}
	if out, err := run("check", file); err != nil || !strings.Contains(out, "payments: the groups team-pay: editor on namespaces pay*\n") ||
		!strings.Contains(out, "direction: the groups cto: summary on everything\n") || !strings.Contains(out, `warning: binding "payments": namespaces: "pay*" also names`) {
		t.Errorf("check: %v\n%s", err, out)
	}
	if out, err := run("explain", file, "team-pay,cto", "prod", "eu-1", "payroll/api"); err != nil || !strings.Contains(out, "bindings: payments, direction\n") ||
		!strings.Contains(out, "highest role: editor\n") || !strings.Contains(out, "on prod/eu-1/payroll/api: editor\n") {
		t.Errorf("explain: %v\n%s", err, out)
	}
	if out, err := run("explain", file, "nobody"); err != nil || !strings.Contains(out, "do not get in") {
		t.Errorf("explain for nobody: %v\n%s", err, out)
	}
	write(`{"version": 2}`)
	for _, args := range [][]string{{"check", file}, {"explain", file, "cto"}} {
		if out, err := run(args...); err == nil || !strings.Contains(err.Error(), "version 2") || out != "" {
			t.Errorf("%v on a file that is no policy: %v %q", args, err, out)
		}
	}
	for _, args := range [][]string{nil, {"check"}, {"explain", file}, {"check", file, "more"}, {"explain", file, "cto", "prod"}, {"explain", file, "cto", "prod", "eu-1", "pay"}, {"show", file}} {
		write(valid)
		if _, err := run(args...); err == nil || !strings.Contains(err.Error(), "usage: paindash access") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestNodePorts(t *testing.T) {
	t.Setenv("PAINDASH_PROMETHEUS_URL", "http://prometheus:9090")
	for v, ok := range map[string]bool{"": true, "internet": true, "internal": true, "none": true, "Internal": false, "public": false} {
		t.Setenv("PAINDASH_NODE_PORTS", v)
		if p, err := prometheusSource(nil); (err == nil) != ok || ok && p.NodePorts != v {
			t.Errorf("%q: %+v, %v", v, p, err)
		}
	}
}

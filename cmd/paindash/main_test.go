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
	for auth, tc := range map[string]struct {
		ecr  string
		want bool
	}{"aws-iam": {"", true}, "password": {"", false}, "": {"", false}} {
		t.Setenv("PAINDASH_DATABASE_AUTH", auth)
		t.Setenv("PAINDASH_ECR_REGISTRIES", tc.ecr)
		if cli, err := scannerCLI(); err != nil || cli.NoAWS != tc.want {
			t.Errorf("%q: the scanners without AWS credentials: %v, %v", auth, cli.NoAWS, err)
		}
	}
	t.Setenv("PAINDASH_DATABASE_AUTH", "aws-iam")
	t.Setenv("PAINDASH_ECR_REGISTRIES", "123456789012.dkr.ecr.eu-west-3.amazonaws.com")
	if cli, err := scannerCLI(); err != nil || cli.NoAWS {
		t.Errorf("with ECR: %v %v", cli.NoAWS, err)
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

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

	t.Setenv("PAINDASH_SCANNER_URL", "http://scanner:8081")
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
	for _, u := range []string{"scanner:8081", "ftp://scanner", "http://", "http://%zz", "/scanner"} {
		t.Setenv("PAINDASH_SCANNER_URL", u)
		if _, _, err := scannerFor(log); err == nil || !strings.Contains(err.Error(), "PAINDASH_SCANNER_URL") {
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
	t.Setenv("PAINDASH_SCANNER_URL", "http://scanner:8081")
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
	if srv.Addr != ":8081" || !strings.Contains(logged.String(), "PAINDASH_DATABASE_URL is set in the scanner") {
		t.Errorf("listens on %s, logged %s", srv.Addr, logged.String())
	}
	// It pulls from its own registries only.
	if !slices.Equal(scanner.Registries, []string{"ghcr.io/acme"}) {
		t.Errorf("the registries of the scanner: %q", scanner.Registries)
	}
	ts := httptest.NewServer(srv.Handler)
	defer ts.Close()
	t.Setenv("PAINDASH_SCANNER_URL", ts.URL)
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
	// Its rules are the ones of its own settings.
	if scanner.Rules != rules {
		t.Errorf("the rules of the scanner: %q, of paindash: %q", scanner.Rules, rules)
	}
	req := httptest.NewRequest(http.MethodPost, "/db", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 32))
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if got := rec.Header().Get("Paindash-Rules"); got != rules {
		t.Errorf("the rules of the scanner: %q, of paindash: %q", got, rules)
	}
	t.Setenv("PAINDASH_SCANNER_TOKEN_FILE", file("other", strings.Repeat("o", 32)))
	if s, _, err = scannerFor(log); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateDB(t.Context()); err == nil || !strings.Contains(err.Error(), "refuses the token") {
		t.Errorf("another token: %v", err)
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

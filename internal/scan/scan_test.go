package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestMain lets the test binary stand for a scanner that prints its
// environment, and for grype (fakeGrype).
func TestMain(m *testing.M) {
	switch {
	case os.Getenv("SYFT_TEST_GET") != "":
		os.Exit(fakePull(os.Getenv("SYFT_TEST_GET")))
	case os.Getenv("SYFT_TEST_PRINT_ENV") != "":
		fmt.Println(strings.Join(os.Environ(), "\n"))
		return
	case os.Getenv("GRYPE_TEST_FAKE") != "":
		os.Exit(fakeGrype(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func TestScannerEnv(t *testing.T) {
	kept := []string{"DOCKER_CONFIG", "GRYPE_DB_CACHE_DIR", "SYFT_CHECK_FOR_APP_UPDATE", "SSL_CERT_FILE", "https_proxy", "NO_PROXY", "PATH"}
	dropped := []string{"PAINDASH_DATABASE_URL", "PAINDASH_OIDC_CLIENT_SECRET", "PAINDASH_PROMETHEUS_URL", "PAINDASH_PROMETHEUS_HEADERS",
		"PGPASSWORD", "PGHOST", "DATABASE_URL", "KUBERNETES_SERVICE_HOST", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"}
	for _, name := range append(kept, dropped...) {
		t.Setenv(name, "value-of-"+name)
	}
	out, err := new(CLI).run(t.Context(), []string{"SYFT_TEST_PRINT_ENV=1", "GRYPE_DB_AUTO_UPDATE=false"}, os.Args[0], "scan")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, kv := range strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n") {
		name, value, _ := strings.Cut(kv, "=")
		got[strings.ToUpper(name)] = value
	}
	for _, name := range kept {
		if got[strings.ToUpper(name)] != "value-of-"+name {
			t.Errorf("%s is missing", name)
		}
	}
	for _, name := range dropped {
		if v, ok := got[name]; ok {
			t.Errorf("%s=%s reached the scanner", name, v)
		}
	}
	if got["GRYPE_DB_AUTO_UPDATE"] != "false" {
		t.Error("the variables of the call are missing")
	}
}

// The pages that syft was answered are not in its error, which every reader sees.
func TestErrorWithoutAnswers(t *testing.T) {
	for said, want := range map[string]string{
		"GET http://in.example/admin: unexpected status code 403 Forbidden: {\"key\":\n\"INSIDE\"}\nmore INSIDE": "syft scan: exit 1: GET http://in.example/admin: unexpected status code 403 Forbidden",
		"a\nGET https://r.example/v2/: UNAUTHORIZED: authentication required; [map[Action:pull]]":                "syft scan: exit 1: a\nGET https://r.example/v2/: UNAUTHORIZED: authentication required; [map[Action:pull]]",
		"a: GET https://r.example/v2/: no token in bearer response:\n{\"db\": \"INSIDE\"}":                       "syft scan: exit 1: a: GET https://r.example/v2/: no token in bearer response",
		`Get "http://localhost:22/": malformed HTTP response "INSIDE"`:                                           `syft scan: exit 1: Get "http://localhost:22/": malformed HTTP response`,
		"unexpected status code 401 Unauthorized":                                                                "syft scan: exit 1: unexpected status code 401 Unauthorized",
		"unexpected status code 599 : INSIDE":                                                                    "syft scan: exit 1: unexpected status code 599 ",
	} {
		if got := (&cmdError{"syft", "scan", errors.New("exit 1"), said}).Error(); got != want {
			t.Errorf("%q", got)
		}
	}
}

func TestSBOMOtherPlatform(t *testing.T) {
	if otherPlatform == "" {
		t.Skip("no other platform for this architecture")
	}
	if runtime.GOOS == "windows" {
		t.Skip("the fake syft is a shell script")
	}
	// A fake syft for an image that only has a variant for the other platform.
	syft := filepath.Join(t.TempDir(), "syft")
	script := `#!/bin/sh
case "$*" in
*--platform*) echo "{\"args\":\"$*\"}" ;;
*) echo "  - oci-registry: failed to get image from registry: no child with platform linux/x in index r@sha256:1" >&2
   echo "  - oci-model: unexpected status code 401 Unauthorized" >&2
   exit 1 ;;
esac
`
	if err := os.WriteFile(syft, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := (&CLI{Syft: syft}).SBOM(context.Background(), "r@sha256:1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "--platform "+otherPlatform) {
		t.Fatalf("not retried on %s: %s", otherPlatform, out)
	}
}

func TestProvenance(t *testing.T) {
	sbom := `{"artifacts":[],"source":{"type":"image","metadata":{"userInput":"r@sha256:1","labels":{
		"org.opencontainers.image.source":" https://github.com/n0cl0ud/paindash ",
		"org.opencontainers.image.revision":"7f0c8394","org.opencontainers.image.title":"paindash"}}}}`
	if src, rev := Provenance([]byte(sbom)); src != "https://github.com/n0cl0ud/paindash" || rev != "7f0c8394" {
		t.Errorf("got %q %q", src, rev)
	}
	for _, sbom := range []string{`{"source":{"metadata":{}}}`, `{"source":{"type":"directory"}}`, `not json`} {
		if src, rev := Provenance([]byte(sbom)); src != "" || rev != "" {
			t.Errorf("%s: got %q %q", sbom, src, rev)
		}
	}
}

func TestLastBytes(t *testing.T) {
	var l lastBytes
	for range 3 {
		if n, err := l.Write([]byte(strings.Repeat("x", 50<<10))); n != 50<<10 || err != nil {
			t.Fatalf("%d %v", n, err)
		}
	}
	if n, _ := l.Write([]byte(strings.Repeat("y", 100<<10) + "the cause")); n != 100<<10+9 || len(l.buf) != 64<<10 || !strings.HasSuffix(string(l.buf), "ythe cause") {
		t.Errorf("%d, %d kept", n, len(l.buf))
	}
}

// The output of a scanner is bounded, whatever an image makes it say.
func TestCapped(t *testing.T) {
	c := capped{max: 10}
	if n, err := io.Copy(&c, strings.NewReader("0123456789")); n != 10 || err != nil || c.full {
		t.Errorf("%d %v", n, err)
	}
	if _, err := io.Copy(&c, strings.NewReader("x")); !errors.Is(err, errTooLarge) || !c.full || c.buf.String() != "0123456789" {
		t.Errorf("%v %q", err, c.buf.String())
	}
}

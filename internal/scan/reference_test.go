package scan

import (
	"strings"
	"testing"
)

// Only a reference to a manifest is handed to syft, whatever the metrics, or a
// caller of the scanner, say.
func TestDigest(t *testing.T) {
	d := "sha256:" + strings.Repeat("a1", 32)
	for _, ref := range []string{
		"ghcr.io/acme/api@" + d,
		"nginx@" + d,
		"ghcr.io/acme/api:v1@" + d,
		"registry.example:5000/a/b_c/d.e-f__g@" + d,
		"[fd00::1]:5000/a@" + d,
		"localhost/a:tag@" + d,
		"ghcr.io/" + strings.Repeat("a", 512-len("ghcr.io/@"+d)) + "@" + d, // as long as it gets
	} {
		if got, ok := Digest(ref); !ok || got != d {
			t.Errorf("%q: %q %v", ref, got, ok)
		}
	}
	for _, ref := range []string{
		"",
		"ghcr.io/acme/api:v1",
		"ghcr.io/acme/api@sha256:abc",
		"ghcr.io/acme/api@" + strings.ToUpper(d),
		"ghcr.io/acme/api@" + d + "0",
		"ghcr.io/acme/api@" + d + "\n",
		"ghcr.io/acme/api@sha512:" + strings.Repeat("0", 128),
		"ghcr.io/acme/a b@" + d,
		" ghcr.io/acme/api@" + d,
		"ghcr.io/acme/\x00api@" + d,
		"ghcr.io/acme/API@" + d,
		"ghcr.io//api@" + d,
		"ghcr.io/../api@" + d,
		"http://ghcr.io/api@" + d,
		"user:pw@ghcr.io/api@" + d,
		"-o/x@" + d,
		"@" + d,
		"ghcr.io/" + strings.Repeat("a", 513-len("ghcr.io/@"+d)) + "@" + d, // one more
	} {
		if got, ok := Digest(ref); ok || got != "" {
			t.Errorf("%q: %q %v", ref, got, ok)
		}
	}
}

func TestAllowed(t *testing.T) {
	list := []string{"ghcr.io/acme/", "*.dkr.ecr.us-east-1.amazonaws.com", "docker.io/library", "Quay.io"}
	if err := ValidateRegistries(list); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]bool{
		"ghcr.io/acme/api@sha256:0": true, "ghcr.io/acme/tools/x@sha256:0": true, "ghcr.io/acme-evil/api@sha256:0": false, "ghcr.io/other/api@sha256:0": false,
		"123456789012.dkr.ecr.us-east-1.amazonaws.com/x@sha256:0": true, "123456789012.dkr.ecr.eu-west-1.amazonaws.com/x@sha256:0": false,
		"x.dkr.ecr.us-east-1.amazonaws.com.example/x@sha256:0": false,
		"docker.io/library/nginx@sha256:0":                     true, "library/nginx@sha256:0": true, "acme/x@sha256:0": false,
		"quay.io/any/thing@sha256:0": true, "quay.io:8443/any/thing@sha256:0": false, "prometheus.monitoring:9090/x@sha256:0": false, "localhost/x@sha256:0": false,
		"GHCR.io/acme/api@sha256:0": true, // a host, in any case
	} {
		if got := Allowed(list, ref); got != want {
			t.Errorf("%s: %v", ref, got)
		}
		if Allowed(nil, ref) == strings.HasPrefix(ref, "localhost") {
			t.Errorf("%s: without a list", ref)
		}
	}
	// What only the pod can reach is never a registry, unless it is listed.
	for ref, want := range map[string]bool{
		"localhost:5000/x@sha256:0": false, "LOCALHOST/x@sha256:0": false, "registry.localhost:80/x@sha256:0": false, "127.0.0.1:5432/x@sha256:0": false, "127.1.2.3/x@sha256:0": false,
		"[::1]:5000/x@sha256:0": false, "169.254.169.254/latest/x@sha256:0": false, "[fe80::1]/x@sha256:0": false, "0.0.0.0:80/x@sha256:0": false, "[::ffff:127.0.0.1]:80/x@sha256:0": false,
		"[::ffff:0.0.0.0]:80/x@sha256:0": false, "[::ffff:169.254.169.254]/x@sha256:0": false,
		"10.0.0.5:5000/x@sha256:0": true, "192.168.1.10/x@sha256:0": true, "localhost.example.com/x@sha256:0": true, "localhost@sha256:0": true,
	} {
		if got := Allowed(nil, ref); got != want {
			t.Errorf("%s without a list: %v", ref, got)
		}
	}
	if !Allowed([]string{"localhost:5000"}, "localhost:5000/x@sha256:0") {
		t.Error("listed, and still left out")
	}
	for _, bad := range []string{"", "/acme", "https://ghcr.io", "ghcr.io//acme", "[ghcr.io"} {
		if ValidateRegistries([]string{bad}) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

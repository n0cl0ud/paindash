package inventory

import (
	"context"
	"maps"
	"strings"
	"testing"
)

// Only a reference to a manifest is handed to syft, whatever the metrics say.
func TestParseImageID(t *testing.T) {
	d := digest("x")
	for _, tc := range []struct{ id, spec, ref, skipped string }{
		{"ghcr.io/acme/api@" + d, "ghcr.io/acme/api:v1", "ghcr.io/acme/api@" + d, ""},
		{"docker-pullable://nginx@" + d, "nginx:1", "nginx@" + d, ""},
		{"registry.example:5000/a/b_c/d.e-f__g@" + d, "", "registry.example:5000/a/b_c/d.e-f__g@" + d, ""},
		{"[fd00::1]:5000/a@" + d, "", "[fd00::1]:5000/a@" + d, ""},
		{"localhost/a:tag@" + d, "", "localhost/a:tag@" + d, ""},
		{"sha256:" + strings.Repeat("0", 64), "ghcr.io/acme/api:v1@" + d, "ghcr.io/acme/api:v1@" + d, ""}, // a config ID
		{"sha256:" + strings.Repeat("0", 64), "ghcr.io/acme/api:v1", "", SkippedNoDigest},
		{"", "ghcr.io/acme/api:v1", "", ""}, // not started yet

		{"ghcr.io/acme/api@sha256:abc", "", "", SkippedInvalid},
		{"ghcr.io/acme/api@" + strings.ToUpper(d), "", "", SkippedInvalid},
		{"ghcr.io/acme/api@" + d + "0", "", "", SkippedInvalid},
		{"ghcr.io/acme/api@" + d + "\n", "", "", SkippedInvalid},
		{"ghcr.io/acme/api@sha512:" + strings.Repeat("0", 128), "", "", SkippedInvalid},
		{"ghcr.io/acme/a b@" + d, "", "", SkippedInvalid},
		{" ghcr.io/acme/api@" + d, "", "", SkippedInvalid},
		{"ghcr.io/acme/\x00api@" + d, "", "", SkippedInvalid},
		{"ghcr.io/acme/API@" + d, "", "", SkippedInvalid},
		{"ghcr.io//api@" + d, "", "", SkippedInvalid},
		{"ghcr.io/../api@" + d, "", "", SkippedInvalid},
		{"http://ghcr.io/api@" + d, "", "", SkippedInvalid},
		{"user:pw@ghcr.io/api@" + d, "", "", SkippedInvalid},
		{"-o/x@" + d, "", "", SkippedInvalid},
		{"@" + d, "", "", SkippedInvalid},
		{"ghcr.io/" + strings.Repeat("a", 500) + "@" + d, "", "", SkippedInvalid},
	} {
		got, ref, skipped := parseImageID(tc.id, tc.spec)
		if ref != tc.ref || skipped != tc.skipped || (got != "") != (ref != "") || ref != "" && got != d {
			t.Errorf("%q, %q: %q %q %q, want %q %q", tc.id, tc.spec, got, ref, skipped, tc.ref, tc.skipped)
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
	} {
		if got := allowed(list, ref); got != want {
			t.Errorf("%s: %v", ref, got)
		}
		if allowed(nil, ref) == strings.HasPrefix(ref, "localhost") {
			t.Errorf("%s: without a list", ref)
		}
	}
	// What only the pod can reach is never a registry, unless it is listed.
	for ref, want := range map[string]bool{
		"localhost:5000/x@sha256:0": false, "LOCALHOST/x@sha256:0": false, "registry.localhost:80/x@sha256:0": false, "127.0.0.1:5432/x@sha256:0": false, "127.1.2.3/x@sha256:0": false,
		"[::1]:5000/x@sha256:0": false, "169.254.169.254/latest/x@sha256:0": false, "[fe80::1]/x@sha256:0": false, "0.0.0.0:80/x@sha256:0": false, "[::ffff:127.0.0.1]:80/x@sha256:0": false,
		"10.0.0.5:5000/x@sha256:0": true, "192.168.1.10/x@sha256:0": true, "localhost.example.com/x@sha256:0": true, "localhost@sha256:0": true,
	} {
		if got := allowed(nil, ref); got != want {
			t.Errorf("%s without a list: %v", ref, got)
		}
	}
	if !allowed([]string{"localhost:5000"}, "localhost:5000/x@sha256:0") {
		t.Error("listed, and still left out")
	}
	for _, bad := range []string{"", "/acme", "https://ghcr.io", "ghcr.io//acme", "[ghcr.io"} {
		if ValidateRegistries([]string{bad}) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// What is left out of the inventory is counted, container by container.
func TestSkipped(t *testing.T) {
	bad := podContainer("web", "bad-0", "bad")
	bad["image_id"] = "r/bad@sha256:bad"
	local := podContainer("web", "local-0", "local")
	local["image_id"] = "sha256:" + strings.Repeat("0", 64)
	waiting := podContainer("web", "waiting-0", "waiting")
	waiting["image_id"] = ""
	evil := podContainer("web", "evil-0", "evil")
	evil["image_id"] = "evil.example/x@" + digest("evil")
	evil2 := maps.Clone(evil) // its second replica
	evil2["pod"] = "evil-1"
	owner := func(pod string) map[string]string {
		return lbl("namespace", "web", "pod", pod, "owner_kind", "StatefulSet", "owner_name", "evil")
	}
	srv := fakePrometheus(t, map[string][]map[string]string{
		"kube_pod_container_info": {podContainer("web", "front-0", "front"), bad, local, waiting, evil, evil2},
		"kube_pod_owner":          {owner("evil-0"), owner("evil-1")},
	})
	defer srv.Close()
	p := &Prometheus{URL: srv.URL, Registries: []string{"docker.io"}}
	if p.Skipped() != nil {
		t.Error("counted before the first snapshot")
	}
	cs, err := p.Snapshot(context.Background())
	if err != nil || len(cs) != 1 || cs[0].Container != "front" {
		t.Fatalf("%+v %v", cs, err)
	}
	if got, want := p.Skipped(), map[string]int{SkippedInvalid: 1, SkippedNoDigest: 1, SkippedRegistry: 2}; !maps.Equal(got, want) {
		t.Errorf("left out: %v, want %v", got, want)
	}
}

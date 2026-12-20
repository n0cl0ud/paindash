package inventory

import (
	"context"
	"maps"
	"strings"
	"testing"
)

// The metrics name an image in several ways: only a reference to a manifest is
// one (scan.Digest has the grammar).
func TestParseImageID(t *testing.T) {
	d := digest("x")
	for _, tc := range []struct{ id, spec, ref, skipped string }{
		{"ghcr.io/acme/api@" + d, "ghcr.io/acme/api:v1", "ghcr.io/acme/api@" + d, ""},
		{"docker-pullable://nginx@" + d, "nginx:1", "nginx@" + d, ""},
		{"sha256:" + strings.Repeat("0", 64), "ghcr.io/acme/api:v1@" + d, "ghcr.io/acme/api:v1@" + d, ""}, // a config ID
		{"sha256:" + strings.Repeat("0", 64), "ghcr.io/acme/api:v1", "", SkippedNoDigest},
		{"", "ghcr.io/acme/api:v1", "", ""}, // not started yet

		{"ghcr.io/acme/api@sha256:abc", "", "", SkippedInvalid},
		{"ghcr.io/acme/api@" + d + "\n", "", "", SkippedInvalid},
		{"sha256:" + strings.Repeat("0", 64), "http://ghcr.io/api@" + d, "", SkippedInvalid},
		{"ghcr.io/" + strings.Repeat("a", 500) + "@" + d, "", "", SkippedInvalid},
	} {
		got, ref, skipped := parseImageID(tc.id, tc.spec)
		if ref != tc.ref || skipped != tc.skipped || (got != "") != (ref != "") || ref != "" && got != d {
			t.Errorf("%q, %q: %q %q %q, want %q %q", tc.id, tc.spec, got, ref, skipped, tc.ref, tc.skipped)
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

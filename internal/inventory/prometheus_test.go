package inventory

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

func TestResolveOwners(t *testing.T) {
	const cl = "prod-1"
	containers := []map[string]string{
		{"env": "prod", "cluster": cl, "namespace": "orders", "pod": "api-7d9f-abcde", "container": "api",
			"image_spec": "ghcr.io/acme/api:v1.2.0", "image_id": "ghcr.io/acme/api@" + digest("a")},
		// Second replica, same digest: deduplicated.
		{"env": "prod", "cluster": cl, "namespace": "orders", "pod": "api-7d9f-fghij", "container": "api",
			"image_spec": "ghcr.io/acme/api:v1.2.0", "image_id": "docker-pullable://ghcr.io/acme/api@" + digest("a")},
		{"env": "prod", "cluster": cl, "namespace": "orders", "pod": "report-28800-xyz", "container": "report",
			"image_spec": "ghcr.io/acme/report@" + digest("b"), "image_id": "sha256:" + strings.Repeat("0", 64)},
		{"env": "prod", "cluster": cl, "namespace": "orders", "pod": "pending-pod", "container": "c",
			"image_spec": "busybox:1", "image_id": ""},
		{"env": "prod", "cluster": cl, "namespace": "kube-system", "pod": "standalone", "container": "c",
			"image_spec": "busybox:1", "image_id": "docker.io/library/busybox@" + digest("c")},
	}
	podOwners := []map[string]string{
		{"cluster": cl, "namespace": "orders", "pod": "api-7d9f-abcde", "owner_kind": "ReplicaSet", "owner_name": "api-7d9f", "owner_is_controller": "true"},
		{"cluster": cl, "namespace": "orders", "pod": "api-7d9f-fghij", "owner_kind": "ReplicaSet", "owner_name": "api-7d9f", "owner_is_controller": "true"},
		{"cluster": cl, "namespace": "orders", "pod": "report-28800-xyz", "owner_kind": "Job", "owner_name": "report-28800", "owner_is_controller": "true"},
		{"cluster": cl, "namespace": "kube-system", "pod": "standalone", "owner_kind": "<none>", "owner_name": "<none>"},
	}
	rsOwners := []map[string]string{
		{"cluster": cl, "namespace": "orders", "replicaset": "api-7d9f", "owner_kind": "Deployment", "owner_name": "api", "owner_is_controller": "true"},
	}
	jobOwners := []map[string]string{
		{"cluster": cl, "namespace": "orders", "job_name": "report-28800", "owner_kind": "CronJob", "owner_name": "report", "owner_is_controller": "true"},
	}

	got := resolve(containers, podOwners, rsOwners, jobOwners, "env", "cluster").containers
	if len(got) != 3 {
		t.Fatalf("got %d containers: %+v", len(got), got)
	}
	want := []struct{ kind, name, digest, ref string }{
		{"Deployment", "api", digest("a"), "ghcr.io/acme/api@" + digest("a")},
		{"CronJob", "report", digest("b"), "ghcr.io/acme/report@" + digest("b")},
		{"Pod", "standalone", digest("c"), "docker.io/library/busybox@" + digest("c")},
	}
	for i, w := range want {
		c := got[i]
		if c.Kind != w.kind || c.Name != w.name || c.Digest != w.digest || c.Ref != w.ref || c.Env != "prod" || c.Cluster != cl {
			t.Errorf("#%d = %+v, want %+v", i, c, w)
		}
	}
}

// A ReplicaSet or Job deleted before its pods (or not scraped yet) has no
// owner series: its controller-made name still tells the workload.
func TestResolveMissingOwners(t *testing.T) {
	const cl = "ops-1"
	ctr := func(pod, digest string) map[string]string {
		return map[string]string{"env": "ops", "cluster": cl, "namespace": "default", "pod": pod, "container": "c",
			"image_spec": "nginx:1.27", "image_id": "docker.io/library/nginx@" + digest}
	}
	owned := func(pod, kind, name string) map[string]string {
		return map[string]string{"cluster": cl, "namespace": "default", "pod": pod, "owner_kind": kind, "owner_name": name, "owner_is_controller": "true"}
	}
	containers := []map[string]string{
		ctr("web-5c8d7b9f4d-x7k2p", digest("a")),
		ctr("cache-6b7c9-abcde", digest("b")),
		ctr("report-29312345-q9z8w", digest("c")),
		ctr("manual-rs-4f8kd", digest("d")),
	}
	podOwners := []map[string]string{
		owned("web-5c8d7b9f4d-x7k2p", "ReplicaSet", "web-5c8d7b9f4d"), // RS already deleted
		owned("cache-6b7c9-abcde", "ReplicaSet", "cache-6b7c9"),       // not a pod-template-hash: kept
		owned("report-29312345-q9z8w", "Job", "report-29312345"),      // Job already deleted
		owned("manual-rs-4f8kd", "ReplicaSet", "manual-rs"),
	}
	// A standalone ReplicaSet is exported without owner: it stays one.
	rsOwners := []map[string]string{
		{"cluster": cl, "namespace": "default", "replicaset": "manual-rs", "owner_kind": "<none>", "owner_name": "<none>"},
	}
	got := resolve(containers, podOwners, rsOwners, nil, "env", "cluster").containers
	want := []string{"Deployment/web", "ReplicaSet/cache-6b7c9", "CronJob/report", "ReplicaSet/manual-rs"}
	if len(got) != len(want) {
		t.Fatalf("got %d containers: %+v", len(got), got)
	}
	for i, w := range want {
		if g := got[i].Kind + "/" + got[i].Name; g != w {
			t.Errorf("#%d = %s, want %s", i, g, w)
		}
	}
}

func TestTag(t *testing.T) {
	for in, want := range map[string]string{
		"ghcr.io/acme/api:v1.2.0":                     "v1.2.0",
		"localhost:5000/api":                          "localhost:5000/api",
		"ghcr.io/acme/api:v1@sha256:0123456789abcdef": "v1",
		"ghcr.io/acme/api@sha256:0123456789abcdef":    "sha256:0123456789ab",
	} {
		if got := Tag(in); got != want {
			t.Errorf("Tag(%q) = %q, want %q", in, got, want)
		}
	}
}

// emptyResult answers every query with no series.
func emptyResult(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": []any{}}})
}

// Queries carry the headers and the bearer token of the moment: a rotated
// token is picked up without a restart.
func TestQueryAuth(t *testing.T) {
	var auth, tenant string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, tenant = r.Header.Get("Authorization"), r.Header.Get("X-Scope-OrgID")
		if auth != "Bearer t2" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		emptyResult(w, r)
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("t1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &Prometheus{URL: srv.URL, BearerTokenFile: token, Headers: map[string]string{"X-Scope-OrgID": "tenant-1"}}
	_, err := p.Snapshot(context.Background())
	if want := "kube_pod_container_info: HTTP 401 Unauthorized: Unauthorized"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
	if auth != "Bearer t1" || tenant != "tenant-1" {
		t.Errorf("Authorization %q, X-Scope-OrgID %q", auth, tenant)
	}
	if err := os.WriteFile(token, []byte("t2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Snapshot(context.Background()); err != nil {
		t.Error(err)
	}
}

// A Prometheus API behind a private CA is reached with NewClient only.
func TestNewClientCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(emptyResult))
	defer srv.Close()
	dir := t.TempDir()
	ca, junk := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(junk, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for caFile, ok := range map[string]bool{"": false, ca: true} {
		client, err := NewClient(caFile)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&Prometheus{URL: srv.URL, Client: client}).Snapshot(context.Background()); (err == nil) != ok {
			t.Errorf("CA file %q: err = %v", caFile, err)
		}
	}
	for _, f := range []string{junk, filepath.Join(dir, "missing.pem")} {
		if _, err := NewClient(f); err == nil {
			t.Errorf("%s: no error", f)
		}
	}
}

// Between two runs, a CronJob keeps the containers of its last one.
func TestBetweenRuns(t *testing.T) {
	info := func(name string) map[string]string {
		return lbl("namespace", "batch", "cronjob", name, "schedule", "0 3 * * *", "concurrency_policy", "Allow", "timezone", "local")
	}
	starting := podContainer("batch", "export-29957205-abcde", "main")
	starting["image_id"] = "" // the init container runs first
	srv := fakePrometheus(t, map[string][]map[string]string{
		"kube_pod_container_info":      {podContainer("web", "front-0", "front"), starting},
		"kube_pod_init_container_info": {podContainer("batch", "export-29957205-abcde", "init")},
		"kube_pod_owner":               {lbl("namespace", "batch", "pod", "export-29957205-abcde", "owner_kind", "Job", "owner_name", "export-29957205")},
		"kube_job_owner":               {lbl("namespace", "batch", "job_name", "export-29957205", "owner_kind", "CronJob", "owner_name", "export")},
		"kube_cronjob_info":            {info("export"), info("report")},
	})
	defer srv.Close()
	p := &Prometheus{URL: srv.URL}
	cs, err := p.Snapshot(context.Background())
	if err != nil || len(cs) != 2 {
		t.Fatalf("%+v %v", cs, err)
	}
	for _, tc := range []struct {
		kind, name, container string
		want                  bool
	}{
		{"CronJob", "report", "main", true},     // no pod now
		{"CronJob", "export", "main", true},     // its pod has not started it yet
		{"CronJob", "export", "sidecar", false}, // its pod does not have it anymore
		{"CronJob", "deleted", "main", false},
		{"Deployment", "report", "main", false},
	} {
		c := model.Container{Container: tc.container, WorkloadRef: model.WorkloadRef{Cluster: "prod-1", Namespace: "batch", Kind: tc.kind, Name: tc.name}}
		if got := p.BetweenRuns(c); got != tc.want {
			t.Errorf("%s %s/%s: %v", tc.kind, tc.name, tc.container, got)
		}
	}
}

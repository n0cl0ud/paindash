package fix

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

// deployed is a workload of prod with one container, and what was found in it.
func deployed(name, image, digest string, o *model.ImageOrigin, fs ...model.Finding) model.WorkloadDetail {
	ref := model.WorkloadRef{Cluster: "prod-1", Namespace: "shop", Kind: "Deployment", Name: name}
	d := model.WorkloadDetail{Workload: model.Workload{WorkloadRef: ref, Env: "prod", Exposure: model.ExposureNone,
		Containers: []model.WorkloadContainer{{Name: "app", Image: image, Digest: digest, Origin: o}}}}
	for _, f := range fs {
		f.Workloads = []model.AffectedContainer{{WorkloadRef: ref, Container: "app", Image: image, Digest: digest, Exposure: f.Exposure}}
		d.Findings = append(d.Findings, f)
	}
	return d
}

func summary(ts []Task) []string {
	var out []string
	for _, t := range ts {
		out = append(out, fmt.Sprintf("%s %s %s: %s", t.Kind, t.Repo, t.Image, strings.Join(t.Workloads(), " ")))
	}
	return out
}

// One task is one pull request: per source repository, or per image in the
// manifests.
func TestTasks(t *testing.T) {
	checkout := func(guessed bool) *model.ImageOrigin {
		return &model.ImageOrigin{FirstParty: true, Repo: "acme/checkout", Revision: "abcdef1", Guessed: guessed}
	}
	nginx := &model.ImageOrigin{Repo: "nginx/nginx"}
	high, critical, kev, pinned, public := finding("CVE-HIGH", "2"), finding("CVE-CRIT", "2"), finding("CVE-KEV", "2"), finding("CVE-PIN", "2"), finding("CVE-PUBLIC", "2")
	critical.Severity, kev.KEV, kev.Severity, public.Exposure = model.Critical, true, model.Low, model.ExposureInternet
	pinned.Promotion = []model.PromotionHint{{Env: "test", Image: "ghcr.io/acme/web:2", Digest: "sha256:web2"}}
	nofix := finding("CVE-NOFIX")
	env := []model.WorkloadDetail{
		deployed("api", "ghcr.io/acme/api:1", "sha256:api", checkout(true), high),
		deployed("worker", "ghcr.io/acme/worker:1", "sha256:worker", checkout(false), public),
		deployed("web", "ghcr.io/acme/web:1", "sha256:web", checkout(false), pinned),
		deployed("edge", "nginx:1.25", "sha256:nginx", nginx, critical),
		deployed("cache", "nginx:1.24", "sha256:nginx124", nginx, high, kev),
		deployed("quiet", "redis:7", "sha256:redis", nil, nofix),
	}
	ts := Tasks(slices.Values(env), "prod", Todo, settings)
	want := []string{
		"bump acme/gitops nginx: shop/cache shop/edge",
		"source acme/checkout : shop/api shop/worker",
		"pin acme/gitops ghcr.io/acme/web: shop/web",
	}
	if got := summary(ts); !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	for i, p := range []Priority{{true, model.Low, "none"}, {false, model.High, "internet"}, {false, model.High, "none"}} {
		if ts[i].Priority != p || ts[i].Priority.Urgent() != (i == 0) {
			t.Errorf("%s: priority %+v, want %+v", ts[i].Kind, ts[i].Priority, p)
		}
	}
	if src := ts[1]; src.Guessed || src.Upstream != "" || ts[0].Upstream != "nginx/nginx" || ts[2].Changes[0].Promote.Digest != "sha256:web2" || src.Changes[0].GitOpsPath != "prod-1/shop/" {
		t.Errorf("%+v", ts)
	}

	// The ID is the one of what runs: not of what is found in it, nor of the order.
	ids := func(env []model.WorkloadDetail, name string, scope Scope) []string {
		var out []string
		for _, x := range Tasks(slices.Values(env), name, scope, settings) {
			if !regexp.MustCompile(`^fx_[0-9a-f]{16}$`).MatchString(x.ID) {
				t.Errorf("id %s", x.ID)
			}
			out = append(out, x.ID)
		}
		slices.Sort(out)
		return out
	}
	before := ids(env, "prod", Todo)
	more := slices.Clone(env)
	more[0] = deployed("api", "ghcr.io/acme/api:1", "sha256:api", checkout(true), high, critical)
	slices.Reverse(more)
	if got := ids(more, "prod", Todo); !slices.Equal(got, before) {
		t.Errorf("after a new CVE: %v, was %v", got, before)
	}
	redeployed := slices.Clone(env)
	redeployed[0] = deployed("api", "ghcr.io/acme/api:2", "sha256:api2", checkout(true), high)
	if got := ids(redeployed, "prod", Todo); len(got) != 3 || slices.Equal(got, before) || !slices.Contains(got, ts[0].ID) || slices.Contains(got, ts[1].ID) {
		t.Errorf("after a deployment: %v, was %v", got, before)
	}
	for _, other := range [][]string{ids(env, "test", Todo), ids(env, "prod", Fixable)} {
		if slices.ContainsFunc(other, func(id string) bool { return slices.Contains(before, id) }) {
			t.Errorf("an ID shared by two envs or scopes: %v %v", before, other)
		}
	}
	if got := Tasks(slices.Values(env[5:]), "prod", Todo, settings); got == nil || len(got) != 0 {
		t.Errorf("without a fix: %v", got)
	}
	// Without a GitOps repository, the work is still there.
	if got := Tasks(slices.Values(env[3:4]), "prod", Todo, Settings{}); len(got) != 1 || got[0].Repo != "" || !strings.Contains(TaskPrompt(got[0], Settings{}, "", at), "One pull request on the repository of the manifests.") {
		t.Errorf("%+v", got)
	}
}

func TestUrgent(t *testing.T) {
	for _, tc := range []struct {
		p    Priority
		want bool
	}{
		{Priority{true, model.Low, "none"}, true}, {Priority{false, model.Critical, "internet"}, true},
		{Priority{false, model.Critical, "internal"}, false}, {Priority{false, model.High, "internet"}, false},
	} {
		if tc.p.Urgent() != tc.want {
			t.Errorf("%+v: %v", tc.p, !tc.want)
		}
	}
}

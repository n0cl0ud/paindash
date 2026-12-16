package view

import (
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

func TestOrigin(t *testing.T) {
	const ecr = "123456789012.dkr.ecr.us-east-1.amazonaws.com/"
	ours := FirstParty{Owners: []string{"acme"}, Registries: []string{"GHCR.io"}, Mirrors: []string{ecr + "ghcr/"}}
	if err := ours.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		image, source, revision string
		want                    model.ImageOrigin
	}{
		{"ghcr.io/acme/paindash:7f0c839@sha256:fffe", "https://github.com/acme/paindash", "7F0C8394",
			model.ImageOrigin{FirstParty: true, Repo: "acme/paindash", Revision: "7f0c8394"}},
		// Through the ECR pull-through cache, monorepo image, ".git" suffix.
		{ecr + "ghcr/acme/store-backend:v1.2.0", "https://github.com/acme/store.git", "",
			model.ImageOrigin{FirstParty: true, Repo: "acme/store"}},
		// Label that lost its owner.
		{"ghcr.io/acme/www-acme-example-backend:v1", "https://github.com//www.acme.example", "abc1234",
			model.ImageOrigin{FirstParty: true, Repo: "acme/www.acme.example", Revision: "abc1234"}},
		// No label, or one pointing outside our owners: guessed from the image.
		{"ghcr.io/acme/tools/build-agent:1.0", "", "abc1234",
			model.ImageOrigin{FirstParty: true, Repo: "acme/tools", Guessed: true}},
		{"ghcr.io/acme/forked-tool:v1.0.0", "https://github.com/upstream/forked-tool", "",
			model.ImageOrigin{FirstParty: true, Repo: "acme/forked-tool", Guessed: true}},
		// Third-party: the label is the upstream project, never ours to edit.
		{ecr + "ghcr/upstream/controller:v1.0.0", "https://github.com/upstream/controller", "0123456789abcdef0123456789abcdef01234567",
			model.ImageOrigin{Repo: "upstream/controller", Revision: "0123456789abcdef0123456789abcdef01234567"}},
		{"quay.io/prometheus/prometheus:v3.0.0", "", "", model.ImageOrigin{}},
		{"nginx:1.27", "https://gitlab.com/x/y", "", model.ImageOrigin{}},
		{"docker.io/library/redis:7", "https://github.com/docker-library", "", model.ImageOrigin{}},
		{"ghcr.io/acme/x:1", "javascript:alert(1)", "", model.ImageOrigin{FirstParty: true, Repo: "acme/x", Guessed: true}},
		// Our path on a registry where anybody can have it: no repo is guessed.
		{"registry.example:5000/acme/x:1", "", "", model.ImageOrigin{}},
		{"docker.io/acme/x:1", "", "", model.ImageOrigin{}},
		{"acme/x:1", "", "", model.ImageOrigin{}},
		{"ghcr.io.example/acme/x:1", "", "", model.ImageOrigin{}},
		{ecr + "acme/x:1", "", "", model.ImageOrigin{}},
		{ecr + "ghcr-evil/acme/x:1", "", "", model.ImageOrigin{}},
		{ecr + "quay/acme/x:1", "", "", model.ImageOrigin{}},
		{"ghcr.io/somebody/acme/x:1", "", "", model.ImageOrigin{}},
		{ecr + "ghcr/somebody/acme:1", "", "", model.ImageOrigin{}},
		{"ghcr.io/acme", "", "", model.ImageOrigin{}},
	} {
		if got := Origin(tc.image, tc.source, tc.revision, ours); got != tc.want {
			t.Errorf("%s (%s): got %+v, want %+v", tc.image, tc.source, got, tc.want)
		}
	}
}

// Images that look like ours from places that are not listed, to tell once.
func TestUnlisted(t *testing.T) {
	ours := FirstParty{Owners: []string{"acme"}, Registries: []string{"ghcr.io"}, Mirrors: []string{"cache.example/ghcr"}}
	for image, want := range map[string]string{
		"ghcr.io/acme/x:1":                  "",
		"cache.example/ghcr/acme/x:1":       "",
		"cache.example/hub/library/redis:1": "",
		"cache.example/other/acme/x:1":      "cache.example/other",
		"cache.example/acme/x@sha256:ab":    "cache.example",
		"acme/x:1":                          "docker.io",
		"nginx":                             "",
	} {
		if got, ok := ours.Unlisted(image); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", image, got, ok, want)
		}
	}
}

func TestFirstPartyValidate(t *testing.T) {
	for _, bad := range []FirstParty{
		{Registries: []string{"https://ghcr.io"}}, {Registries: []string{"ghcr.io/acme"}}, {Registries: []string{""}},
		{Mirrors: []string{"https://cache.example/ghcr"}}, {Mirrors: []string{"cache.example//ghcr"}}, {Mirrors: []string{"/ghcr"}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	good := FirstParty{Registries: []string{"localhost:5000"}, Mirrors: []string{"Cache.Example:8443/a/b_c/"}}
	if err := good.Validate(); err != nil || good.Mirrors[0] != "cache.example:8443/a/b_c" {
		t.Errorf("%+v %v", good, err)
	}
}

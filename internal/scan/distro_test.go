package scan

import (
	"encoding/json"
	"testing"
)

func TestDistribution(t *testing.T) {
	for _, tc := range []struct {
		distro, name string
		version      string // given to grype
	}{
		{`{"id":"debian","versionID":"11.7","prettyName":"Debian GNU/Linux 11 (bullseye)"}`, "debian 11.7", "11"},
		{`{"id":"debian","versionID":"12"}`, "debian 12", "12"},
		{`{"id":"almalinux","versionID":"8.6"}`, "almalinux 8.6", "8"},
		{`{"id":"ubuntu","versionID":"20.04"}`, "ubuntu 20.04", "20.04"}, // dated by minor version
		{`{"id":"alpine","versionID":"3.14.0"}`, "alpine 3.14.0", "3.14.0"},
		{`{"id":"wolfi","versionID":"20230201"}`, "wolfi 20230201", "20230201"},
		{`{"id":"arch"}`, "arch", ""},
		{`{}`, "", ""},
	} {
		sbom := []byte(`{"artifacts":[{"id":"a"}],"distro":` + tc.distro + `,"schema":{"version":"16"}}`)
		name, out, err := distribution(sbom)
		if err != nil || name != tc.name {
			t.Errorf("%s: %q %v", tc.distro, name, err)
		}
		var doc struct {
			Artifacts []struct{ ID string }
			Schema    struct{ Version string }
			Distro    struct{ VersionID, PrettyName string }
		}
		if err := json.Unmarshal(out, &doc); err != nil || doc.Distro.VersionID != tc.version || len(doc.Artifacts) != 1 || doc.Schema.Version != "16" {
			t.Errorf("%s: matched as %s (%v)", tc.distro, out, err)
		}
	}
	if _, _, err := distribution([]byte("not json")); err == nil {
		t.Error("accepted garbage")
	}
}

func TestEndOfLifeAlert(t *testing.T) {
	for doc, want := range map[string]bool{
		`{"matches":[],"alertsByPackage":[{"package":{"name":"a"},"alerts":[{"type":"distro-eol","message":"..."}]}]}`: true,
		`{"matches":[],"alertsByPackage":[{"package":{"name":"a"},"alerts":[{"type":"something-else"}]}]}`:             false,
		`{"matches":[]}`: false,
	} {
		if res, err := ParseGrype([]byte(doc), nil); err != nil || res.DistroEOL != want {
			t.Errorf("%s: %v %v", doc, res.DistroEOL, err)
		}
	}
}

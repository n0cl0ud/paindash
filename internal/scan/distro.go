package scan

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// majorReleases are the distributions whose images give a minor version
// (Debian 11.7, from /etc/debian_version) while grype dates their end of life
// by major version only: it finds no date for 11.7. Their vulnerabilities are
// matched by major version anyway, so dropping the minor changes nothing else.
var majorReleases = []string{"debian", "almalinux", "ol"}

// distribution names the distribution recorded in a syft JSON SBOM, e.g.
// "debian 11.7" ("" without one), and returns the SBOM to match, in which
// grype recognizes the release.
func distribution(sbom []byte) (name string, out []byte, err error) {
	var doc struct {
		Distro struct {
			ID        string `json:"id"`
			VersionID string `json:"versionID"`
		} `json:"distro"`
	}
	if err := json.Unmarshal(sbom, &doc); err != nil {
		return "", nil, fmt.Errorf("parse sbom: %w", err)
	}
	id, version := label(doc.Distro.ID), label(doc.Distro.VersionID)
	name = strings.TrimSpace(id + " " + version)
	major, _, minor := strings.Cut(version, ".")
	if !minor || !slices.Contains(majorReleases, id) {
		return name, sbom, nil
	}
	var raw, distro map[string]json.RawMessage
	if err := json.Unmarshal(sbom, &raw); err != nil {
		return "", nil, err
	}
	if err := json.Unmarshal(raw["distro"], &distro); err != nil {
		return "", nil, err
	}
	distro["versionID"], _ = json.Marshal(major)
	raw["distro"], _ = json.Marshal(distro)
	out, err = json.Marshal(raw)
	return name, out, err
}

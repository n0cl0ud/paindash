package scan

import (
	"encoding/json"
	"slices"
	"strings"
)

// majorReleases are the distributions whose images give a minor version
// (Debian 11.7, from /etc/debian_version) while grype dates their end of life
// by major version only: it finds no date for 11.7. Their vulnerabilities are
// matched by major version anyway, so dropping the minor changes nothing else.
var majorReleases = []string{"debian", "almalinux", "ol"}

// distribution names the distribution of the image, e.g. "debian 11.7" (""
// without one), and gives grype a release that it recognizes.
func (d *document) distribution() string {
	var distro struct {
		ID        string `json:"id"`
		VersionID string `json:"versionID"`
	}
	if json.Unmarshal(d.fields["distro"], &distro) != nil {
		return ""
	}
	id, version := label(distro.ID), label(distro.VersionID)
	if major, _, minor := strings.Cut(version, "."); minor && slices.Contains(majorReleases, id) {
		var fields map[string]json.RawMessage
		if json.Unmarshal(d.fields["distro"], &fields) == nil {
			fields["versionID"], _ = json.Marshal(major)
			d.fields["distro"], _ = json.Marshal(fields)
			d.changed = true
		}
	}
	return strings.TrimSpace(id + " " + version)
}

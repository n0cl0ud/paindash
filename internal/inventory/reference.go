package inventory

import (
	"maps"
	"strings"

	"github.com/n0cl0ud/paindash/internal/scan"
)

// Why a container is left out of the inventory. One that has not started yet
// has no image ID: it is not counted.
const (
	SkippedNoDigest = "no_digest" // an ID, but not of a manifest: nothing to pull
	SkippedInvalid  = "invalid"   // not a reference
	SkippedRegistry = "registry"  // not one of Prometheus.Registries
)

// parseImageID extracts the manifest digest and a pullable reference from
// kube-state-metrics' image_id ("repo@sha256:...", possibly prefixed with
// docker-pullable://), or tells why there is none. A bare "sha256:..." is an
// image config ID on some runtimes, not a manifest digest, so we only trust it
// via image_spec.
func parseImageID(imageID, imageSpec string) (digest, ref, skipped string) {
	ref = strings.TrimPrefix(imageID, "docker-pullable://")
	if !strings.Contains(ref, "@") {
		if ref = imageSpec; !strings.Contains(ref, "@") {
			if imageID == "" {
				return "", "", ""
			}
			return "", "", SkippedNoDigest
		}
	}
	digest, ok := scan.Digest(ref)
	if !ok {
		return "", "", SkippedInvalid
	}
	return digest, ref, ""
}

// Skipped counts the containers left out of the last snapshot, by reason.
func (t *Prometheus) Skipped() map[string]int {
	m := t.skipped.Load()
	if m == nil {
		return nil
	}
	return maps.Clone(*m)
}

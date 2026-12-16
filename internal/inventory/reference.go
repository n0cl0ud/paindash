package inventory

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"strings"
)

// The grammar of OCI references, with a digest
// (github.com/distribution/reference): they come from metrics that others can
// write, and tell syft which host to connect to.
var referenceRe = regexp.MustCompile(`^(?:` + host + `/)?` + component + `(?:/` + component + `)*(?::\w[\w.-]{0,127})?@(sha256:[0-9a-f]{64})$`)

const (
	label     = `[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?`
	host      = `(?:` + label + `(?:\.` + label + `)*|\[[a-fA-F0-9:]+\])(?::[0-9]+)?`
	component = `[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*`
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
	m := referenceRe.FindStringSubmatch(ref)
	if m == nil || len(ref) > 512 {
		return "", "", SkippedInvalid
	}
	return m[1], ref, ""
}

// allowed tells whether a reference is of one of the registries listed, when
// there are some: a host, with wildcards, and maybe the start of a path.
func allowed(registries []string, ref string) bool {
	if len(registries) == 0 {
		return true
	}
	name, _, _ := strings.Cut(ref, "@")
	h, p, ok := strings.Cut(name, "/")
	if !ok || !strings.ContainsAny(h, ".:") && h != "localhost" {
		h, p = "docker.io", name
	}
	for _, r := range registries {
		rh, rp, sub := strings.Cut(strings.TrimRight(r, "/"), "/")
		if ok, _ := path.Match(strings.ToLower(rh), strings.ToLower(h)); ok && (!sub || strings.HasPrefix(p, rp+"/")) {
			return true
		}
	}
	return false
}

// ValidateRegistries refuses entries that could never match, such as a URL.
func ValidateRegistries(registries []string) error {
	for _, r := range registries {
		h, p, sub := strings.Cut(strings.TrimRight(r, "/"), "/")
		if _, err := path.Match(h, ""); err != nil || h == "" || strings.HasSuffix(h, ":") || sub && (p == "" || strings.HasPrefix(p, "/")) {
			return fmt.Errorf("%q: want a registry host, such as ghcr.io, or the start of its paths, such as ghcr.io/acme", r)
		}
	}
	return nil
}

// Skipped counts the containers left out of the last snapshot, by reason.
func (t *Prometheus) Skipped() map[string]int {
	m := t.skipped.Load()
	if m == nil {
		return nil
	}
	return maps.Clone(*m)
}

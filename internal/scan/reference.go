package scan

import (
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"strings"
)

// The grammar of OCI references, with a digest
// (github.com/distribution/reference): they come from metrics that others can
// write, and tell syft which host to connect to.
var referenceRe = regexp.MustCompile(`^(?:` + refHost + `/)?` + refComponent + `(?:/` + refComponent + `)*(?::\w[\w.-]{0,127})?@(sha256:[0-9a-f]{64})$`)

const (
	dnsLabel     = `[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?`
	refHost      = `(?:` + dnsLabel + `(?:\.` + dnsLabel + `)*|\[[a-fA-F0-9:]+\])(?::[0-9]+)?`
	refComponent = `[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*`
)

// Digest returns the manifest digest of a reference, the only kind that syft
// is given: ok is false for anything else.
func Digest(ref string) (digest string, ok bool) {
	m := referenceRe.FindStringSubmatch(ref)
	if m == nil || len(ref) > 512 {
		return "", false
	}
	return m[1], true
}

// Allowed tells whether a reference is of one of the registries listed, when
// there are some: a host, with wildcards, and maybe the start of a path. With no
// list, every registry is but the ones of the pod itself and of its link (cloud
// metadata): no cluster pulls from there what paindash could read too, and
// whoever can write metrics chooses where syft connects.
func Allowed(registries []string, ref string) bool {
	h, p := registryOf(ref)
	if len(registries) == 0 {
		return !local(h)
	}
	for _, r := range registries {
		rh, rp, sub := strings.Cut(strings.TrimRight(r, "/"), "/")
		if ok, _ := path.Match(strings.ToLower(rh), strings.ToLower(h)); ok && (!sub || strings.HasPrefix(p, rp+"/")) {
			return true
		}
	}
	return false
}

// registryOf cuts a reference: its registry, host or host:port, and the path of
// the image there.
func registryOf(ref string) (registry, path string) {
	name, _, _ := strings.Cut(ref, "@")
	h, p, ok := strings.Cut(name, "/")
	if !ok || !strings.ContainsAny(h, ".:") && !strings.EqualFold(h, "localhost") {
		return "docker.io", name
	}
	return h, p
}

// local tells whether a registry, host or host:port, is the pod or its link.
func local(registry string) bool {
	host := registry
	if h, _, err := net.SplitHostPort(registry); err == nil {
		host = h
	}
	host = canonical(strings.Trim(host, "[]"))
	a, err := netip.ParseAddr(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || err == nil && reachOf(a) == never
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

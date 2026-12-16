package view

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/n0cl0ud/paindash/internal/model"
)

var (
	repoNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	revisionRe = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
)

// FirstParty tells the images built in-house: <registry>/<owner>/<name>, for
// one of our GitHub owners, on a registry where only they can push that path.
type FirstParty struct {
	Owners     []string
	Registries []string // hosts, e.g. ghcr.io
	Mirrors    []string // host and path prefixes of their pull-through caches, e.g. cache.example/ghcr
}

var (
	hostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?$`)
	mirrorRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?(/[a-z0-9._-]+)*$`)
)

// Validate normalizes the hosts and prefixes, and refuses what could never be
// the start of an image reference, such as a URL.
func (fp *FirstParty) Validate() error {
	for i, h := range fp.Registries {
		if fp.Registries[i] = strings.ToLower(h); !hostRe.MatchString(fp.Registries[i]) {
			return fmt.Errorf("registry %q: want a host, such as ghcr.io", h)
		}
	}
	for i, m := range fp.Mirrors {
		if fp.Mirrors[i] = strings.TrimRight(strings.ToLower(m), "/"); !mirrorRe.MatchString(fp.Mirrors[i]) {
			return fmt.Errorf("prefix %q: want a host and a path, such as cache.example/ghcr", m)
		}
	}
	return nil
}

// split returns the owner and the name of an image of ours, "" for the others.
func (fp FirstParty) split(image string) (owner, name string) {
	host, path := splitImage(image)
	if !slices.Contains(fp.Registries, host) {
		ref := host + "/" + strings.Join(path, "/")
		i := slices.IndexFunc(fp.Mirrors, func(m string) bool { return strings.HasPrefix(ref, m+"/") })
		if i < 0 {
			return "", ""
		}
		path = strings.Split(strings.TrimPrefix(ref, fp.Mirrors[i]+"/"), "/")
	}
	if i := fp.owner(path[0]); i >= 0 && len(path) > 1 {
		return fp.Owners[i], path[1]
	}
	return "", ""
}

func (fp FirstParty) owner(segment string) int {
	return slices.IndexFunc(fp.Owners, func(o string) bool { return strings.EqualFold(o, segment) })
}

// Unlisted returns where an image with the name of one of our owners comes
// from, when that place is not listed: a pull-through cache to declare, or
// somebody else's registry.
func (fp FirstParty) Unlisted(image string) (prefix string, ok bool) {
	if owner, _ := fp.split(image); owner != "" {
		return "", false
	}
	host, path := splitImage(image)
	for i := 0; i < 2 && i+1 < len(path); i++ {
		if fp.owner(path[i]) >= 0 {
			return strings.Join(append([]string{host}, path[:i]...), "/"), true
		}
	}
	return "", false
}

// Origin tells where to fix an image. The place it is pulled from decides
// whether it is first-party, never its labels nor the rest of its path, so
// that a third-party image never sends anyone to edit a repo. The source repo
// then comes from the OCI source label if it is one of ours, else is guessed
// from the image name. For a third-party image, the label names the upstream
// project.
func Origin(image, source, revision string, fp FirstParty) model.ImageOrigin {
	var o model.ImageOrigin
	owner, name := fp.split(image)
	o.FirstParty = owner != ""

	repoOwner, repoName := githubRepo(source)
	if repoOwner == "" {
		repoOwner = owner // "https://github.com//name": the owner got lost
	}
	ours := fp.owner(repoOwner) >= 0
	if repoOwner != "" && repoName != "" && (ours || !o.FirstParty) {
		o.Repo = repoOwner + "/" + repoName
		if r := strings.ToLower(revision); revisionRe.MatchString(r) {
			o.Revision = r
		}
	} else if o.FirstParty {
		o.Repo, o.Guessed = owner+"/"+name, true
	}
	return o
}

// splitImage splits an image reference into its registry host and repository
// path, without the tag and digest: "ghcr.io/acme/x:1" -> ghcr.io, [acme x].
func splitImage(image string) (host string, path []string) {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	parts := strings.Split(image, "/")
	last := parts[len(parts)-1]
	if i := strings.Index(last, ":"); i >= 0 {
		parts[len(parts)-1] = last[:i]
	}
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		return strings.ToLower(parts[0]), parts[1:]
	}
	return "docker.io", parts
}

// githubRepo extracts the owner and name of a GitHub repo URL. owner is ""
// when the URL lost it ("https://github.com//name"), both are "" when it is
// not a GitHub repo URL.
func githubRepo(source string) (owner, name string) {
	u, err := url.Parse(source)
	if err != nil || !strings.EqualFold(strings.TrimPrefix(u.Host, "www."), "github.com") {
		return "", ""
	}
	var segs []string
	for _, s := range strings.Split(u.Path, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	switch {
	case len(segs) >= 2:
		owner, name = segs[0], segs[1]
	case len(segs) == 1 && strings.HasPrefix(u.Path, "//"):
		name = segs[0]
	default:
		return "", ""
	}
	name = strings.TrimSuffix(name, ".git")
	if !repoNameRe.MatchString(name) || owner != "" && !repoNameRe.MatchString(owner) {
		return "", ""
	}
	return owner, name
}

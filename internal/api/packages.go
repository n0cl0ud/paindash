package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/versions"
)

// v1Package is a package that runs somewhere, whether it has a vulnerability
// or not.
type v1Package struct {
	Name     string             `json:"name"`
	Type     string             `json:"type"`
	Versions []v1PackageVersion `json:"versions"` // oldest first
}

type v1PackageVersion struct {
	Version   string   `json:"version"`
	Envs      []string `json:"envs"`
	Images    int      `json:"images"`
	Workloads int      `json:"workloads"`
	// Containers are listed for a package asked by its name.
	Containers []v1PackageContainer `json:"containers,omitempty"`
}

type v1PackageContainer struct {
	Env string `json:"env"`
	model.WorkloadRef
	Container string   `json:"container"`
	Image     string   `json:"image"`
	Digest    string   `json:"digest"`
	Exposure  string   `json:"exposure"`
	Locations []string `json:"locations"` // in the image, the first ones
}

// v1Packages looks a package up in what runs, in every env or in ?env=, under
// a scope: ?q= for the names that contain a text, ?name= for that very one and
// the containers that have it.
func (s *Server) v1Packages(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.load(w, r)
	if !ok {
		return
	}
	p := r.URL.Query()
	q, name, env := strings.TrimSpace(p.Get("q")), strings.TrimSpace(p.Get("name")), p.Get("env")
	sc, err := parseScope(p)
	switch text := q + name; {
	case err != nil:
	case (q == "") == (name == ""):
		err = errors.New("want either q, a part of the name of a package, or name, the whole of it")
	case !utf8.ValidString(text) || strings.ContainsRune(text, 0):
		err = errors.New("not a name")
	case utf8.RuneCountInString(q) == 1:
		err = errors.New("q takes 2 characters at least")
	case len(text) > 512:
		err = errors.New("q and name take 512 characters at most")
	case env != "":
		if _, known := s.env(r, ds); !known {
			err = fmt.Errorf("unknown env %q", env)
		}
	}
	if err != nil {
		badRequest(w, err)
		return
	}

	// The images of the caller: nothing is searched in the others.
	running := map[string][]model.Container{}
	var digests []string
	for _, c := range sc.apply(ds).Containers {
		if env != "" && c.Env != env {
			continue
		}
		if running[c.Digest] == nil {
			digests = append(digests, c.Digest)
		}
		running[c.Digest] = append(running[c.Digest], c)
	}
	var hits []store.PackageHit
	var total int
	if name != "" {
		hits, err = s.Store.PackagesNamed(r.Context(), digests, name)
	} else {
		hits, total, err = s.Store.SearchPackages(r.Context(), digests, q, intParam(p.Get("limit"), 100, 1000))
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	unknown, err := s.Store.WithoutPackages(r.Context(), digests)
	if err != nil {
		s.fail(w, err)
		return
	}

	items := []v1Package{}
	for _, h := range hits {
		if n := len(items); n == 0 || items[n-1].Name != h.Name || items[n-1].Type != h.Type {
			items = append(items, v1Package{Name: h.Name, Type: h.Type})
		}
		last := &items[len(items)-1]
		last.Versions = append(last.Versions, s.packageVersion(h, running))
	}
	for _, x := range items {
		slices.SortStableFunc(x.Versions, func(a, b v1PackageVersion) int { return versions.Compare(a.Version, b.Version) })
	}
	if name != "" {
		total = len(items)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "imagesNotSearched": unknown})
}

func (s *Server) packageVersion(h store.PackageHit, running map[string][]model.Container) v1PackageVersion {
	v := v1PackageVersion{Version: h.Version, Images: len(h.Digests)}
	type place struct {
		env string
		ref model.WorkloadRef
	}
	workloads, envs := map[place]bool{}, map[string]bool{}
	for i, d := range h.Digests {
		for _, c := range running[d] {
			workloads[place{c.Env, c.WorkloadRef}], envs[c.Env] = true, true
			if h.Locations != nil {
				v.Containers = append(v.Containers, v1PackageContainer{c.Env, c.WorkloadRef, c.Container, c.Image, d, model.WiderExposure(model.ExposureNone, c.Exposure), nonNilStrings(h.Locations[i])})
			}
		}
	}
	v.Workloads = len(workloads)
	// In the order of the switcher, then the ones that only the inventory knows.
	for _, e := range s.Envs {
		if envs[e] {
			v.Envs = append(v.Envs, e)
			delete(envs, e)
		}
	}
	var rest []string
	for e := range envs {
		rest = append(rest, e)
	}
	slices.Sort(rest)
	v.Envs = append(v.Envs, rest...)
	slices.SortStableFunc(v.Containers, func(a, b v1PackageContainer) int {
		if a.Env != b.Env {
			return slices.Index(v.Envs, a.Env) - slices.Index(v.Envs, b.Env)
		}
		return strings.Compare(a.Cluster+"\x00"+a.Namespace+"\x00"+a.Name+"\x00"+a.Kind+"\x00"+a.Container+"\x00"+a.Digest, b.Cluster+"\x00"+b.Namespace+"\x00"+b.Name+"\x00"+b.Kind+"\x00"+b.Container+"\x00"+b.Digest)
	})
	return v
}

package view

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/n0cl0ud/paindash/internal/model"
)

// VEXProduct is what an OpenVEX statement is about: a package, or the packages
// of an image.
type VEXProduct struct {
	ID            string
	Subcomponents []string
}

// VEXProducts names what an exception covers the way scanners do, so that they
// can apply the export to the images of a registry:
//   - for all workloads, the package itself, in any image;
//   - for some, the images that only run there, with the package in them;
//   - an image that also runs elsewhere is not excused there: the package, with
//     the scope as qualifiers that no scanner matches, for the reader.
func VEXProducts(ds *model.Dataset, e model.Exception) []VEXProduct {
	type image struct {
		purls     []string
		elsewhere bool
	}
	images := map[string]*image{} // by purl of the image
	var packages []string
	for _, c := range ds.Containers {
		purls, versions := map[string][]string{}, map[string][]string{} // by type of package
		for _, r := range ds.Findings[c.Digest] {
			if r.VulnID == e.VulnID && r.Pkg.Name == e.Package {
				purls[r.Pkg.Type] = append(purls[r.Pkg.Type], r.Pkg.PURL)
				versions[r.Pkg.Type] = append(versions[r.Pkg.Type], r.Pkg.Version)
			}
		}
		for typ, ps := range purls {
			id := imagePURL(c.Ref, c.Digest)
			im := images[id]
			if im == nil {
				im = &image{}
				images[id] = im
			}
			if !e.Covers(e.VulnID, e.Package, model.AffectedContainer{WorkloadRef: c.WorkloadRef, Container: c.Container, Versions: versions[typ]}) {
				im.elsewhere = true
				continue
			}
			for _, p := range ps {
				im.purls = appendUnique(im.purls, packagePURL(p, true))
				packages = appendUnique(packages, packagePURL(p, e.MaxVersion != ""))
			}
		}
	}
	slices.Sort(packages)
	if len(packages) == 0 { // nothing runs with it
		packages = []string{"pkg:generic/" + url.PathEscape(e.Package)}
	}
	var out []VEXProduct
	if e.Namespace == "" {
		for _, p := range packages {
			out = append(out, VEXProduct{ID: p})
		}
		return out
	}
	partly := false
	for id, im := range images {
		if im.elsewhere {
			partly = partly || len(im.purls) > 0
			continue
		}
		slices.Sort(im.purls)
		out = append(out, VEXProduct{ID: id, Subcomponents: im.purls})
	}
	slices.SortFunc(out, func(a, b VEXProduct) int { return strings.Compare(a.ID, b.ID) })
	if partly || len(out) == 0 {
		q := "?k8s-namespace=" + url.QueryEscape(e.Namespace)
		if e.Workload != "" {
			q += "&k8s-workload=" + url.QueryEscape(e.Workload)
		}
		if e.Container != "" {
			q += "&k8s-container=" + url.QueryEscape(e.Container)
		}
		for _, p := range packages {
			out = append(out, VEXProduct{ID: p + q})
		}
	}
	return out
}

// imagePURL names an image by its digest.
func imagePURL(ref, digest string) string {
	host, path := splitImage(ref)
	if host == "docker.io" && len(path) == 1 {
		path = []string{"library", path[0]}
	}
	return fmt.Sprintf("pkg:oci/%s@%s?repository_url=%s", strings.ToLower(path[len(path)-1]), strings.ReplaceAll(digest, ":", "%3A"), host+"/"+strings.Join(path, "/"))
}

// packagePURL is the purl of a package without its qualifiers (architecture,
// distribution), and without its version when any will do.
func packagePURL(purl string, versioned bool) string {
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		purl = purl[:i]
	}
	if at := strings.LastIndex(purl, "@"); !versioned && at > strings.LastIndex(purl, "/") {
		purl = purl[:at]
	}
	return purl
}

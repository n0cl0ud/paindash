package scan

import (
	"encoding/json"
	"slices"
)

// RulesVersion changes whenever the SBOM pruning or matching rules change, so
// that the stored SBOMs get rematched once with the new rules.
const RulesVersion = "5"

// SBOMVersion changes when the matching uses something more of the SBOMs. The
// stored ones that lack it (Outdated) are made again, once.
//
//	2: the functions that Go binaries link
const SBOMVersion = 2

// Outdated tells whether an SBOM made before SBOMVersion lacks something:
// only the ones with Go binaries do.
func Outdated(sbom []byte) bool {
	d, err := decode(sbom)
	return err == nil && slices.ContainsFunc(d.packages, func(p sbomPackage) bool { return p.FoundBy == goBinaries })
}

const (
	goBinaries = "go-module-binary-cataloger"
	goModule   = "go-module" // the type of their packages
)

// Catalogers that identify a binary from build metadata embedded by its
// toolchain: exact module versions, unlike the binary classifier.
var buildInfoCatalogers = map[string]bool{
	goBinaries:                         true,
	"cargo-auditable-binary-cataloger": true,
}

// pruneShadowedBinaries drops the packages the binary classifier guessed for
// files that a build-info cataloger already identified, and returns how many.
// The classifier pattern-matches version strings and can pick the wrong one,
// such as "traefik 1.24.4" (the Go toolchain version) for a traefik v3 binary,
// which then matches dozens of traefik 1.x CVEs.
func (d *document) pruneShadowedBinaries() int {
	identified := map[string]bool{}
	for _, p := range d.packages {
		if buildInfoCatalogers[p.FoundBy] {
			for _, l := range p.Locations {
				identified[l.Path] = true
			}
		}
	}
	dropped := map[string]bool{}
	packages, raw := d.packages[:0], d.raw[:0]
	for i, p := range d.packages {
		shadowed := p.FoundBy == "binary-classifier-cataloger" && len(p.Locations) > 0
		for _, l := range p.Locations {
			shadowed = shadowed && identified[l.Path]
		}
		if shadowed {
			dropped[p.ID] = true
			continue
		}
		packages, raw = append(packages, p), append(raw, d.raw[i])
	}
	if len(dropped) == 0 {
		return 0
	}
	d.packages, d.raw, d.changed = packages, raw, true

	var rels []struct {
		Parent string `json:"parent"`
		Child  string `json:"child"`
	}
	var rawRels []json.RawMessage
	if field := d.fields["artifactRelationships"]; json.Unmarshal(field, &rawRels) == nil && json.Unmarshal(field, &rels) == nil {
		keep := rawRels[:0]
		for i, r := range rels {
			if !dropped[r.Parent] && !dropped[r.Child] {
				keep = append(keep, rawRels[i])
			}
		}
		d.fields["artifactRelationships"], _ = json.Marshal(keep)
	}
	return len(dropped)
}

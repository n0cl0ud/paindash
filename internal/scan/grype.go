package scan

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Subset of grype's JSON output (-o json) that paindash uses.
type grypeOutput struct {
	Matches []struct {
		Vulnerability          grypeVuln   `json:"vulnerability"`
		RelatedVulnerabilities []grypeVuln `json:"relatedVulnerabilities"`
		MatchDetails           []struct {
			Found struct {
				MatchedSymbols    []string `json:"matchedSymbols"` // Go binaries
				VersionConstraint string   `json:"versionConstraint"`
			} `json:"found"`
			Fix *struct {
				SuggestedVersion string `json:"suggestedVersion"`
			} `json:"fix"`
		} `json:"matchDetails"`
		Artifact sbomPackage `json:"artifact"`
	} `json:"matches"`
	AlertsByPackage []struct {
		Alerts []struct {
			Type string `json:"type"`
		} `json:"alerts"`
	} `json:"alertsByPackage"`
	Descriptor struct {
		DB map[string]any `json:"db"`
	} `json:"descriptor"`
}

type grypeVuln struct {
	ID          string      `json:"id"`
	DataSource  string      `json:"dataSource"`
	Namespace   string      `json:"namespace"`
	Severity    string      `json:"severity"`
	Description string      `json:"description"`
	URLs        []string    `json:"urls"`
	CVSS        []grypeCVSS `json:"cvss"`
	Fix         struct {
		Versions []string `json:"versions"`
		State    string   `json:"state"`
	} `json:"fix"`
}

type grypeCVSS struct {
	Source  string `json:"source"`
	Version string `json:"version"`
	Metrics struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"metrics"`
}

// cve names a vulnerability, with its other IDs. Advisories such as GHSA-...
// are reported under their CVE alias when there is one, so EPSS and KEV (keyed
// by CVE) apply and the same flaw is not counted twice across ecosystems.
func cve(v grypeVuln, related []grypeVuln) (id string, aliases []string) {
	id, aliases = v.ID, []string{}
	for _, r := range related {
		if r.ID != "" && r.ID != v.ID {
			aliases = append(aliases, r.ID)
		}
	}
	if !strings.HasPrefix(id, "CVE-") {
		for i, a := range aliases {
			if strings.HasPrefix(a, "CVE-") {
				aliases[i], id = id, a
				break
			}
		}
	}
	sort.Strings(aliases)
	return id, aliases
}

// parseGrype converts grype JSON into matches. foundBy maps SBOM package IDs to
// the syft cataloger that found them (nil when unknown); it gives each match
// its identification source. twins are the packages also matched on the version
// of their project (addUpstream): what it finds is about them, and replaces
// what the distribution says of the same vulnerability, in versions of its own.
// unlinked are the Go modules also matched without their functions
// (addUnlinked): what it finds for them alone is not linked, and its advisories
// are returned, for their functions (advisorySymbols).
func parseGrype(data []byte, foundBy map[string]string, twins, unlinked map[string]sbomPackage) (Result, []advisory, error) {
	var out grypeOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return Result{}, nil, fmt.Errorf("parse grype output: %w", err)
	}
	var res Result
	var advisories []advisory
	if t, ok := findBuilt(out.Descriptor.DB); ok {
		res.DBBuilt = t
	}
	for _, p := range out.AlertsByPackage {
		for _, a := range p.Alerts {
			res.DistroEOL = res.DistroEOL || a.Type == "distro-eol"
		}
	}
	type key struct{ vuln, pkg string }
	upstream, linked := map[key]bool{}, map[key]bool{}
	for _, m := range out.Matches {
		id, _ := cve(m.Vulnerability, m.RelatedVulnerabilities)
		if p, ok := twins[m.Artifact.ID]; ok {
			upstream[key{id, p.ID}] = true
		} else if _, ok := unlinked[m.Artifact.ID]; !ok {
			linked[key{id, m.Artifact.ID}] = true
		}
	}
	for _, m := range out.Matches {
		v := m.Vulnerability
		id, aliases := cve(v, m.RelatedVulnerabilities)
		if upstream[key{id, m.Artifact.ID}] {
			continue
		}
		if p, ok := twins[m.Artifact.ID]; ok {
			m.Artifact = p
		}
		p, notLinked := unlinked[m.Artifact.ID]
		if notLinked {
			if linked[key{id, p.ID}] {
				continue // matched with its functions too
			}
			m.Artifact = p
		}

		// The vulnerability is shared by every image that has it: its score and
		// description must be the same whichever package was matched.
		records := append([]grypeVuln{v}, m.RelatedVulnerabilities...)
		best, scored := bestScore(records)
		description := ""
		for _, r := range records {
			if description == "" || strings.HasPrefix(r.Namespace, "nvd:") && r.Description != "" {
				description = r.Description
			}
		}
		url := v.DataSource
		if url == "" && len(v.URLs) > 0 {
			url = v.URLs[0]
		}
		var fixed []string
		target, state := "", model.FixUnknown
		switch v.Fix.State {
		case "fixed":
			if fixed = v.Fix.Versions; len(fixed) > 0 {
				state = model.Fixed
			}
			// grype compares versions by the rules of the ecosystem.
			for _, d := range m.MatchDetails {
				if d.Fix != nil && target == "" {
					target = d.Fix.SuggestedVersion
				}
			}
		case "not-fixed":
			state = model.NotFixed
		case "wont-fix":
			state = model.WontFix
		}
		var symbols []string
		for _, d := range m.MatchDetails {
			symbols = model.MergeSymbols(symbols, d.Found.MatchedSymbols)
		}
		if notLinked {
			a := advisory{match: len(res.Matches), id: v.ID, pkg: m.Artifact.Name}
			if len(m.MatchDetails) > 0 {
				a.constraint = constraintOf(m.MatchDetails[0].Found.VersionConstraint)
			}
			advisories, symbols = append(advisories, a), nil
		}
		location := ""
		if len(m.Artifact.Locations) > 0 {
			location = m.Artifact.Locations[0].Path
		}
		purl := m.Artifact.PURL
		if purl == "" {
			purl = "pkg:generic/" + m.Artifact.Name + "@" + m.Artifact.Version
		}
		vuln := model.Vuln{ID: id, Aliases: aliases, Severity: severityOf(v, best, scored), Description: description, URL: url}
		if scored {
			vuln.CVSS, vuln.CVSSSource, vuln.CVSSScorer = &best.base, best.source, best.scorer
		}
		res.Matches = append(res.Matches, model.Match{
			Vuln:      vuln,
			Pkg:       model.Package{Name: m.Artifact.Name, Version: m.Artifact.Version, Type: m.Artifact.Type, PURL: purl},
			FixedIn:   fixed,
			FixTarget: target,
			FixState:  state,
			Source:    SourceOf(foundBy[m.Artifact.ID], m.Artifact.Type),
			Location:  location,
			Symbols:   symbols,
			NotLinked: notLinked,
		})
	}
	return res, advisories, nil
}

// SourceOf classifies how a package was identified, from the syft cataloger
// that found it, or from its package type when the cataloger is unknown.
func SourceOf(foundBy, pkgType string) string {
	switch {
	case buildInfoCatalogers[foundBy] || foundBy == "elf-binary-package-cataloger":
		return model.SourceBuildInfo
	case foundBy == "binary-classifier-cataloger":
		return model.SourceHeuristic
	case strings.HasSuffix(foundBy, "-db-cataloger"): // apk-db, dpkg-db, rpm-db...
		return model.SourceOS
	case foundBy != "":
		return model.SourceManifest
	}
	switch pkgType {
	case "apk", "deb", "rpm", "alpm", "portage":
		return model.SourceOS
	case "binary":
		return model.SourceHeuristic
	case "":
		return model.SourceUnknown
	}
	return model.SourceManifest
}

// findBuilt looks for the DB build time in grype's JSON. Its location moved
// across DB schema versions (db.built, db.status.built, ...), so search for it.
func findBuilt(m map[string]any) (time.Time, bool) {
	for k, v := range m {
		switch val := v.(type) {
		case string:
			if strings.EqualFold(k, "built") {
				if t, err := time.Parse(time.RFC3339, val); err == nil {
					return t, true
				}
			}
		case map[string]any:
			if t, ok := findBuilt(val); ok {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

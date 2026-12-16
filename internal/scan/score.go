package scan

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/n0cl0ud/paindash/internal/model"
)

// The NVD records carry the scores of several sources: the NVD itself, the
// organization that assigned the CVE (its e-mail or its UUID), and enrichment
// providers, which score CVEs in bulk whoever assigned them.
const nvdSource = "nvd@nist.gov"

var enrichers = []string{
	"134c704f-9b21-4f2e-91b3-4a467353bcc0", // CISA (Vulnrichment)
	"0b0ca135-0b70-47e7-9f44-1890c2a1c46c", // scores the CVEs of every assigner, assigned none of them (grype DB, December 2026)
}

// score is a CVSS base score and who gave it.
type score struct {
	base    float64
	version float64 // of CVSS: 2, 3, 3.1, 4
	source  string  // model.ScoredBy...
	scorer  string  // its name, when the record gives it
}

// bestScore picks the score to show among the records of a match, its own and
// the related ones: from the best-placed source (model.ScorerRank), in the
// latest version of CVSS it used. CVSS 2 comes last, whoever used it: it has
// no critical level. The result does not depend on the package matched, nor on
// the order of the records.
func bestScore(records []grypeVuln) (score, bool) {
	var all []score
	for _, r := range records {
		for _, c := range r.CVSS {
			if c.Metrics.BaseScore <= 0 {
				continue
			}
			s := score{base: c.Metrics.BaseScore}
			s.version, _ = strconv.ParseFloat(c.Version, 64)
			s.source, s.scorer = scoredBy(r.Namespace, c.Source)
			all = append(all, s)
		}
	}
	if len(all) == 0 {
		return score{}, false
	}
	return slices.MaxFunc(all, func(a, b score) int {
		return cmp.Or(
			cmp.Compare(min(a.version, 3), min(b.version, 3)),
			cmp.Compare(model.ScorerRank(a.source), model.ScorerRank(b.source)),
			cmp.Compare(a.version, b.version),
			cmp.Compare(a.base, b.base),
			cmp.Compare(a.scorer, b.scorer),
		)
	}), true
}

// scoredBy classifies the source of a score found in a record of namespace,
// such as "nvd:cpe", "github:language:go" or "redhat:distro:redhat:8". Only the
// NVD records name their sources: a score without one is the record's own.
func scoredBy(namespace, source string) (kind, scorer string) {
	switch {
	case source == nvdSource:
		return model.ScoredByNVD, "NVD"
	case slices.Contains(enrichers, source):
		if source == enrichers[0] {
			return model.ScoredByEnrichment, "CISA"
		}
		return model.ScoredByEnrichment, ""
	case source != "":
		_, domain, _ := strings.Cut(source, "@") // "" for a UUID
		return model.ScoredByAssigner, domain
	}
	provider, _, _ := strings.Cut(namespace, ":")
	if provider == "github" {
		provider = "GitHub"
	}
	return model.ScoredByAdvisory, provider
}

// severityOf rates a match. A distribution rates its own packages: the same
// CVE can be critical in a library and negligible in the way Debian builds it.
// Elsewhere the score of the CVE's assigner decides, when there is one, then
// what grype reports.
func severityOf(v grypeVuln, best score, scored bool) model.Severity {
	sev := model.ParseSeverity(v.Severity)
	if ownRating(v) && sev != model.Unknown {
		return sev
	}
	if scored && (best.source == model.ScoredByAssigner || sev == model.Unknown) {
		return best.severity()
	}
	return sev
}

// ownRating reports a severity given by the distribution itself. Some rate
// nothing (Alpine, Wolfi, Chainguard, Alma), and Debian not everything: grype
// then copies the scores of the NVD record, whose source is named.
func ownRating(v grypeVuln) bool {
	return strings.Contains(v.Namespace, ":distro:") && !slices.ContainsFunc(v.CVSS, func(c grypeCVSS) bool { return c.Source != "" })
}

// severity is the qualitative rating of the CVSS specifications.
func (s score) severity() model.Severity {
	switch {
	case s.version < 3 && s.base >= 7:
		return model.High
	case s.base >= 9:
		return model.Critical
	case s.base >= 7:
		return model.High
	case s.base >= 4:
		return model.Medium
	}
	return model.Low
}

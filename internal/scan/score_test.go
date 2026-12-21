package scan

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

const (
	cisaADP  = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
	otherADP = "0b0ca135-0b70-47e7-9f44-1890c2a1c46c"
)

// record is a vulnerability record of grype's output: cvss lists
// source/version/score triples.
func record(id, namespace, severity string, cvss ...any) map[string]any {
	scores := []any{}
	for i := 0; i < len(cvss); i += 3 {
		scores = append(scores, map[string]any{"source": cvss[i], "version": cvss[i+1], "metrics": map[string]any{"baseScore": cvss[i+2]}})
	}
	return map[string]any{"id": id, "namespace": namespace, "severity": severity, "cvss": scores, "description": namespace + " says", "dataSource": "https://" + namespace}
}

func parseOne(t *testing.T, vuln map[string]any, fix map[string]any, suggested string, related ...map[string]any) model.Match {
	t.Helper()
	if fix != nil {
		vuln["fix"] = fix
	}
	details := []any{map[string]any{"type": "exact-direct-match"}}
	if suggested != "" {
		details[0].(map[string]any)["fix"] = map[string]any{"suggestedVersion": suggested}
	}
	doc, err := json.Marshal(map[string]any{"matches": []any{map[string]any{"vulnerability": vuln, "relatedVulnerabilities": related, "matchDetails": details,
		"artifact": map[string]any{"name": "pkg", "version": "1.0", "type": "deb", "purl": "pkg:deb/pkg@1.0"}}}})
	if err != nil {
		t.Fatal(err)
	}
	res, _, err := parseGrype(doc, nil, nil, nil)
	if err != nil || len(res.Matches) != 1 {
		t.Fatalf("%d matches, %v", len(res.Matches), err)
	}
	return res.Matches[0]
}

func TestSeverityAndScore(t *testing.T) {
	nvd := func(severity string, cvss ...any) map[string]any {
		return record("CVE-2099-0001", "nvd:cpe", severity, cvss...)
	}
	for _, tc := range []struct {
		name     string
		vuln     map[string]any
		related  []map[string]any
		severity model.Severity
		cvss     string // score source scorer
	}{
		{"a distribution rates its own package", record("CVE-2099-0001", "debian:distro:debian:12", "Negligible"),
			[]map[string]any{nvd("Critical", nvdSource, "3.1", 9.8, nvdSource, "2.0", 7.5)},
			model.Negligible, "9.8 nvd NVD"},
		{"even against the assigner", record("CVE-2099-0001", "debian:distro:debian:12", "Low"),
			[]map[string]any{nvd("Critical", "security@vendor.example", "3.1", 9.8)},
			model.Low, "9.8 assigner vendor.example"},
		{"a distribution with a score of its own", record("CVE-2099-0001", "redhat:distro:redhat:8", "Medium", "", "3.1", 7.0),
			[]map[string]any{nvd("Critical", nvdSource, "3.1", 9.8)},
			model.Medium, "9.8 nvd NVD"},
		{"a distribution that rates nothing: grype copied the NVD's", record("CVE-2099-0001", "alpine:distro:alpine:3.22", "Critical", nvdSource, "3.1", 9.8, "security@vendor.example", "3.1", 6.5),
			[]map[string]any{nvd("Critical", nvdSource, "3.1", 9.8, "security@vendor.example", "3.1", 6.5)},
			model.Medium, "6.5 assigner vendor.example"},
		{"a library: the assigner decides", record("GHSA-xxxx", "github:language:npm", "Critical", "", "3.1", 9.8),
			[]map[string]any{nvd("Critical", nvdSource, "3.1", 9.1, "security@vendor.example", "3.1", 7.4, cisaADP, "3.1", 9.8)},
			model.High, "7.4 assigner vendor.example"},
		{"its latest CVSS version", record("GHSA-xxxx", "github:language:npm", "High"),
			[]map[string]any{nvd("High", "security@vendor.example", "3.1", 9.8, "security@vendor.example", "4.0", 8.7)},
			model.High, "8.7 assigner vendor.example"},
		{"no assigner's score: the NVD's is shown, the advisory's severity kept", record("GHSA-xxxx", "github:language:npm", "Medium", "", "3.1", 5.9),
			[]map[string]any{nvd("High", nvdSource, "3.1", 7.5, cisaADP, "3.1", 9.8)},
			model.Medium, "7.5 nvd NVD"},
		{"an advisory alone", record("GHSA-xxxx", "github:language:npm", "High", "", "3.1", 8.1, "", "4.0", 8.6), nil,
			model.High, "8.6 advisory GitHub"},
		{"an enrichment alone", record("GO-2099-0001", "govulndb:language:go", "Critical", cisaADP, "3.1", 9.8),
			[]map[string]any{nvd("Critical", cisaADP, "3.1", 9.8)},
			model.Critical, "9.8 enrichment CISA"},
		{"an enrichment is never taken for the assigner", nvd("High", otherADP, "3.1", 9.8, nvdSource, "3.1", 7.5), nil,
			model.High, "7.5 nvd NVD"},
		{"CVSS 2 has no critical level: last", nvd("High", "security@vendor.example", "2.0", 10.0, nvdSource, "3.0", 8.8), nil,
			model.High, "8.8 nvd NVD"},
		{"CVSS 2 alone", nvd("Unknown", "security@vendor.example", "2.0", 10.0), nil,
			model.High, "10.0 assigner vendor.example"},
		{"an assigner known by its UUID", nvd("Low", "416baaa9-dc9f-4396-8d5f-8c081fb06d67", "3.1", 9.0), nil,
			model.Critical, "9.0 assigner "},
		{"nobody scored it", record("CVE-2099-0001", "debian:distro:debian:12", "Unknown"), nil, model.Unknown, ""},
	} {
		// Whatever the order of the records and of their scores.
		for _, reversed := range []bool{false, true} {
			vuln := map[string]any{}
			for k, v := range tc.vuln {
				vuln[k] = v
			}
			if reversed {
				cvss := slices.Clone(vuln["cvss"].([]any))
				slices.Reverse(cvss)
				vuln["cvss"] = cvss
			}
			m := parseOne(t, vuln, nil, "", tc.related...)
			got := ""
			if m.Vuln.CVSS != nil {
				got = fmt.Sprintf("%.1f %s %s", *m.Vuln.CVSS, m.Vuln.CVSSSource, m.Vuln.CVSSScorer)
			}
			if m.Vuln.Severity != tc.severity || got != tc.cvss {
				t.Errorf("%s: %s, %q, want %s, %q", tc.name, m.Vuln.Severity, got, tc.severity, tc.cvss)
			}
		}
	}
}

func TestFixState(t *testing.T) {
	versions := []string{"1.0.5", "2.0.1"}
	for state, want := range map[string]struct {
		state, target string
		fixes         int
	}{
		"fixed":     {model.Fixed, "1.0.5", 2},
		"not-fixed": {model.NotFixed, "", 0},
		"wont-fix":  {model.WontFix, "", 0},
		"unknown":   {model.FixUnknown, "", 0},
		"":          {model.FixUnknown, "", 0},
	} {
		m := parseOne(t, record("CVE-2099-0001", "nvd:cpe", "High"), map[string]any{"state": state, "versions": versions}, "1.0.5")
		if m.FixState != want.state || m.FixTarget != want.target || len(m.FixedIn) != want.fixes {
			t.Errorf("%q: %s, target %q, fixes %v", state, m.FixState, m.FixTarget, m.FixedIn)
		}
	}
	// "fixed", without saying where.
	if m := parseOne(t, record("CVE-2099-0001", "nvd:cpe", "High"), map[string]any{"state": "fixed"}, ""); m.FixState != model.FixUnknown {
		t.Errorf("fixed nowhere: %s", m.FixState)
	}
}

// The same CVE is described alike whichever package it was matched in.
func TestSharedDescription(t *testing.T) {
	nvd := record("CVE-2099-0001", "nvd:cpe", "High")
	for _, vuln := range []map[string]any{
		record("CVE-2099-0001", "debian:distro:debian:12", "Low"),
		record("GHSA-xxxx", "github:language:npm", "High"),
		record("CVE-2099-0001", "nvd:cpe", "High"),
	} {
		m := parseOne(t, vuln, nil, "", nvd)
		if m.Vuln.ID != "CVE-2099-0001" || !strings.HasPrefix(m.Vuln.Description, "nvd:cpe") {
			t.Errorf("%s: %s, %q", vuln["namespace"], m.Vuln.ID, m.Vuln.Description)
		}
		if m.Vuln.URL != "https://"+vuln["namespace"].(string) {
			t.Errorf("%s: advisory %s", vuln["namespace"], m.Vuln.URL)
		}
	}
}

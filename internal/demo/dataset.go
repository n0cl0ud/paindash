package demo

import (
	"context"
	"encoding/json"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Dataset is what paindash stores of the simulated clusters once every image
// is scanned and every CVE published, without a database: for the tests of what
// is computed from it.
func Dataset(at time.Time) (*model.Dataset, error) {
	ctx, s := context.Background(), NewScanner(time.Hour)
	s.built, s.gen = at, lastGen
	containers, err := NewSource(time.Hour).Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	ds := &model.Dataset{Findings: map[string][]model.FindingRow{}, NotLinked: map[string][]model.FindingRow{}, Vulns: map[string]model.Vuln{}, ImageStatus: map[string]string{}}
	for _, c := range containers {
		img := s.images[c.Digest]
		c.FirstSeen = at
		c.Source, c.Revision = img.source()
		c.Distro, c.DistroEOL = distroOf(img)
		ds.Containers = append(ds.Containers, c)
		if ds.ImageStatus[c.Digest] != "" {
			continue
		}
		ds.ImageStatus[c.Digest] = "scanned"
		sbom, err := json.Marshal(sbomOf(c.Ref, img))
		if err != nil {
			return nil, err
		}
		res, err := s.Match(ctx, sbom)
		if err != nil {
			return nil, err
		}
		for _, m := range res.Matches {
			ds.Vulns[m.Vuln.ID] = m.Vuln
			rows := ds.Findings
			if m.NotLinked {
				rows = ds.NotLinked
			}
			rows[c.Digest] = append(rows[c.Digest], model.FindingRow{
				VulnID: m.Vuln.ID, Pkg: m.Pkg, Severity: m.Vuln.Severity, FixedIn: m.FixedIn, FixTarget: m.FixTarget, FixState: m.FixState,
				URL: m.Vuln.URL, FirstSeen: at, Source: m.Source, Location: m.Location,
				Symbols: m.Symbols[:min(len(m.Symbols), model.ShownSymbols)], SymbolCount: len(m.Symbols),
			})
		}
	}
	return ds, nil
}

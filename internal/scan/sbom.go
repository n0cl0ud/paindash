package scan

import (
	"encoding/json"
	"fmt"
)

// document is a syft JSON SBOM, decoded once for all that is changed in it
// before the match: with the functions of large Go binaries it can take 10 MB.
// What paindash does not read stays raw.
type document struct {
	json     []byte // as given
	fields   map[string]json.RawMessage
	raw      []json.RawMessage // the packages
	packages []sbomPackage     // in the same order
	changed  bool
}

type sbomPackage struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Type      string `json:"type"`
	FoundBy   string `json:"foundBy"` // syft cataloger
	PURL      string `json:"purl"`
	Locations []struct {
		Path string `json:"path"`
	} `json:"locations"`
}

func decode(sbom []byte) (*document, error) {
	d := &document{json: sbom}
	if err := json.Unmarshal(sbom, &d.fields); err != nil {
		return nil, fmt.Errorf("parse sbom: %w", err)
	}
	if json.Unmarshal(d.fields["artifacts"], &d.raw) != nil {
		return d, nil // not a syft JSON document: left alone
	}
	d.packages = make([]sbomPackage, len(d.raw))
	for i, raw := range d.raw {
		if err := json.Unmarshal(raw, &d.packages[i]); err != nil {
			return nil, fmt.Errorf("parse sbom: package %d: %w", i, err)
		}
	}
	return d, nil
}

func (d *document) encode() ([]byte, error) {
	if !d.changed {
		return d.json, nil
	}
	var err error
	if d.fields["artifacts"], err = json.Marshal(d.raw); err != nil {
		return nil, err
	}
	return json.Marshal(d.fields)
}

// foundBy maps the package IDs to the cataloger that found each package.
func (d *document) foundBy() map[string]string {
	out := make(map[string]string, len(d.packages))
	for _, p := range d.packages {
		out[p.ID] = p.FoundBy
	}
	return out
}

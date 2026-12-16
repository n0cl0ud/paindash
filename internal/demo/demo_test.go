package demo

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// The demo shows every state of the UI: here, an image whose distribution
// reached its end of life, with no fix for the distribution's own packages.
func TestEndOfLifeImage(t *testing.T) {
	ctx, s := context.Background(), NewScanner(time.Hour)
	cs, err := NewSource(time.Hour).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	images, own := 0, 0
	for _, c := range cs {
		if c.Env != "prod" {
			continue
		}
		sbom, err := json.Marshal(sbomOf(c.Ref, s.images[c.Digest]))
		if err != nil {
			t.Fatal(err)
		}
		res, err := s.Match(ctx, sbom)
		if err != nil || res.Distro == "" {
			t.Fatalf("%s: %q %v", c.Name, res.Distro, err)
		}
		if !res.DistroEOL {
			continue
		}
		images++
		for _, m := range res.Matches {
			if m.Source != model.SourceOS {
				continue
			}
			own++
			if len(m.FixedIn) > 0 || m.FixState != model.NotFixed {
				t.Errorf("%s: %s has a fix on %s", c.Name, m.Vuln.ID, res.Distro)
			}
		}
	}
	if images != 1 || own == 0 {
		t.Errorf("%d images past their end of life in prod with %d findings of their distribution, want 1 with some", images, own)
	}
}

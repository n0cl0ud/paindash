package scan

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/n0cl0ud/paindash/internal/model"
)

func TestPackages(t *testing.T) {
	long := strings.Repeat("é", maxText) // twice as many bytes
	sbom := `{"artifacts": [
		{"id": "1", "name": "log4j-core", "version": "2.14.1", "type": "java-archive", "foundBy": "java-archive-cataloger", "locations": [{"path": "/app/a.jar"}]},
		{"id": "2", "name": "log4j-core", "version": "2.14.1", "type": "java-archive", "foundBy": "java-archive-cataloger", "locations": [{"path": "/app/b.jar"}, {"path": "/app/a.jar"}]},
		{"id": "3", "name": "log4j-core", "version": "2.17.1", "type": "java-archive", "foundBy": "java-archive-cataloger"},
		{"id": "4", "name": "", "version": "1", "type": "deb"},
		{"id": "5", "name": "github.com/traefik/traefik/v3", "version": "v3.1.0", "type": "go-module", "foundBy": "go-module-binary-cataloger", "locations": [{"path": "/traefik"}]},
		{"id": "6", "name": "traefik", "version": "1.24.4", "type": "binary", "foundBy": "binary-classifier-cataloger", "locations": [{"path": "/traefik"}]},
		{"id": "7", "name": "nul\u0000l", "version": "` + long + `", "type": "npm", "locations": [{"path": "/1"}, {"path": "/2"}, {"path": "/3"}, {"path": "/4"}, {"path": "/5"}, {"path": "/6"}]}]}`
	got, partial, err := Packages([]byte(sbom))
	if err != nil || partial {
		t.Fatal(err, partial)
	}
	want := []model.InstalledPackage{
		{Name: "log4j-core", Version: "2.14.1", Type: "java-archive", Locations: []string{"/app/a.jar", "/app/b.jar"}},
		{Name: "log4j-core", Version: "2.17.1", Type: "java-archive", Locations: []string{}},
		{Name: "github.com/traefik/traefik/v3", Version: "v3.1.0", Type: "go-module", Locations: []string{"/traefik"}}, // and not the guess of the classifier
		{Name: "null", Version: strings.Repeat("é", maxText/2), Type: "npm", Locations: []string{"/1", "/2", "/3", "/4", "/5"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if cut := text("a" + long); len(cut) > maxText || !utf8.ValidString(cut) {
		t.Errorf("cut in the middle of a character: %d bytes", len(cut))
	}
	for _, bad := range []string{"not json", "{}", `{"artifacts": null}`, `{"artifacts": {}}`} {
		if _, _, err := Packages([]byte(bad)); err == nil {
			t.Errorf("no error for what is no SBOM: %s", bad)
		}
	}
	if got, partial, err := Packages([]byte(`{"artifacts": []}`)); err != nil || partial || len(got) != 0 {
		t.Errorf("an image without packages: %v, %t, %v", got, partial, err)
	}
}

func TestPackagesBounded(t *testing.T) {
	long := strings.Repeat("x", maxText)
	for name, c := range map[string]struct {
		declared int
		format   string // of the package of a number
		want     int
	}{
		"packages":           {maxPackages + 1, `{"name": "p%d", "version": "1", "type": "npm"}`, maxPackages},
		"versions of a name": {maxVersions + 1, `{"name": "openssl", "version": "%d", "type": "npm"}`, maxVersions},
		"bytes":              {40_000, `{"name": "p%d", "version": "` + long + `", "type": "npm"}`, 32_000},
		"bytes of the paths": {40_000, `{"name": "p%d", "version": "1", "type": "npm", "locations": [{"path": "/` + long + `"}]}`, 32_000},
	} {
		var b strings.Builder
		b.WriteString(`{"artifacts": [`)
		for i := range c.declared {
			fmt.Fprintf(&b, c.format+",", i)
		}
		b.WriteString(`{"name": "last", "version": "1", "type": "npm"}]}`)
		got, partial, err := Packages([]byte(b.String()))
		size := 0
		for _, p := range got {
			size += len(p.Name) + len(p.Version) + len(p.Type) + len(strings.Join(p.Locations, ""))
		}
		if err != nil || !partial || len(got) > c.want+600 || len(got) < c.want || size > maxTexts {
			t.Errorf("too many %s: %d packages, %d bytes, partial: %t, %v", name, len(got), size, partial, err)
		}
	}
	// The names are answered whatever their case and type: bounded so too.
	got, partial, err := Packages([]byte(`{"artifacts": [` + strings.Repeat(`{"name": "a", "version": "1", "type": "npm"},`, 2*maxVersions) + `{"name": "A", "version": "2", "type": "deb"}]}`))
	if err != nil || partial || len(got) != 2 {
		t.Errorf("the same one many times: %d packages, partial: %t, %v", len(got), partial, err)
	}
}

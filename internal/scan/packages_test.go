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
	got, more, err := Packages([]byte(sbom))
	if err != nil || more {
		t.Fatal(err, more)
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
	if _, _, err := Packages([]byte("not json")); err == nil {
		t.Error("no error for what is no SBOM")
	}
}

func TestPackagesBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"artifacts": [`)
	for i := range maxPackages + 1 {
		fmt.Fprintf(&b, `{"name": "p%d", "version": "1", "type": "npm"},`, i)
	}
	b.WriteString(`{"name": "p0", "version": "1", "type": "npm", "locations": [{"path": "/again"}]}]}`)
	got, more, err := Packages([]byte(b.String()))
	if err != nil || !more || len(got) != maxPackages || len(got[0].Locations) != 1 {
		t.Errorf("%d packages, more: %t, %v", len(got), more, err)
	}
}

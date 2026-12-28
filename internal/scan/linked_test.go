package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

// A twin without functions for the Go modules that have some, and only them.
func TestAddUnlinked(t *testing.T) {
	const binary = `"type": "go-module", "foundBy": "go-module-binary-cataloger", "purl": "pkg:golang/example.org/m@v1.0.0", "locations": [{"path": "/app"}]`
	for name, tc := range map[string]struct {
		pkg  string
		twin string // "": none
	}{
		"functions": {
			`{"id": "a", "name": "example.org/m", "version": "v1.0.0", ` + binary + `, "metadata": {"mainModule": "example.org/app", "symbols": {"example.org/m": ["F", "(*T).M"]}}}`,
			`{"foundBy":"go-module-binary-cataloger","id":"unlinked-a","locations":[{"path":"/app"}],"metadata":{"mainModule":"example.org/app"},"name":"example.org/m","purl":"pkg:golang/example.org/m@v1.0.0","type":"go-module","version":"v1.0.0"}`},
		"a package without functions of its own": {
			`{"id": "a", "name": "example.org/m", ` + binary + `, "metadata": {"symbols": {"example.org/m/internal": []}}}`,
			`{"foundBy":"go-module-binary-cataloger","id":"unlinked-a","locations":[{"path":"/app"}],"metadata":{},"name":"example.org/m","purl":"pkg:golang/example.org/m@v1.0.0","type":"go-module"}`},
		"no functions":            {`{"id": "a", ` + binary + `, "metadata": {"mainModule": "example.org/app"}}`, ""},
		"no package of functions": {`{"id": "a", ` + binary + `, "metadata": {"symbols": {}}}`, ""},
		"functions that are null": {`{"id": "a", ` + binary + `, "metadata": {"symbols": null}}`, ""},
		"functions in a list":     {`{"id": "a", ` + binary + `, "metadata": {"symbols": ["F"]}}`, ""},
		"no metadata":             {`{"id": "a", ` + binary + `}`, ""},
		"metadata that is a list": {`{"id": "a", ` + binary + `, "metadata": [{"symbols": {"p": ["F"]}}]}`, ""},
		"a module of a go.mod": {
			`{"id": "a", "type": "go-module", "foundBy": "go-module-file-cataloger", "metadata": {"symbols": {"p": ["F"]}}}`, ""},
		"a package of a distribution": {
			`{"id": "a", "type": "deb", "foundBy": "dpkg-db-cataloger", "metadata": {"symbols": {"p": ["F"]}}}`, ""},
	} {
		sbom := `{"artifacts": [` + tc.pkg + `], "source": {"id": "s"}}`
		d, err := decode([]byte(sbom))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		twins := d.addUnlinked()
		out, err := d.encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if tc.twin == "" {
			if len(twins) != 0 || string(out) != sbom {
				t.Errorf("%s: %d twins, %s", name, len(twins), out)
			}
			continue
		}
		var doc struct {
			Artifacts []json.RawMessage `json:"artifacts"`
			Source    map[string]string `json:"source"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(doc.Artifacts) != 2 || doc.Source["id"] != "s" || len(twins) != 1 || twins["unlinked-a"].ID != "a" || twins["unlinked-a"].PURL != "pkg:golang/example.org/m@v1.0.0" {
			t.Fatalf("%s: %d packages, twins %+v", name, len(doc.Artifacts), twins)
		}
		var same any
		_ = json.Unmarshal([]byte(tc.pkg), &same)
		kept, _ := json.Marshal(same)
		var first any
		_ = json.Unmarshal(doc.Artifacts[0], &first)
		if got, _ := json.Marshal(first); string(got) != string(kept) {
			t.Errorf("%s: the package changed: %s", name, got)
		}
		if string(doc.Artifacts[1]) != tc.twin {
			t.Errorf("%s: twin\n got %s\nwant %s", name, doc.Artifacts[1], tc.twin)
		}
	}
}

// A twin stands where its module stands: with its relationships, or not at all.
func TestTwinRelationships(t *testing.T) {
	const (
		module = `{"id": "a", "name": "example.org/m", "foundBy": "go-module-binary-cataloger", "metadata": {"symbols": {"example.org/m": ["F"]}}}`
		other  = `{"id": "b", "name": "example.org/n", "foundBy": "go-module-binary-cataloger", "metadata": {}}`
		owner  = `{"id": "r", "name": "app", "type": "rpm", "foundBy": "rpm-db-cataloger"}`
	)
	for name, tc := range map[string]struct {
		artifacts, relationships string
		twins                    int
		want                     []string // the relationships given to grype, as parent child type
	}{
		"owned by a package of the distribution, with a file and a dependency": {
			module + "," + other + "," + owner,
			`"artifactRelationships": [
				{"parent": "r", "child": "a", "type": "ownership-by-file-overlap"},
				{"parent": "r", "child": "b", "type": "ownership-by-file-overlap"},
				{"parent": "a", "child": "f1", "type": "evident-by", "metadata": {"kind": "primary"}},
				{"parent": "b", "child": "a", "type": "dependency-of"},
				{"parent": "r", "child": "f2", "type": "contains"}],`,
			1,
			[]string{"r a ownership-by-file-overlap", "r b ownership-by-file-overlap", "a f1 evident-by primary", "b a dependency-of", "r f2 contains",
				"r unlinked-a ownership-by-file-overlap", "unlinked-a f1 evident-by primary", "b unlinked-a dependency-of"}},
		"two modules that depend on each other": {
			module + "," + strings.ReplaceAll(module, `"a"`, `"c"`),
			`"artifactRelationships": [{"parent": "a", "child": "c", "type": "dependency-of"}],`,
			2,
			[]string{"a c dependency-of", "unlinked-a unlinked-c dependency-of"}},
		"no relationship of its own": {
			module + "," + owner, `"artifactRelationships": [{"parent": "r", "child": "f2", "type": "contains"}],`, 1, []string{"r f2 contains"}},
		"no relationship at all":       {module, `"artifactRelationships": [],`, 1, []string{}},
		"relationships that are null":  {module, `"artifactRelationships": null,`, 1, nil},
		"an SBOM without them":         {module, ``, 1, nil},
		"relationships that are a map": {module, `"artifactRelationships": {"a": "r"},`, 0, nil},
		"an end that is no ID":         {module, `"artifactRelationships": [{"parent": 1, "child": "a", "type": "contains"}],`, 0, nil},
		"a package named like a twin":  {module + "," + strings.ReplaceAll(other, `"b"`, `"unlinked-a"`), `"artifactRelationships": [],`, 0, nil},
	} {
		sbom := `{` + tc.relationships + `"artifacts": [` + tc.artifacts + `]}`
		d, err := decode([]byte(sbom))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		twins := d.addUnlinked()
		out, err := d.encode()
		if err != nil || len(twins) != tc.twins {
			t.Fatalf("%s: %d twins, %v", name, len(twins), err)
		}
		if tc.twins == 0 {
			if string(out) != sbom {
				t.Errorf("%s: no twin, and yet: %s", name, out)
			}
			continue
		}
		var doc struct {
			Artifacts     []json.RawMessage `json:"artifacts"`
			Relationships []struct {
				Parent, Child, Type string
				Metadata            struct{ Kind string }
			} `json:"artifactRelationships"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, r := range doc.Relationships {
			got = append(got, strings.TrimSpace(strings.Join([]string{r.Parent, r.Child, r.Type, r.Metadata.Kind}, " ")))
		}
		if len(doc.Artifacts) != strings.Count(tc.artifacts, `"id"`)+tc.twins || !slices.Equal(got, tc.want) && (len(got) != 0 || len(tc.want) != 0) {
			t.Errorf("%s: %d packages, relationships\n got %q\nwant %q", name, len(doc.Artifacts), got, tc.want)
		}
	}
}

// What grype finds for a twin alone is not linked, and about its package.
func TestParseNotLinked(t *testing.T) {
	artifact := func(id string) string {
		return `"artifact": {"id": "` + id + `", "name": "golang.org/x/net", "version": "v0.10.0", "type": "go-module", "purl": "pkg:golang/golang.org/x/net@v0.10.0", "locations": [{"path": "/app"}]}`
	}
	match := func(id, cve, found, artifact string) string {
		return `{"vulnerability": {"id": "` + id + `", "severity": "High", "fix": {"versions": ["0.17.0"], "state": "fixed"}}, "relatedVulnerabilities": [{"id": "` + cve + `"}],
			"matchDetails": [{"type": "exact-direct-match", "found": {` + found + `}}], ` + artifact + `}`
	}
	doc := `{"matches": [` + strings.Join([]string{
		// With its functions and without: linked, once.
		match("GHSA-aaaa-aaaa-0001", "CVE-2099-0001", `"versionConstraint": "<0.17.0 (go)", "matchedSymbols": ["golang.org/x/net/http2.Transport.RoundTrip"]`, artifact("a")),
		match("GHSA-aaaa-aaaa-0001", "CVE-2099-0001", `"versionConstraint": "<0.17.0 (go)"`, artifact("unlinked-a")),
		// Without only: not linked.
		match("GHSA-aaaa-aaaa-0002", "CVE-2099-0002", `"versionConstraint": "<0.13.0 (go)"`, artifact("unlinked-a")),
		// By two records, one of them with its functions: linked, once.
		match("GHSA-aaaa-aaaa-0003", "CVE-2099-0003", `"versionConstraint": "<0.12.0 (go)"`, artifact("a")),
		match("GO-2099-0003", "CVE-2099-0003", `"versionConstraint": "<0.12.0 (go)"`, artifact("unlinked-a")),
		// By two records, without only: both, the store keeps one row.
		match("GHSA-aaaa-aaaa-0004", "CVE-2099-0004", `"versionConstraint": "none (unknown)"`, artifact("unlinked-a")),
		match("GO-2099-0004", "CVE-2099-0004", `"versionConstraint": "<0.11.0||>=0.12.0-0,<0.12.3 (go)"`, artifact("unlinked-a")),
		// The same module in another binary, that links nothing of it.
		match("GHSA-aaaa-aaaa-0001", "CVE-2099-0001", `"versionConstraint": "<0.17.0 (go)"`, artifact("unlinked-b")),
		// A package named like a twin, that is none.
		match("GHSA-aaaa-aaaa-0005", "CVE-2099-0005", `"versionConstraint": "<1 (go)"`, artifact("unlinked-z")),
	}, ",") + `]}`
	pkg := func(id string) sbomPackage {
		return sbomPackage{ID: id, Name: "golang.org/x/net", Version: "v0.10.0", Type: "go-module", FoundBy: goBinaries, PURL: "pkg:golang/golang.org/x/net@v0.10.0",
			Locations: []struct {
				Path string `json:"path"`
			}{{"/bin/" + id}}}
	}
	foundBy := map[string]string{"a": goBinaries, "b": goBinaries, "unlinked-z": "go-module-file-cataloger"}
	res, advisories, err := parseGrype([]byte(doc), foundBy, nil, map[string]sbomPackage{"unlinked-a": pkg("a"), "unlinked-b": pkg("b")})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range res.Matches {
		if m.Pkg != (model.Package{Name: "golang.org/x/net", Version: "v0.10.0", Type: "go-module", PURL: "pkg:golang/golang.org/x/net@v0.10.0"}) {
			t.Errorf("%s is about %+v", m.Vuln.ID, m.Pkg)
		}
		got = append(got, fmt.Sprintf("%s %s linked=%t %s %s %v", m.Vuln.ID, m.Vuln.Aliases[0], !m.NotLinked, m.Source, m.Location, m.Symbols))
	}
	want := []string{
		"CVE-2099-0001 GHSA-aaaa-aaaa-0001 linked=true build-info /app [golang.org/x/net/http2.Transport.RoundTrip]",
		"CVE-2099-0002 GHSA-aaaa-aaaa-0002 linked=false build-info /bin/a []",
		"CVE-2099-0003 GHSA-aaaa-aaaa-0003 linked=true build-info /app []",
		"CVE-2099-0004 GHSA-aaaa-aaaa-0004 linked=false build-info /bin/a []",
		"CVE-2099-0004 GO-2099-0004 linked=false build-info /bin/a []",
		"CVE-2099-0001 GHSA-aaaa-aaaa-0001 linked=false build-info /bin/b []",
		"CVE-2099-0005 GHSA-aaaa-aaaa-0005 linked=true manifest /app []",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	wantAdvisories := []advisory{
		{1, "GHSA-aaaa-aaaa-0002", "golang.org/x/net", "<0.13.0"},
		{3, "GHSA-aaaa-aaaa-0004", "golang.org/x/net", ""},
		{4, "GO-2099-0004", "golang.org/x/net", "<0.11.0||>=0.12.0-0,<0.12.3"},
		{5, "GHSA-aaaa-aaaa-0001", "golang.org/x/net", "<0.17.0"},
	}
	if !slices.Equal(advisories, wantAdvisories) {
		t.Errorf("advisories\n got %+v\nwant %+v", advisories, wantAdvisories)
	}
}

// fakeAdvisory is a record of the vulnerability DB of fakeGrype: a module, and
// the functions of its packages that are vulnerable.
type fakeAdvisory struct {
	ID, CVE, Module string
	Ranges          []string
	Imports         map[string][]string // nil: the advisory names no function
}

var fakeAdvisories = []fakeAdvisory{
	{"GHSA-aaaa-aaaa-1001", "CVE-2099-1001", "golang.org/x/net", []string{"<0.17.0"}, map[string][]string{"golang.org/x/net/http2": {"Transport.RoundTrip", "Server.ServeConn"}}},
	{"GHSA-aaaa-aaaa-1002", "CVE-2099-1002", "golang.org/x/net", []string{"<0.13.0"}, map[string][]string{"golang.org/x/net/html": {"render1", "Render"}}},
	// The decompressor, in a binary that only compresses.
	{"GHSA-aaaa-aaaa-1003", "CVE-2099-1003", "github.com/klauspost/compress", []string{"<1.17.0"},
		map[string][]string{"github.com/klauspost/compress/zstd": {"Decoder.DecodeAll", "NewReader"}, "github.com/klauspost/compress/s2": nil}},
	// One record for each range of versions, with other functions: the first one is about v0.10.0.
	{"GO-2099-1004", "CVE-2099-1004", "golang.org/x/net", []string{"<0.11.0", ">=0.12.0-0,<0.12.3"}, map[string][]string{"golang.org/x/net/websocket": {"Dial"}}},
	{"GO-2099-1004", "CVE-2099-1004", "golang.org/x/net", []string{">=0.13.0"}, map[string][]string{"golang.org/x/net/idna": {"ToASCII"}}},
	{"GHSA-aaaa-aaaa-1005", "CVE-2099-1005", "gopkg.in/yaml.v3", []string{"<3.0.1"}, map[string][]string{"gopkg.in/yaml.v3": {"Unmarshal"}}},
	{"GHSA-aaaa-aaaa-1006", "CVE-2099-1006", "github.com/klauspost/compress", []string{"<1.16.6"}, nil},
	{"CVE-2099-1007", "", "zlib1g", []string{"<1.3"}, map[string][]string{"not": {"of a Go binary"}}},
	{"GHSA-aaaa-aaaa-1008", "CVE-2099-1008", "github.com/Azure/azure-sdk-for-go/sdk/azidentity", []string{"<1.6.0"},
		map[string][]string{"github.com/Azure/azure-sdk-for-go/sdk/azidentity": {"NewDefaultAzureCredential"}}},
	// Fixed by the package of the distribution that owns the binary (fakeFixedBy): with functions that the binary lacks, and without any.
	{"GHSA-aaaa-aaaa-1009", "CVE-2099-1009", "golang.org/x/net", []string{"<0.20.0"}, map[string][]string{"golang.org/x/net/html": {"Parse"}}},
	{"GHSA-aaaa-aaaa-1010", "CVE-2099-1010", "golang.org/x/net", []string{"<0.21.0"}, nil},
	// Two records, for a module that no SBOM of these tests has: neither names a function.
	{"GO-2099-1011", "CVE-2099-1011", "example.org/nameless", []string{"<0.5.0"}, nil},
	{"GO-2099-1011", "CVE-2099-1011", "example.org/nameless", []string{">=0.6.0", "<0.9.0"}, nil},
}

// fakeFixedBy are the advisories that a package of the distribution fixed in
// its own build: grype ignores them for the modules of the binaries that this
// package owns, whatever their functions.
var fakeFixedBy = map[string]string{"GHSA-aaaa-aaaa-1009": "acme-app", "GHSA-aaaa-aaaa-1010": "acme-app"}

// fakeGrype stands for grype: it matches the packages of an SBOM against
// fakeAdvisories the way grype does with the functions of Go binaries and with
// their owners, and searches them. It writes its arguments in the directory of
// GRYPE_TEST_FAKE.
func fakeGrype(args []string) int {
	calls, err := os.OpenFile(filepath.Join(os.Getenv("GRYPE_TEST_FAKE"), "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Fprintln(calls, strings.Join(args, " "))
	calls.Close()
	var out any
	switch {
	case os.Getenv("GRYPE_TEST_FAIL") != "" && args[0] == os.Getenv("GRYPE_TEST_FAIL"):
		fmt.Fprintln(os.Stderr, "the database is locked")
		return 1
	case os.Getenv("GRYPE_TEST_STUCK") != "" && args[0] == os.Getenv("GRYPE_TEST_STUCK"):
		time.Sleep(time.Minute)
		return 1
	case len(args) > 1 && args[0] == "db" && args[1] == "search":
		out = fakeSearch(args[2:])
	case strings.HasPrefix(args[0], "sbom:"):
		sbom, err := os.ReadFile(strings.TrimPrefix(args[0], "sbom:"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		out = fakeMatch(sbom)
	default:
		fmt.Fprintln(os.Stderr, "unknown command", args)
		return 2
	}
	if os.Getenv("GRYPE_TEST_GARBLED") != "" && args[0] == "db" {
		fmt.Println("[{")
		return 0
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	return 0
}

func fakeMatch(sbom []byte) any {
	var doc struct {
		Artifacts []struct {
			sbomPackage
			Metadata struct {
				Symbols map[string][]string `json:"symbols"`
			} `json:"metadata"`
		} `json:"artifacts"`
		Relationships []struct{ Parent, Child, Type string } `json:"artifactRelationships"`
	}
	if err := json.Unmarshal(sbom, &doc); err != nil {
		panic(err)
	}
	owners := map[string][]string{} // by ID of what they own: their names
	for _, r := range doc.Relationships {
		for _, p := range doc.Artifacts {
			if r.Type == "ownership-by-file-overlap" && r.Parent == p.ID {
				owners[r.Child] = append(owners[r.Child], p.Name)
			}
		}
	}
	matches := []any{}
	for _, p := range doc.Artifacts {
		for _, a := range fakeAdvisories {
			if a.Module != p.Name || len(a.Ranges) > 1 && p.Version != "v0.10.0" || a.Ranges[0] == ">=0.13.0" || slices.Contains(owners[p.ID], fakeFixedBy[a.ID]) {
				continue
			}
			var matched []string
			// As grype/pkg/qualifier/gosymbols does: only for a package of a Go
			// binary that has functions, and an advisory that names some.
			if len(p.Metadata.Symbols) > 0 && p.Type == goModule && len(a.Imports) > 0 {
				for path, symbols := range a.Imports {
					locals, present := p.Metadata.Symbols[path]
					if present && len(symbols) == 0 {
						matched = append(matched, path)
					}
					for _, s := range locals {
						s = strings.TrimSuffix(strings.NewReplacer("(*", "", ")", "").Replace(s), "-fm")
						if slices.Contains(symbols, s) && !slices.Contains(matched, path+"."+s) {
							matched = append(matched, path+"."+s)
						}
					}
				}
				if len(matched) == 0 {
					continue
				}
				slices.Sort(matched)
			}
			related := []any{}
			if a.CVE != "" {
				related = append(related, map[string]any{"id": a.CVE})
			}
			matches = append(matches, map[string]any{
				"vulnerability":          map[string]any{"id": a.ID, "severity": "High", "dataSource": cmp.Or(os.Getenv("GRYPE_TEST_SOURCE"), "https://advisories.example/"+a.ID), "fix": map[string]any{"versions": []string{"9.9.9"}, "state": "fixed"}},
				"relatedVulnerabilities": related,
				"matchDetails": []any{map[string]any{"type": "exact-direct-match",
					"found": map[string]any{"vulnerabilityID": a.ID, "versionConstraint": strings.Join(a.Ranges, "||") + " (go)", "matchedSymbols": matched}}},
				"artifact": p.sbomPackage,
			})
		}
	}
	built := cmp.Or(os.Getenv("GRYPE_TEST_BUILT"), "2026-12-21T06:26:26Z")
	return map[string]any{"matches": matches, "descriptor": map[string]any{"db": map[string]any{"status": map[string]any{"built": built}}}}
}

func fakeSearch(args []string) any {
	var ids, pkgs []string
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--vuln="); ok {
			ids = append(ids, v)
		}
		if v, ok := strings.CutPrefix(a, "--pkg="); ok {
			pkgs = append(pkgs, v)
		}
	}
	type pkg map[string]any
	found := []any{}
	for _, a := range fakeAdvisories {
		// Whatever the case of the name, and with the one of the DB in the answer: as grype does.
		if !slices.Contains(ids, a.ID) || !slices.ContainsFunc(pkgs, func(p string) bool { return strings.EqualFold(p, a.Module) }) {
			continue
		}
		ranges, imports := []any{}, []any{}
		for _, r := range a.Ranges {
			ranges = append(ranges, map[string]any{"version": map[string]string{"type": "go", "constraint": r}})
		}
		for _, path := range slices.Sorted(func(yield func(string) bool) {
			for p := range a.Imports {
				if !yield(p) {
					return
				}
			}
		}) {
			imports = append(imports, map[string]any{"path": path, "symbols": a.Imports[path]})
		}
		found = append(found, map[string]any{
			"vulnerability": map[string]any{"id": a.ID, "provider": "github"},
			"packages": []pkg{{"package": map[string]string{"name": a.Module, "ecosystem": "go-module"},
				"detail": map[string]any{"ranges": ranges, "qualifiers": map[string]any{"go_imports": imports}}}},
		})
	}
	return found
}

// asGrype makes the test binary the grype of a CLI, and returns what it was
// asked.
func asGrype(t *testing.T) (c *CLI, calls func() []string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GRYPE_TEST_FAKE", dir)
	return &CLI{Grype: os.Args[0]}, func() []string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "calls"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), "\r", "")), "\n")
	}
}

// What grype says is checked here as when a scanner of its own says it.
func TestMatchChecked(t *testing.T) {
	sbom, err := os.ReadFile("testdata/go-symbols.sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	c, _ := asGrype(t)
	t.Setenv("GRYPE_TEST_SOURCE", "javascript:alert(1)")
	res, err := c.Match(t.Context(), sbom)
	if err != nil || len(res.Matches) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, m := range res.Matches {
		if m.Vuln.URL != "" {
			t.Errorf("%s: %q", m.Vuln.ID, m.Vuln.URL)
		}
	}
}

// An SBOM whose Go modules come with functions that miss the ones of some
// advisories: these are found, not linked, with the functions of the advisory.
func TestMatchNotLinked(t *testing.T) {
	sbom, err := os.ReadFile("testdata/go-symbols.sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	c, calls := asGrype(t)
	res, err := c.Match(context.Background(), sbom)
	if err != nil {
		t.Fatal(err)
	}
	type found struct {
		linked  bool
		pkg     string
		symbols string
	}
	got := map[string]found{}
	for _, m := range res.Matches {
		if _, twice := got[m.Vuln.ID]; twice || strings.HasPrefix(m.Pkg.PURL, "pkg:golang/") != (m.Location == "/usr/local/bin/app") || m.FixTarget != "" && m.NotLinked {
			t.Errorf("%s: %+v", m.Vuln.ID, m)
		}
		got[m.Vuln.ID] = found{!m.NotLinked, m.Pkg.PURL, strings.Join(m.Symbols, " ")}
	}
	want := map[string]found{
		"CVE-2099-1001": {true, "pkg:golang/golang.org/x/net@v0.10.0", "golang.org/x/net/http2.Transport.RoundTrip"},
		"CVE-2099-1002": {false, "pkg:golang/golang.org/x/net@v0.10.0", "golang.org/x/net/html.Render golang.org/x/net/html.render1"},
		"CVE-2099-1003": {false, "pkg:golang/github.com/klauspost/compress@v1.16.5",
			"github.com/klauspost/compress/zstd.Decoder.DecodeAll github.com/klauspost/compress/zstd.NewReader github.com/klauspost/compress/s2"},
		"CVE-2099-1004": {false, "pkg:golang/golang.org/x/net@v0.10.0", "golang.org/x/net/websocket.Dial"},
		"CVE-2099-1005": {true, "pkg:golang/gopkg.in/yaml.v3@v3.0.0", ""},               // no functions in the SBOM: by its version
		"CVE-2099-1006": {true, "pkg:golang/github.com/klauspost/compress@v1.16.5", ""}, // no functions in the advisory
		"CVE-2099-1007": {true, "pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1?arch=amd64&distro=debian-12", ""},
	}
	if len(got) != len(want) {
		t.Errorf("%d vulnerabilities, want %d", len(got), len(want))
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s\n got %+v\nwant %+v", id, got[id], w)
		}
	}
	if res.Distro != "debian 12" || res.DBBuilt.IsZero() {
		t.Errorf("the rest of the result: %q, %s", res.Distro, res.DBBuilt)
	}
	asked := calls()
	if len(asked) != 2 || !strings.HasPrefix(asked[0], "sbom:") ||
		asked[1] != "db search --ecosystem=go --limit=0 -o json --vuln=GHSA-aaaa-aaaa-1002 --vuln=GHSA-aaaa-aaaa-1003 --vuln=GO-2099-1004 --pkg=github.com/klauspost/compress --pkg=golang.org/x/net" {
		t.Errorf("grype was asked:\n%s", strings.Join(asked, "\n"))
	}

	// The same DB again: its advisories are known. Another one: read again.
	again, err := c.Match(context.Background(), sbom)
	if err != nil || !reflect.DeepEqual(again, res) || len(calls()) != 3 {
		t.Errorf("a second match: %v, %d calls, the same result: %t", err, len(calls()), reflect.DeepEqual(again, res))
	}
	t.Setenv("GRYPE_TEST_BUILT", "2026-12-22T06:00:00Z")
	if next, err := c.Match(context.Background(), sbom); err != nil || len(next.Matches) != len(res.Matches) || len(calls()) != 5 || !strings.HasPrefix(calls()[4], "db search ") {
		t.Errorf("after another DB: %v, %d calls", err, len(calls()))
	}
	t.Setenv("GRYPE_TEST_BUILT", "")

	// Without functions in the SBOM, as before them: everything by its version, one call.
	plain := strings.NewReplacer(`"symbols"`, `"was"`).Replace(string(sbom))
	c, calls = asGrype(t)
	res, err = c.Match(context.Background(), []byte(plain))
	if err != nil || len(res.Matches) != len(want) || slices.ContainsFunc(res.Matches, func(m model.Match) bool { return m.NotLinked }) || len(calls()) != 1 {
		t.Errorf("without functions: %v, %d matches, %d calls", err, len(res.Matches), len(calls()))
	}

	// The functions of the advisories cannot be read, or not in time: the match
	// stands, without them, and says so once for that DB. Nothing is kept of it:
	// the next match reads them.
	for _, env := range []string{"GRYPE_TEST_FAIL=db", "GRYPE_TEST_GARBLED=1", "GRYPE_TEST_STUCK=db"} {
		name, value, _ := strings.Cut(env, "=")
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if name == "GRYPE_TEST_STUCK" { // long enough for a search that answers to start, under the race detector too
				defer func(d time.Duration) { searchTimeout = d }(searchTimeout)
				searchTimeout = 3 * time.Second
			}
			c, calls := asGrype(t)
			var warned []string
			c.Warn = func(msg string, args ...any) { warned = append(warned, msg+fmt.Sprint(args...)) }
			started := time.Now()
			res, err := c.Match(context.Background(), sbom)
			if err != nil || len(res.Matches) != len(want) || len(warned) != 1 || !strings.Contains(warned[0], "db") || time.Since(started) > 20*time.Second {
				t.Fatalf("%v, %d matches, warned of %q after %s", err, len(res.Matches), warned, time.Since(started))
			}
			for _, m := range res.Matches {
				switch w := want[m.Vuln.ID]; {
				case m.NotLinked == w.linked, m.NotLinked && len(m.Symbols) != 0, !m.NotLinked && strings.Join(m.Symbols, " ") != w.symbols:
					t.Errorf("%s: linked=%t, %v", m.Vuln.ID, !m.NotLinked, m.Symbols)
				}
			}
			// The next image of the same DB: no word again. Of another DB: one.
			said := 1
			if name != "GRYPE_TEST_STUCK" {
				if _, err := c.Match(context.Background(), sbom); err != nil || len(warned) != 1 {
					t.Errorf("a second image: %v, warned %d times", err, len(warned))
				}
				t.Setenv("GRYPE_TEST_BUILT", "2026-12-23T06:00:00Z")
				if _, err := c.Match(context.Background(), sbom); err != nil || len(warned) != 2 {
					t.Errorf("another DB: %v, warned %d times", err, len(warned))
				}
				t.Setenv("GRYPE_TEST_BUILT", "")
				said = 2
			}
			before := len(calls())
			t.Setenv(name, "")
			res, err = c.Match(context.Background(), sbom)
			if err != nil || len(warned) != said || len(calls()) != before+2 || !strings.HasPrefix(calls()[before+1], "db search ") {
				t.Fatalf("once the DB answers: %v, %d calls after %d, warned of %q", err, len(calls()), before, warned)
			}
			for _, m := range res.Matches {
				if got := strings.Join(m.Symbols, " "); got != want[m.Vuln.ID].symbols {
					t.Errorf("%s once the DB answers: %q", m.Vuln.ID, got)
				}
			}
		})
	}
	// A match that is given up is no match without functions.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, _ = asGrype(t)
	if err := c.advisorySymbols(ctx, &Result{Matches: make([]model.Match, 1)}, []advisory{{0, "GHSA-aaaa-aaaa-1002", "golang.org/x/net", "<0.13.0"}}); err == nil {
		t.Error("given up, and yet a result")
	}
}

// The functions of the record that matched, however many there are to ask for.
func TestAdvisorySymbols(t *testing.T) {
	c, calls := asGrype(t)
	res := Result{Matches: make([]model.Match, 7)}
	wanted := []advisory{
		{0, "GHSA-aaaa-aaaa-1002", "golang.org/x/net", "<0.13.0"},
		{1, "GO-2099-1004", "golang.org/x/net", "<0.11.0||>=0.12.0-0,<0.12.3"},                   // the record of these versions
		{2, "GO-2099-1004", "golang.org/x/net", ">=0.13.0"},                                      // the other one
		{3, "GO-2099-1004", "golang.org/x/net", "<0.11.0"},                                       // none is written so
		{4, "GHSA-aaaa-aaaa-1002", "Golang.org/X/Net", "another one"},                            // a single record: whatever the constraint and the case
		{5, "GHSA-aaaa-aaaa-9999", "golang.org/x/net", ""},                                       // unknown to the DB
		{6, "GHSA-aaaa-aaaa-1008", "github.com/azure/azure-sdk-for-go/sdk/azidentity", "<1.6.0"}, // named in another case by the DB
	}
	if err := c.advisorySymbols(context.Background(), &res, wanted); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{
		"golang.org/x/net/html.Render golang.org/x/net/html.render1", "golang.org/x/net/websocket.Dial", "golang.org/x/net/idna.ToASCII", "",
		"golang.org/x/net/html.Render golang.org/x/net/html.render1", "",
		"github.com/Azure/azure-sdk-for-go/sdk/azidentity.NewDefaultAzureCredential",
	} {
		if got := strings.Join(res.Matches[i].Symbols, " "); got != want {
			t.Errorf("match %d: %q, want %q", i, got, want)
		}
	}
	if asked := calls(); len(asked) != 1 || !strings.HasSuffix(asked[0], "--vuln=GHSA-aaaa-aaaa-1002 --vuln=GHSA-aaaa-aaaa-1008 --vuln=GHSA-aaaa-aaaa-9999 --vuln=GO-2099-1004 "+
		"--pkg=Golang.org/X/Net --pkg=github.com/azure/azure-sdk-for-go/sdk/azidentity --pkg=golang.org/x/net") {
		t.Errorf("grype was asked:\n%s", strings.Join(asked, "\n"))
	}

	// An advisory that names no function: grype did not leave the module out for
	// them, the match is no finding, as before.
	some := Result{Matches: []model.Match{{Vuln: model.Vuln{ID: "kept"}}, {Vuln: model.Vuln{ID: "unexplained"}}, {Vuln: model.Vuln{ID: "linked"}}, {Vuln: model.Vuln{ID: "unknown"}},
		{Vuln: model.Vuln{ID: "unexplained too"}}}}
	if err := c.advisorySymbols(context.Background(), &some, []advisory{
		{0, "GHSA-aaaa-aaaa-1002", "golang.org/x/net", "<0.13.0"},
		{1, "GHSA-aaaa-aaaa-1006", "github.com/klauspost/compress", "<1.16.6"},
		{3, "GHSA-aaaa-aaaa-9999", "github.com/klauspost/compress", ""},
		{4, "GO-2099-1011", "example.org/nameless", "<2"}, // whichever of its records matched: none names a function
	}); err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, m := range some.Matches {
		left = append(left, fmt.Sprint(m.Vuln.ID, " ", len(m.Symbols)))
	}
	if !slices.Equal(left, []string{"kept 2", "linked 0", "unknown 0"}) {
		t.Errorf("with an advisory that names no function: %v", left)
	}
	c, calls = asGrype(t)
	if err := c.advisorySymbols(context.Background(), &res, wanted); err != nil {
		t.Fatal(err)
	}

	// The same ones again, of a DB that does not say when it was built: read again.
	if err := c.advisorySymbols(context.Background(), &res, wanted[:1]); err != nil || len(calls()) != 2 {
		t.Errorf("without the time of the DB: %v, %d calls", err, len(calls()))
	}
	// Of a DB that does: once, whoever asks, and the ones it does not know either.
	res.DBBuilt = time.Date(2026, 12, 21, 6, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			mine := Result{Matches: make([]model.Match, 7), DBBuilt: res.DBBuilt}
			if err := c.advisorySymbols(context.Background(), &mine, wanted); err != nil || len(mine.Matches[0].Symbols) != 2 || len(mine.Matches[5].Symbols) != 0 {
				t.Errorf("together: %v %+v", err, mine.Matches)
			}
		})
	}
	wg.Wait()
	before := len(calls())
	if err := c.advisorySymbols(context.Background(), &res, wanted); err != nil || len(calls()) != before || len(res.Matches[4].Symbols) != 2 {
		t.Errorf("known: %v, %d calls after %d", err, len(calls()), before)
	}
	one := []advisory{{0, "GHSA-aaaa-aaaa-1003", "github.com/klauspost/compress", "<1.17.0"}}
	if err := c.advisorySymbols(context.Background(), &res, one); err != nil || len(calls()) != before+1 || len(res.Matches[0].Symbols) != 3 ||
		!strings.HasSuffix(calls()[before], "--vuln=GHSA-aaaa-aaaa-1003 --pkg=github.com/klauspost/compress") {
		t.Errorf("one more: %v, %d calls after %d, %v", err, len(calls()), before, res.Matches[0].Symbols)
	}

	// More vulnerabilities and modules than a command line takes: in several.
	c, calls = asGrype(t)
	wanted = nil
	for i := range searchVulns + 1 {
		wanted = append(wanted, advisory{0, fmt.Sprintf("GHSA-aaaa-bbbb-%04d", i), fmt.Sprintf("example.org/m%03d", i%(searchModules+1)), ""})
	}
	wanted = append(wanted, advisory{1, "GHSA-aaaa-aaaa-1002", "golang.org/x/net", ""})
	res = Result{Matches: make([]model.Match, 2)}
	if err := c.advisorySymbols(context.Background(), &res, wanted); err != nil {
		t.Fatal(err)
	}
	asked := calls()
	count := func(i int, flag string) int { return strings.Count(asked[i], flag) }
	if len(asked) != 4 || count(0, "--vuln=") != searchVulns || count(0, "--pkg=") != searchModules || count(1, "--vuln=") != searchVulns || count(1, "--pkg=") != 2 ||
		count(2, "--vuln=") != 2 || count(2, "--pkg=") != searchModules || count(3, "--vuln=") != 2 || count(3, "--pkg=") != 2 {
		t.Errorf("%d calls", len(asked))
	}
	if got := strings.Join(res.Matches[1].Symbols, " "); got != "golang.org/x/net/html.Render golang.org/x/net/html.render1" || len(res.Matches[0].Symbols) != 0 {
		t.Errorf("in several calls: %q, %v", got, res.Matches[0].Symbols)
	}
}

// What was read from a DB is not kept for the next one, whichever answers last.
func TestAdvisoryCache(t *testing.T) {
	var c advisoryCache
	a := advisory{0, "GHSA-aaaa-aaaa-1002", "golang.org/x/net", "<0.13.0"}
	first, second := time.Date(2026, 12, 21, 6, 0, 0, 0, time.UTC), time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	if known, missing := c.known(first, []advisory{a}); len(known) != 0 || len(missing) != 1 {
		t.Fatalf("at first: %v, %v", known, missing)
	}
	// The next DB comes while the first one is read.
	if _, missing := c.known(second, []advisory{a}); len(missing) != 1 {
		t.Fatalf("with the next DB: %v", missing)
	}
	c.learn(first, map[advisoryKey]functions{a.key(): {true, []string{"of the first DB"}}})
	if known, missing := c.known(second, []advisory{a}); len(known) != 0 || len(missing) != 1 {
		t.Errorf("the next DB knows what the first one said: %v", known)
	}
	// A DB that cannot be read is said once, the one that tells no date too.
	for _, built := range []time.Time{{}, first, second, first} {
		if !c.firstFailure(built) || c.firstFailure(built) {
			t.Errorf("the DB built on %s: not said once", built)
		}
	}
	c.learn(second, map[advisoryKey]functions{a.key(): {true, []string{"of the next DB"}}})
	if known, missing := c.known(second, []advisory{a, {1, "GHSA-aaaa-aaaa-1003", "x", ""}}); len(missing) != 1 || !known[a.key()].found || !slices.Equal(known[a.key()].symbols, []string{"of the next DB"}) {
		t.Errorf("once read: %v, %v", known, missing)
	}
}

// What the twins rest on, checked with the real grype on a real SBOM (syft-json,
// made with SYFT_GOLANG_CAPTURE_SYMBOLS=all) named by PAINDASH_TEST_SBOM: to run
// on a bump of grype, with it and its DB at hand (tools/README.md). The twins
// change nothing of what grype finds for the modules, and what it finds for a
// twin alone is what it finds for the module once its functions are gone.
func TestTwinsAgainstGrype(t *testing.T) {
	path := os.Getenv("PAINDASH_TEST_SBOM")
	if path == "" {
		t.Skip("PAINDASH_TEST_SBOM names no SBOM")
	}
	sbom, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	type found struct{ vuln, purl, location string }
	c := &CLI{}
	match := func(prepare func(*document) map[string]sbomPackage) (linked, notLinked map[found]bool) {
		t.Helper()
		doc, err := decode(sbom)
		if err != nil {
			t.Fatal(err)
		}
		doc.pruneShadowedBinaries()
		twins := doc.addUpstream(upstreams)
		unlinked := prepare(doc)
		given, err := doc.encode()
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "sbom.json")
		if err := os.WriteFile(file, given, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := c.run(context.Background(), []string{"GRYPE_DB_AUTO_UPDATE=false"}, "grype", "sbom:"+file, "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		res, _, err := parseGrype(out, doc.foundBy(), twins, unlinked)
		if err != nil {
			t.Fatal(err)
		}
		linked, notLinked = map[found]bool{}, map[found]bool{}
		for _, m := range res.Matches {
			if f := (found{m.Vuln.ID, m.Pkg.PURL, m.Location}); m.NotLinked {
				notLinked[f] = true
			} else {
				linked[f] = true
			}
		}
		return linked, notLinked
	}
	alone, _ := match(func(*document) map[string]sbomPackage { return nil })
	withTwins, notLinked := match((*document).addUnlinked)
	byVersion, _ := match(func(d *document) map[string]sbomPackage {
		for i, p := range d.packages {
			if raw, ok := withoutSymbols(d.raw[i], p.ID); ok {
				d.raw[i], d.changed = raw, true
			}
		}
		return nil
	})
	if !maps.Equal(withTwins, alone) {
		t.Errorf("the twins change what grype finds for the modules: %d matches, %d without them", len(withTwins), len(alone))
	}
	dropped := map[found]bool{}
	for f := range byVersion {
		if !alone[f] {
			dropped[f] = true
		}
	}
	if !maps.Equal(notLinked, dropped) {
		t.Errorf("%d matches for the twins alone, and %d that the functions make grype drop", len(notLinked), len(dropped))
	}
	t.Logf("%s: %d matches, %d more that are not linked", path, len(alone), len(notLinked))
}

func TestConstraintOf(t *testing.T) {
	for found, want := range map[string]string{
		"<0.13.0 (go)": "<0.13.0", "<1.20.10||>=1.21.0-0,<1.21.3 (go)": "<1.20.10||>=1.21.0-0,<1.21.3", "none (unknown)": "", "": "", "<1": "<1",
		">=24.0.0,<25.0.6 (go)": ">=24.0.0,<25.0.6", "<1.20.10 || >=1.21.0-0, <1.21.3 (go)": "<1.20.10||>=1.21.0-0,<1.21.3",
	} {
		if got := constraintOf(found); got != want {
			t.Errorf("%q: %q, want %q", found, got, want)
		}
	}
}

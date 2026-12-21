package scan

import (
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

const grypeSample = `{
  "matches": [
    {
      "vulnerability": {
        "id": "GHSA-xxxx-yyyy-zzzz",
        "dataSource": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
        "severity": "High",
        "description": "",
        "cvss": [],
        "fix": {"versions": ["2.17.1"], "state": "fixed"}
      },
      "relatedVulnerabilities": [
        {"id": "CVE-2021-44228", "description": "Log4Shell", "cvss": [{"metrics": {"baseScore": 10.0}}]}
      ],
      "artifact": {"id": "pkg-log4j", "name": "log4j-core", "version": "2.14.1", "type": "java-archive", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "locations": [{"path": "/app/lib/log4j-core-2.14.1.jar"}]}
    },
    {
      "vulnerability": {
        "id": "CVE-2023-0001",
        "severity": "medium",
        "urls": ["https://example.org/CVE-2023-0001"],
        "cvss": [{"metrics": {"baseScore": 5.3}}, {"metrics": {"baseScore": 6.1}}],
        "fix": {"versions": [], "state": "not-fixed"}
      },
      "artifact": {"name": "zlib", "version": "1.2.13", "type": "apk", "purl": ""}
    }
  ],
  "descriptor": {"db": {"status": {"built": "2026-10-21T04:12:00Z", "valid": true}}}
}`

func TestParseGrype(t *testing.T) {
	res, _, err := parseGrype([]byte(grypeSample), map[string]string{"pkg-log4j": "java-archive-cataloger"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.DBBuilt.IsZero() || res.DBBuilt.Day() != 21 {
		t.Errorf("DBBuilt = %v", res.DBBuilt)
	}
	if len(res.Matches) != 2 {
		t.Fatalf("got %d matches", len(res.Matches))
	}

	m := res.Matches[0]
	if m.Vuln.ID != "CVE-2021-44228" || len(m.Vuln.Aliases) != 1 || m.Vuln.Aliases[0] != "GHSA-xxxx-yyyy-zzzz" {
		t.Errorf("GHSA not mapped to its CVE: id=%s aliases=%v", m.Vuln.ID, m.Vuln.Aliases)
	}
	if m.Vuln.Description != "Log4Shell" || m.Vuln.CVSS == nil || *m.Vuln.CVSS != 10 {
		t.Errorf("related data not used: %+v", m.Vuln)
	}
	if len(m.FixedIn) != 1 || m.FixedIn[0] != "2.17.1" {
		t.Errorf("FixedIn = %v", m.FixedIn)
	}

	m = res.Matches[1]
	if m.Vuln.Severity != model.Medium || *m.Vuln.CVSS != 6.1 || m.Vuln.URL != "https://example.org/CVE-2023-0001" {
		t.Errorf("unexpected vuln %+v", m.Vuln)
	}
	if m.FixedIn != nil {
		t.Errorf("not-fixed should have no FixedIn, got %v", m.FixedIn)
	}
	if m.Pkg.PURL != "pkg:generic/zlib@1.2.13" {
		t.Errorf("PURL fallback = %s", m.Pkg.PURL)
	}
	if res.Matches[0].Source != model.SourceManifest || res.Matches[0].Location != "/app/lib/log4j-core-2.14.1.jar" {
		t.Errorf("log4j source/location = %s %s", res.Matches[0].Source, res.Matches[0].Location)
	}
	if m.Source != model.SourceOS { // no cataloger known: from the apk type
		t.Errorf("zlib source = %s", m.Source)
	}
}

func TestRedact(t *testing.T) {
	in := `GET https://prod-us-east-1-starport-layer-bucket.s3.us-east-1.amazonaws.com/abc/def?X-Amz-Algorithm=AWS4&X-Amz-Credential=ASIA123&X-Amz-Security-Token=tok&X-Amz-Signature=sig: 403 Forbidden`
	got := Redact(in)
	if strings.Contains(got, "ASIA123") || strings.Contains(got, "tok") || strings.Contains(got, "sig:") && strings.Contains(got, "Signature") {
		t.Fatalf("credentials not redacted: %s", got)
	}
	if got != `GET https://prod-us-east-1-starport-layer-bucket.s3.us-east-1.amazonaws.com/abc/def?…: 403 Forbidden` {
		t.Errorf("Redact = %s", got)
	}
	// What a registry client can print, and what must stay readable. TOKEN and
	// JWT stand for secrets, kept out of the source for the secret scanners.
	token := strings.Repeat("a1B2c3D4", 5)
	fill := strings.NewReplacer("TOKEN", token, "JWT", "eyJ"+token+".eyJ"+token+"."+token).Replace
	for in, want := range map[string]string{
		`GET https://robot:hunter2@registry.example/v2/: 401`:             `GET https://…@registry.example/v2/: 401`,
		`Authorization: Bearer JWT`:                                       `Authorization: Bearer …`,
		`header "authorization: basic TOKEN==" refused`:                   `header "authorization: basic …" refused`,
		`got JWT from the registry`:                                       `got … from the registry`,
		`{"token":"TOKEN","expires_in":300}`:                              `{"token":"…","expires_in":300}`,
		`{"auths":{"ghcr.io":{"auth":"TOKEN="}}}`:                         `{"auths":{"ghcr.io":{"auth":"…"}}}`,
		`identitytoken=TOKEN client_secret: TOKEN`:                        `identitytoken=… client_secret: …`,
		`login failed for robot, password: hunter, retrying`:              `login failed for robot, password: …, retrying`,
		`denied for ghp_TOKEN`:                                            `denied for …`,
		`failed to fetch anonymous token: unexpected status: 403`:         `failed to fetch anonymous token: unexpected status: 403`,
		`no basic auth credentials`:                                       `no basic auth credentials`,
		`WWW-Authenticate: Bearer realm="https://ghcr.io/token"`:          `WWW-Authenticate: Bearer realm="https://ghcr.io/token"`,
		`invalid credentials: UNAUTHORIZED: authentication required`:      `invalid credentials: UNAUTHORIZED: authentication required`,
		`no child with platform linux/amd64 in index r@sha256:9f86d08188`: `no child with platform linux/amd64 in index r@sha256:9f86d08188`,
	} {
		if got := Redact(fill(in)); got != want {
			t.Errorf("Redact(%s)\n got %s\nwant %s", in, got, want)
		}
	}
}

// The functions matched in a Go binary, and an advisory that names none.
func TestGoSymbols(t *testing.T) {
	res, _, err := parseGrype([]byte(`{"matches": [
		{"vulnerability": {"id": "GO-2099-0001", "severity": "High"}, "relatedVulnerabilities": [{"id": "CVE-2099-0001"}],
		 "matchDetails": [
			{"type": "exact-direct-match", "found": {"versionConstraint": "<1.21.8", "matchedSymbols": ["net/http.http2Transport.RoundTrip", "net/http.Client.Do"]}},
			{"type": "cpe-match", "found": {"matchedSymbols": ["net/http.Client.Do", "net/http.Get"], "cpes": ["cpe:2.3:a:golang:go"]}}],
		 "artifact": {"name": "stdlib", "version": "go1.21.0", "type": "go-module", "purl": "pkg:golang/stdlib@1.21.0"}},
		{"vulnerability": {"id": "CVE-2099-0002", "severity": "High"}, "matchDetails": [{"found": {"versionConstraint": "<2"}}],
		 "artifact": {"name": "example.org/m", "version": "v1.0.0", "type": "go-module", "purl": "pkg:golang/example.org/m@v1.0.0"}}]}`), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := res.Matches[0].Symbols, []string{"net/http.Client.Do", "net/http.Get", "net/http.http2Transport.RoundTrip"}; !slices.Equal(got, want) {
		t.Errorf("functions: %v, want %v", got, want)
	}
	if got := res.Matches[1].Symbols; len(got) != 0 {
		t.Errorf("an advisory without functions: %v", got)
	}
}

func TestOutdated(t *testing.T) {
	for sbom, want := range map[string]bool{
		`{"artifacts":[{"id":"a","foundBy":"dpkg-db-cataloger"},{"id":"b","foundBy":"go-module-binary-cataloger"}]}`: true,
		`{"artifacts":[{"id":"a","foundBy":"dpkg-db-cataloger"},{"id":"b","foundBy":"go-module-file-cataloger"}]}`:   false,
		`{"artifacts":[]}`: false,
		`not json`:         false,
	} {
		if got := Outdated([]byte(sbom)); got != want {
			t.Errorf("%s: %v", sbom, got)
		}
	}
}

// The functions of every module by default, less when asked.
func TestCaptureSymbols(t *testing.T) {
	t.Setenv("SYFT_GOLANG_CAPTURE_SYMBOLS", "")
	if got := syftEnv(); !slices.Equal(got, []string{"SYFT_GOLANG_CAPTURE_SYMBOLS=all"}) {
		t.Errorf("by default: %v", got)
	}
	t.Setenv("SYFT_GOLANG_CAPTURE_SYMBOLS", "extended-stdlib")
	if got := syftEnv(); len(got) != 0 {
		t.Errorf("over the one asked for: %v", got)
	}
}

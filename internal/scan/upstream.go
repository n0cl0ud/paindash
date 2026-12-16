package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Upstream describes packages that a project builds itself, in the format of a
// distribution and often under the name that the distribution uses: nginx from
// nginx.org, PostgreSQL from apt.postgresql.org, MySQL... The advisories of the
// distribution do not know them, or compare them with the fixes of its own,
// older build: their vulnerabilities would be missed.
type Upstream struct {
	Name string `json:"name"` // of the package: a regular expression, matched as a whole
	// Marker tells the project's build: a part of the maintainer (deb, apk), the
	// vendor (rpm) or the version. "" when the name is enough.
	Marker string   `json:"marker"`
	CPEs   []string `json:"cpes"` // vendor:product in the NVD

	re *regexp.Regexp
}

// The packages of the official images, and of the repositories most used in the
// others. Only the one with the server: the CVEs are those of the whole product.
var upstreams = mustCompile([]Upstream{
	{Name: `nginx`, Marker: "nginx-packaging@", CPEs: []string{"f5:nginx", "f5:nginx_open_source", "nginx:nginx"}},
	{Name: `postgresql-\d+|postgresql\d+-server`, Marker: "pgdg", CPEs: []string{"postgresql:postgresql"}},
	{Name: `mariadb-server(-core)?(-\d+\.\d+)?`, Marker: "mariadb", CPEs: []string{"mariadb:mariadb"}},
	{Name: `mysql-community-server(-core|-minimal)?`, CPEs: []string{"oracle:mysql", "oracle:mysql_server", "mysql:mysql"}},
	{Name: `mongodb-(org|enterprise)-server`, CPEs: []string{"mongodb:mongodb"}},
	{Name: `redis-server`, Marker: "redis@redis.io", CPEs: []string{"redis:redis", "redislabs:redis"}},
	{Name: `nodejs`, Marker: "nodesource", CPEs: []string{"nodejs:node.js"}},
})

func mustCompile(us []Upstream) []Upstream {
	for i := range us {
		if err := us[i].compile(); err != nil {
			panic(err)
		}
	}
	return us
}

// vendor:product, in the characters of a CPE 2.3 formatted string.
var cpeName = regexp.MustCompile(`^[a-z0-9._\\/+-]+:[a-z0-9._\\/+-]+$`)

func (u *Upstream) compile() (err error) {
	if u.Name == "" || len(u.CPEs) == 0 {
		return fmt.Errorf("upstream package %q: a name and at least one CPE are required", u.Name)
	}
	for _, c := range u.CPEs {
		if !cpeName.MatchString(c) {
			return fmt.Errorf("upstream package %s: %q: want vendor:product", u.Name, c)
		}
	}
	if u.re, err = regexp.Compile(`^(?i:` + u.Name + `)$`); err != nil {
		return fmt.Errorf("upstream package %s: %w", u.Name, err)
	}
	return nil
}

// ParseUpstream reads packages to add to the built-in ones, as a JSON list.
func ParseUpstream(s string) ([]Upstream, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	var us []Upstream
	if err := dec.Decode(&us); err != nil {
		return nil, err
	}
	for i := range us {
		if err := us[i].compile(); err != nil {
			return nil, err
		}
	}
	return us, nil
}

// Rules identifies the matching rules in use: with other packages to look for,
// the stored SBOMs are rematched too.
func Rules(extra []Upstream) string {
	if len(extra) == 0 {
		return RulesVersion
	}
	var b bytes.Buffer
	_ = json.NewEncoder(&b).Encode(extra)
	return fmt.Sprintf("%s-%x", RulesVersion, sha256.Sum256(b.Bytes()))[:len(RulesVersion)+9]
}

// upstreamVersion is the version of the project in the one of a package:
// "1.25.3" in "1.25.3-1~bookworm", "11.2.2" in "1:11.2.2+maria~ubu2204".
var upstreamVersion = regexp.MustCompile(`^(?:\d+:)?(\d+(?:\.\d+)*)`)

// addUpstream gives each package built by its project a twin that grype
// matches by CPE, on the version of the project. It returns the packages that
// the twins stand for, by twin ID. The twins are never stored.
func (d *document) addUpstream(table []Upstream) map[string]sbomPackage {
	twins := map[string]sbomPackage{}
	done := map[string]bool{} // once for mysql-community-server and its -core
	for i := range len(d.packages) {
		p := d.packages[i]
		if p.Type != "deb" && p.Type != "rpm" && p.Type != "apk" {
			continue
		}
		v := upstreamVersion.FindStringSubmatch(p.Version)
		row := slices.IndexFunc(table, func(u Upstream) bool { return u.re.MatchString(p.Name) && u.built(p, d.raw[i]) })
		if v == nil || row < 0 || done[fmt.Sprint(row, v[1])] {
			continue
		}
		done[fmt.Sprint(row, v[1])] = true
		type cpe struct {
			CPE    string `json:"cpe"`
			Source string `json:"source"`
		}
		var cpes []cpe
		for _, c := range table[row].CPEs {
			cpes = append(cpes, cpe{"cpe:2.3:a:" + c + ":" + v[1] + ":*:*:*:*:*:*:*", "paindash"})
		}
		// Without a location: grype drops the binaries found in a file that
		// belongs to a package of the distribution.
		raw, _ := json.Marshal(map[string]any{
			"id": "upstream-" + p.ID, "name": p.Name, "version": v[1], "type": "binary", "foundBy": "paindash",
			"locations": []string{}, "licenses": []string{}, "language": "", "cpes": cpes, "purl": "",
		})
		twins["upstream-"+p.ID] = p
		d.raw, d.changed = append(d.raw, raw), true
	}
	return twins
}

// built tells whether the project built the package, from its raw entry.
func (u Upstream) built(p sbomPackage, raw []byte) bool {
	var pkg struct {
		Metadata struct {
			Maintainer string `json:"maintainer"`
			Vendor     string `json:"vendor"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(raw, &pkg)
	from := p.Version + "\n" + pkg.Metadata.Maintainer + "\n" + pkg.Metadata.Vendor
	return strings.Contains(strings.ToLower(from), strings.ToLower(u.Marker))
}

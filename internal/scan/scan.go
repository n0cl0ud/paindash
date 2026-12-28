// Package scan produces SBOMs and matches them against a vulnerability DB.
//
// The CLI implementation runs pinned syft and grype binaries shipped in the
// container image rather than importing them as libraries: their Go APIs move
// fast, their CLIs and JSON outputs are stable, and grype manages its own DB.
package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

type Result = model.ScanResult

type Scanner interface {
	// SBOM generates an SBOM for a pullable image reference (repo@sha256:...).
	SBOM(ctx context.Context, ref string) ([]byte, error)
	// Match matches an SBOM against the current vulnerability DB.
	Match(ctx context.Context, sbom []byte) (Result, error)
	// UpdateDB refreshes the vulnerability DB and returns its build time.
	UpdateDB(ctx context.Context) (time.Time, error)
}

type CLI struct {
	Syft        string        // path to syft, default "syft"
	Grype       string        // path to grype, default "grype"
	SBOMTimeout time.Duration // pulling large images can be slow
	Upstream    []Upstream    // packages to add to the built-in ones
	// PrivateHosts are the hosts, with wildcards and maybe a port, that syft may
	// reach on a private address, besides the registry of the image: where it gets
	// its tokens, or its layers. See ValidatePrivateHosts.
	PrivateHosts []string
	// Warn tells what a match goes on without: nobody when nil.
	Warn func(msg string, args ...any)

	advisories advisoryCache
}

func (c *CLI) SBOM(ctx context.Context, ref string) ([]byte, error) {
	timeout := c.SBOMTimeout
	if timeout == 0 {
		timeout = 15 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// registry: pulls straight from the registry, no container daemon needed.
	// No -q: it also hides the error explaining a failed pull.
	syft := or(c.Syft, "syft")
	registry, _ := registryOf(ref)
	login, err := ecrLogin(ctx, registry)
	if err != nil {
		return nil, err
	}
	out, err := newEgress(ctx, registry, c.PrivateHosts)
	if err != nil {
		return nil, err
	}
	defer out.close()
	env := slices.Concat(syftEnv(), login, out.env())
	sbom, err := c.run(ctx, env, syft, "scan", "registry:"+ref, "-o", "syft-json")
	// syft picks the variant of its own platform, and a cluster can mix amd64
	// and arm64 nodes: an image built for the other one only has a variant for it.
	var ce *cmdError
	if errors.As(err, &ce) && otherPlatform != "" && strings.Contains(ce.stderr, "no child with platform") {
		sbom, err = c.run(ctx, env, syft, "scan", "registry:"+ref, "--platform", otherPlatform, "-o", "syft-json")
	}
	return sbom, out.explain(err)
}

// syftEnv asks for the functions that Go binaries link, as grype does when it
// scans an image itself: it then reports a vulnerability only when the binary
// has one of its functions. They make most of the SBOM of a large binary:
// "extended-stdlib" keeps those of the standard library and golang.org/x only.
func syftEnv() []string {
	const name = "SYFT_GOLANG_CAPTURE_SYMBOLS"
	if os.Getenv(name) != "" {
		return nil
	}
	return []string{name + "=all"}
}

var otherPlatform = map[string]string{"amd64": "linux/arm64", "arm64": "linux/amd64"}[runtime.GOARCH]

func (c *CLI) Match(ctx context.Context, sbom []byte) (Result, error) {
	// Applied at match time so that stored SBOMs benefit on the next rematch.
	doc, err := decode(sbom)
	if err != nil {
		return Result{}, err
	}
	doc.pruneShadowedBinaries()
	distro, twins := doc.distribution(), doc.addUpstream(slices.Concat(upstreams, c.Upstream))
	unlinked := doc.addUnlinked()
	if sbom, err = doc.encode(); err != nil {
		return Result{}, err
	}
	f, err := os.CreateTemp("", "sbom-*.json")
	if err != nil {
		return Result{}, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(sbom); err != nil {
		f.Close()
		return Result{}, err
	}
	if err := f.Close(); err != nil {
		return Result{}, err
	}
	asked := ctx
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	// The DB is only updated by UpdateDB so that every image of a rematch run
	// is matched against the same DB build.
	out, err := c.run(ctx, []string{"GRYPE_DB_AUTO_UPDATE=false"}, or(c.Grype, "grype"), "sbom:"+f.Name(), "-o", "json")
	if err != nil {
		return Result{}, err
	}
	res, advisories, err := parseGrype(out, doc.foundBy(), twins, unlinked)
	if err == nil && len(advisories) > 0 {
		err = c.advisorySymbols(asked, &res, advisories) // on its own time: the match is made
	}
	if err != nil {
		return Result{}, err
	}
	res.Distro = distro
	return fromScanner(res) // the same checks, wherever grype runs
}

func (c *CLI) UpdateDB(ctx context.Context) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	grype := or(c.Grype, "grype")
	var env []string
	if strings.HasPrefix(os.Getenv("GRYPE_DB_UPDATE_URL"), "s3::") {
		env = awsVars(os.Environ()) // a mirror in a private bucket
	}
	if _, err := c.run(ctx, env, grype, "db", "update"); err != nil {
		return time.Time{}, err
	}
	out, err := c.run(ctx, nil, grype, "db", "status", "-o", "json")
	if err != nil {
		return time.Time{}, err
	}
	var status map[string]any
	if err := json.Unmarshal(out, &status); err != nil {
		return time.Time{}, fmt.Errorf("grype db status: %w", err)
	}
	if t, ok := findBuilt(status); ok {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("grype db status: no build time in %s", truncate(string(out), 200))
}

// Variables syft and grype get from paindash: what they need to run, to reach
// the registries and the vulnerability DB, and their own settings.
var (
	scannerVars = []string{
		"PATH", "HOME", "TMPDIR", "DOCKER_CONFIG",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"GODEBUG", "GOMAXPROCS", "GOMEMLIMIT",
		"TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", // paindash scan on Windows
	}
	scannerPrefixes = []string{"SYFT_", "GRYPE_", "SSL_CERT_", "XDG_"}
)

// scannerEnv keeps the variables of environ meant for the scanners. They parse
// whatever the images contain: the rest of the environment, with the database
// URL and the identity provider's and Prometheus credentials, stays out. The AWS
// ones are for the ECR credential helper, which parses no image (ecrLogin).
func scannerEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		name = strings.ToUpper(name) // http_proxy, or Path on Windows
		if slices.Contains(scannerVars, name) || slices.ContainsFunc(scannerPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			out = append(out, kv)
		}
	}
	return out
}

// awsVars are the variables of environ that lead to the AWS credentials.
func awsVars(environ []string) []string {
	var out []string
	for _, kv := range environ {
		if strings.HasPrefix(strings.ToUpper(kv), "AWS_") {
			out = append(out, kv)
		}
	}
	return out
}

func (c *CLI) run(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(scannerEnv(os.Environ()), env...)
	var stderr lastBytes
	stdout := capped{max: maxOutput}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if stdout.full {
			err = errTooLarge
		}
		return nil, &cmdError{name, args[0], err, Redact(ansi.ReplaceAllString(strings.TrimSpace(string(stderr.buf)), ""))}
	}
	return stdout.buf.Bytes(), nil
}

// maxOutput is several times what the largest images give: an image built to
// give more must not take the memory of paindash.
const maxOutput = 256 << 20

var errTooLarge = fmt.Errorf("more than %d MB of output", maxOutput>>20)

// capped is a buffer that refuses to grow above max, which stops the command.
type capped struct {
	buf  bytes.Buffer // not embedded: its other methods know no limit
	max  int
	full bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		c.full = true
		return 0, errTooLarge
	}
	return c.buf.Write(p)
}

// lastBytes keeps the end of what is written, where the cause of an error is.
type lastBytes struct{ buf []byte }

func (l *lastBytes) Write(p []byte) (int, error) {
	const keep = 64 << 10
	l.buf = append(l.buf, p[max(0, len(p)-keep):]...)
	if extra := len(l.buf) - keep; extra > 0 {
		l.buf = append(l.buf[:0], l.buf[extra:]...)
	}
	return len(p), nil
}

type cmdError struct {
	name, arg string
	err       error
	stderr    string // redacted
}

// Error keeps the end of the output, where the cause is, without the pages that
// syft was answered: every reader sees that error, and whoever names an image
// has a say in who answers.
func (e *cmdError) Error() string {
	return fmt.Sprintf("%s %s: %v: %s", e.name, e.arg, e.err, tail(withoutAnswers(e.stderr), 600))
}

// answered is what quotes an answer that is not one of a registry, up to the
// end, as it has the lines it wants: go-containerregistry (transport.Error, and
// a token without one), and net/http for what does not speak HTTP. The errors
// that a registry words itself (code, message) stay: they tell what to do.
var answered = regexp.MustCompile(`(?s)(unexpected status code \d{3}[^:\n]{0,40}): .*|(no token in bearer response|malformed (?:HTTP|MIME)[^":\n]{0,40})[: ].*`)

func withoutAnswers(s string) string { return answered.ReplaceAllString(s, "$1$2") }

func (e *cmdError) Unwrap() error { return e.err }

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

var (
	ansi     = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	urlQuery = regexp.MustCompile(`(https?://[^\s?"']+)\?[^\s"']*[^\s"':,.)]`)
	// user:password@ in a URL.
	urlUser = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^\s/@"']+@`)
	// Tokens that name themselves: JWTs, GitHub, GitLab and Docker Hub tokens.
	knownToken = regexp.MustCompile(`\beyJ[\w-]{8,}(\.[\w-]+){1,2}|\b(gh[a-z]_|github_pat_|glpat-|dckr_pat_)[\w-]{10,}`)
	// What follows an authentication scheme or the name of a secret.
	password = regexp.MustCompile(`(?i)(passw(?:or)?d["']?\s*[:=]\s*["']?)[^\s"',;]+`)
	secret   = regexp.MustCompile(`(?i)((?:\b(?:bearer|basic)\s+|(?:token|secret|auth(?:orization)?|api[_-]?key|credentials?)["']?\s*[:=]\s*["']?))([A-Za-z0-9._~+/=-]{8,})`)
)

// Redact drops the credentials a registry client can print from scanner
// output, before it is stored and shown to every reader: URL query strings
// (registry blob redirects are pre-signed: X-Amz-Credential, X-Amz-Signature...),
// passwords in URLs, bearer and basic tokens, and values named as secrets.
func Redact(s string) string {
	s = urlQuery.ReplaceAllString(s, "$1?…")
	s = urlUser.ReplaceAllString(s, "$1…@")
	s = knownToken.ReplaceAllString(s, "…")
	s = password.ReplaceAllString(s, "$1…")
	return secret.ReplaceAllStringFunc(s, func(m string) string {
		p := secret.FindStringSubmatch(m)
		if !random(p[2]) {
			return m
		}
		return p[1] + "…"
	})
}

// random tells an encoded secret from a word ("anonymous token: unexpected
// status", "Basic credentials"): it has digits, or mixes cases.
func random(s string) bool {
	return strings.ContainsAny(s, "0123456789") || s[1:] != strings.ToLower(s[1:]) && s != strings.ToUpper(s)
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

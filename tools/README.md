# Scanners built from source

syft, grype and the credential helper that lets syft pull from Amazon ECR are built in the
Dockerfile from these modules instead of their release binaries. That way we can:

- keep versions released at least two weeks ago;
- compile them with our Go toolchain (stdlib fixes);
- override vulnerable dependencies;
- keep every dependency in a `go.sum`, under the eyes of Dependabot and govulncheck.

Each module pins its program with a `tool` directive. Only these dependencies differ from
upstream (and the `golang.org/x` modules they pull along):

| Module | In | Override | Why |
|---|---|---|---|
| `golang.org/x/net` | syft, grype | v0.62.0 → v0.65.0 | CVE-2026-97044 (IDNA), CVE-2026-97047 (HTTP/2 trailers) |
| `golang.org/x/crypto` | syft, grype | v0.58.0 → v0.62.0 | GO-2026-5932: drops the unmaintained `openpgp` packages |
| `golang.org/x/sys` | ecr-login | v0.20.0 → v0.51.0 | CVE-2026-39824 (Windows only, but image scanners report it) |

Dependabot (gomod, one entry per module) proposes the bumps of each program once a release is two
weeks old, and the security updates at once. On a bump, drop the overrides that upstream has
caught up with.

On a bump of grype, also check what [not linked](../docs/guide.md#not-linked) rests on: paindash gives
it each Go module twice, with its functions and without, and expects the second to change nothing for
the first. With the new grype and its database at hand, on the SBOM of an image with Go binaries, and
of one whose Go binaries belong to a package of its distribution:

```sh
SYFT_GOLANG_CAPTURE_SYMBOLS=all syft scan registry:registry.access.redhat.com/ubi9/skopeo -o syft-json > sbom.json
PAINDASH_TEST_SBOM=$PWD/sbom.json go test ./internal/scan -run TestTwinsAgainstGrype -v
```

## Checking the binaries

`contribs/audit-scanners <image>` runs govulncheck in binary mode on these programs in a built
image. They are stripped (`-ldflags="-s -w"`): govulncheck cannot read which functions they link, and
[reports](https://github.com/golang/vuln/blob/v1.9.0/internal/vulncheck/binary.go#L107-L111) every
vulnerability of their modules whose advisory names functions, linked or not. That errs on the safe
side: paindash itself tells [what a binary links](../docs/guide.md#not-linked). CI runs it on every
build and fails on any that [`accepted-vulns.txt`](accepted-vulns.txt) does not list. Accept one only when no
fixed version exists and paindash never runs the vulnerable code, and say why on its line.

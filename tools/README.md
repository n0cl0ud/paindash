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

## Checking the binaries

`contribs/audit-scanners <image>` runs govulncheck in binary mode on these programs in a built
image: it only reports vulnerabilities whose functions are linked in. CI runs it on every build and
fails on any that [`accepted-vulns.txt`](accepted-vulns.txt) does not list. Accept one only when no
fixed version exists and paindash never runs the vulnerable code, and say why on its line.

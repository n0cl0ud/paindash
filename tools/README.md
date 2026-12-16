# Scanners built from source

syft and grype are built in the Dockerfile from these modules instead of their release
binaries. That way we can:

- keep versions released at least two weeks ago;
- compile them with our Go toolchain (stdlib fixes);
- override vulnerable dependencies.

Each module pins its scanner with a `tool` directive. Only these dependencies differ from
upstream (and the `golang.org/x` modules they pull along):

| Module | Override | Why |
|---|---|---|
| `golang.org/x/net` | v0.62.0 → v0.65.0 | CVE-2026-97044 (IDNA), CVE-2026-97047 (HTTP/2 trailers) |
| `golang.org/x/crypto` | v0.58.0 → v0.62.0 | GO-2026-5932: drops the unmaintained `openpgp` packages |

Dependabot (gomod, `/tools/syft` and `/tools/grype`) proposes the scanner bumps once a release is
two weeks old, and the security updates at once. On a bump, drop the overrides that upstream has
caught up with.

## Checking the binaries

`contribs/audit-scanners <image>` runs govulncheck in binary mode on the syft and grype of a built
image: it only reports vulnerabilities whose functions are linked in. CI runs it on every build and
fails on any that [`accepted-vulns.txt`](accepted-vulns.txt) does not list. Accept one only when no
fixed version exists and paindash never runs the vulnerable code, and say why on its line.

# Roadmap

What is next, roughly in priority order, and the known issues. Decisions behind the current scope:
[docs/decisions.md](docs/decisions.md).

## Next

- **Kubernetes API inventory source**, for clusters without Prometheus: in-cluster, one cluster per
  instance, env set by configuration (the `inventory.Source` interface is ready).
- **Gateway API** `HTTPRoute` in the exposure model.
- **Signed assertions of other identity-aware proxies** (Cloudflare Access, Google IAP), checked
  like Pomerium's. Trusting plain identity headers (oauth2-proxy) only after a threat model.
- **Passkeys for local accounts** (WebAuthn): passkey-only accounts (`*` alone in place of the
  hash) with user verification, enrolled after a fresh sign-in or through a short-lived invitation
  (`paindash passkey invite`); `*` in front of a hash keeps locking the account, passkeys included.
  Identity providers and Pomerium already offer passkeys in the other modes.
- **A database without a password on other clouds** (Cloud SQL, Azure Database), like IAM
  authentication on Amazon RDS.
- **Dependabot alerts ingestion**, to cross-check source-level alerts with what runs.
- **CVE delta on GitOps pull requests**: comment the vulnerabilities an image bump adds or removes.

- **Scanners in a pod of their own, by default.** The chart deploys them there on request
  (`scanner.pod.enabled`): their own memory limit, and nothing of paindash within reach. As the default,
  the role that pulls and the pull secret change pods at the upgrade: that needs its release notes, and
  an egress of the scanner that is closed to the instance metadata whatever `networkPolicy.enabled`.
- **Groups of API tokens** read again when their owner signs in (`oidc`, `pomerium`): today they are the ones
  of the day the token was made, for 90 days at most.

## Known issues and limits

- **Single replica only** (scan queue, history writer and grype cache assume one pod).
- **History is written by the `/metrics` collection loop**: it works because the loop always runs,
  but the two concerns are coupled.
- **Stopped images are not rematched**: if a digest comes back within the retention period, its
  findings date from the last DB it was matched against until the next DB check (an hour at most).
- **IRSA with `automountServiceAccountToken: false`**: the EKS webhook projects its own token, so
  ECR pulls should work, but this has not been tested yet with the chart.
- **A scanner in a pod of its own that restarts while the mirror of the vulnerability database is
  away** is not ready until the mirror is back, even with a database on its volume: it only tells that
  it has one after an update that worked.
- **Behind a mesh or a proxy**, a scanner that is away still fails the scans, three attempts each:
  what answers in its place cannot be told from a scanner that an image stopped.
- **No bound on the wait for a scanner**: one that an image took over can hold an image back for as
  long as it refuses to answer for it. It could already lie about what that image contains.

## Maintenance

- **syft, grype and the ECR credential helper**: bump only to releases at least two weeks old
  (`tools/README.md`); Dependabot opens the PRs after that delay.
- **Node**: the build image follows the active LTS; move `node` and `@types/node` majors by hand when
  the next LTS lands (Dependabot ignores their majors).
- **The scanners' Go dependencies**: CI runs govulncheck on the built binaries
  (`contribs/audit-scanners`). An advisory without a fixed version goes to
  `tools/accepted-vulns.txt` only when paindash never runs the vulnerable code.

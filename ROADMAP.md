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
  (`scanner.pod.enabled`): their own memory limit, and nothing of paindash within reach. Before it is the
  default: paindash should wait for a scanner that is away rather than count failed scans, and the scanner
  should load the vulnerability database by itself, to do without a persistent volume.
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

## Maintenance

- **syft, grype and the ECR credential helper**: bump only to releases at least two weeks old
  (`tools/README.md`); Dependabot opens the PRs after that delay.
- **Node**: the build image follows the active LTS; move `node` and `@types/node` majors by hand when
  the next LTS lands (Dependabot ignores their majors).
- **The scanners' Go dependencies**: CI runs govulncheck on the built binaries
  (`contribs/audit-scanners`). An advisory without a fixed version goes to
  `tools/accepted-vulns.txt` only when paindash never runs the vulnerable code.

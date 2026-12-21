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

- **An egress of the scanner closed to the instance metadata**, whatever `networkPolicy.enabled`: with
  the IAM role of the node, the pod of the scanner has it too. Not done by a rule of the chart yet: a
  node-local DNS cache is on a link-local address, and some network plugins do not let an `ipBlock`
  reach the addresses of the nodes.
- **Service tokens**, for a script that belongs to nobody: made from the command line, bound to groups
  in the access policy, without an owner whose sign-ins keep them awake. Today a token is a person's,
  and sleeps a week after their last sign-in (`oidc`, `pomerium`).
- **A scanner without a secret to keep**, with a certificate that Kubernetes issues and renews (pod
  certificates): its signer of serving certificates, `kubernetes.io/service-serving`, is alpha in
  Kubernetes 1.38 and off by default. Until then, paindash and its scanner derive their keys from a
  token that nothing changes by itself ([decision 31](docs/decisions.md)).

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
- **The link between paindash and its scanner was not tried under a service mesh**: it is TLS from one
  pod to the other, which a mesh carries as it is or not at all.
- **One secret for both ends of that link**: the scanner holds what paindash holds of it, and has no
  identity of its own there. Whoever reads the Secret of the token can ask the scanner, and answer in
  its place.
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

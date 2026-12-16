# Security

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository (Security tab → "Report a vulnerability"). Do not open a public issue.

You will get an answer within a week. Fixes are released as a new version, with an advisory once
users have had time to upgrade.

## Supported versions

The latest release.

## Trust model

- **Cluster metadata, read-only.** paindash queries a Prometheus-compatible API for
  kube-state-metrics series. It has no Kubernetes API access (its ServiceAccount token is not even
  mounted). Whoever can write to that backend can name an image for paindash to pull: if it is shared,
  list your registries in `PAINDASH_REGISTRY_ALLOW`.
- **Registry credentials.** syft pulls the images that run to build their SBOM, with the pull
  secret (and, on AWS, the ECR credential helper) you configure. They are never logged.
- **Scanners.** syft and grype parse the content of images nobody vetted. They run as separate
  processes with a reduced environment: the registry credentials above, but none of paindash's own
  secrets (database, identity provider, Prometheus).
- **Outbound.** The vulnerability database (grype, configurable mirror), CISA KEV and FIRST EPSS
  (`PAINDASH_ENRICH=off` disables the last two).
- **Writes.** Only to its own PostgreSQL database. It never writes to a cluster, a registry or a
  repository. Fix prompts are text for you to paste into a coding agent; paindash runs nothing.
- **Sensitive data.** The database and the UI list everything you run and its vulnerabilities:
  restrict access to both.
- **Authentication.** Pomerium's signed assertion, OpenID Connect, or local accounts (bcrypt hashes,
  rate-limited sign-in), with encrypted session cookies for the last two; editor groups limit who
  records exceptions. `PAINDASH_AUTH=disabled` is for local use or a trusted authenticating proxy
  only.
- **Sessions.** Signing out ends a session at once. A local account that is removed or changed loses its
  sessions within seconds; someone removed from an OpenID Connect provider stays in until the session
  expires (`PAINDASH_SESSION_TTL`, 1 hour by default). Whoever has the key that seals the sessions can
  make one for anybody: it is in the database, and its backups, unless `PAINDASH_SESSION_KEY_FILE` gives
  another.
- **API tokens.** Shown once, stored as a SHA-256 hash, 90 days at most. They only read `/api/v1/`: no
  token can record an exception. Those of a local account end with it; with OpenID Connect or Pomerium,
  revoke the ones of someone who leaves (`paindash token revoke <user>`).
- **paindash-agent** runs on a user's computer with such a token, kept in a file that only they can read.
  It sends it to that paindash only, over https, and never prints it.
- **Internal port.** `/metrics`, `/healthz` and `/readyz` are served on port 9090 without
  authentication, on a Service of their own that stays inside the cluster: never route it. The
  chart's optional NetworkPolicy closes it to everyone but your Prometheus.
- **Supply chain.** syft, grype and the ECR credential helper are built from pinned sources; every
  base image and CI action is pinned by digest. CI scans the image on each platform, then signs it,
  before any tag points to it; it carries SLSA provenance and an SBOM.
- **Runtime image.** Chainguard static (Wolfi): no shell, no package manager, no libc, a CA bundle
  that follows Mozilla's. It runs as UID 10001 with a read-only root filesystem (chart and
  manifests); to look inside the pod, attach an ephemeral container with `kubectl debug`.

## Verifying a release

The image and the Helm chart are signed by the workflow that built them, without a key to
distribute: the certificate names the workflow and the tag it ran for. With
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3:

```sh
VERSION=0.2.0
for artifact in paindash:$VERSION charts/paindash:$VERSION; do
  cosign verify ghcr.io/n0cl0ud/$artifact \
    --certificate-identity=https://github.com/n0cl0ud/paindash/.github/workflows/docker.yml@refs/tags/v$VERSION \
    --certificate-oidc-issuer=https://token.actions.githubusercontent.com
done
```

`paindash-agent` is verified by [its checksums](docs/fixing.md#install). The first signed release is
0.1.3. The digest printed is the one to deploy: `image.digest` in the
chart, already set in the published one. The provenance and the SBOM are attached to the image:
`docker buildx imagetools inspect ghcr.io/n0cl0ud/paindash:$VERSION --format '{{json .Provenance}}'`
(or `.SBOM`).

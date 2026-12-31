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
- **Scanners.** syft and grype parse the content of images nobody vetted. The chart runs them in
  [a pod of their own](deploy/README.md#scanners-in-a-pod-of-their-own), which holds the registry
  credentials above and nothing of paindash: no database, no identity provider secret, no session
  key, and not the IAM role of its pod with IRSA or EKS Pod Identity. paindash asks it over TLS 1.3,
  and each knows the other by a token that never crosses the network. Beside paindash
  (`scanner.pod.enabled=false`, or the binary alone), they are separate processes with a reduced environment, and that is what they are given,
  not a sandbox: they run as the same user in the same container, and a scanner that an image takes
  over can read the rest there, the environment of paindash and the IAM role of its pod included.
- **Database.** A password in its URL, or none with `PAINDASH_DATABASE_AUTH=aws-iam`: a token signed with
  the IAM role of the pod for each connection, good for 15 minutes, and only sent over TLS. Give that
  role `rds-db:connect` on that one user, and the pulls from ECR if any: nothing else.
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
- **Access.** Without a policy, whoever gets in reads everything. With one
  ([access policy](docs/configuration.md#access-policy)), each group has a role on the environments,
  clusters, namespaces and workloads that its bindings name, and the server serves each caller what
  they read: what they do not read is answered as what does not exist, in the UI, the API and the live
  stream. Nobody gets in without a role, an invalid policy never opens anything (paindash does not
  start; at a reload the previous one stays), and what a binding gives or takes applies to the next
  request (a group that the policy newly names: at the next sign-in with OpenID Connect). It is not a
  boundary for `/metrics` nor for the database, which have everything.
- **Sessions.** Signing out ends a session at once. A local account that is removed or changed loses its
  sessions within seconds; someone removed from an OpenID Connect provider stays in until the session
  expires (`PAINDASH_SESSION_TTL`, 1 hour by default). Whoever has the key that seals the sessions can
  make one for anybody: it is in the database, and its backups, unless `PAINDASH_SESSION_KEY_FILE` gives
  another.
- **API tokens.** Shown once, stored as a SHA-256 hash, 90 days at most. They only read `/api/v1/`, and
  can claim a fix task if their owner gives them the role for it: no token can record an exception. A
  role and a scope chosen when a token is made only take away from what its owner may. Those of a local
  account end with it. With OpenID Connect or Pomerium, a token has the groups that were last read for
  its owner, and sleeps when that was more than seven days ago; revoke the ones of someone who leaves
  without waiting for it (`paindash token revoke <user>`, or the grant `tokens:admin` in the UI).
- **paindash-agent** runs on a user's computer with such a token, kept in a file that only they can read.
  It sends it to that paindash only, over https, and never prints it.
- **Internal port.** `/metrics`, `/healthz` and `/readyz` are served on port 9090 without
  authentication, on a Service of their own that stays inside the cluster: never route it. The
  chart's optional NetworkPolicy closes it to everyone but your Prometheus.
- **Supply chain.** syft, grype and the ECR credential helper are built from pinned sources; every
  base image and CI action is pinned by digest. CI scans the image on each platform, then signs it,
  before any tag points to it; it carries SLSA provenance and an SBOM. What builds or scans the
  image, the chart and the agent cannot sign them. Dependabot proposes a new version of a dependency a week
  after its release, two for the scanners, and a security fix at once. The digests of the base images
  follow their tags each month.
- **Runtime image.** Chainguard static (Wolfi): no shell, no package manager, no libc, a CA bundle
  that follows Mozilla's. It runs as UID 10001 with a read-only root filesystem (chart and
  manifests); to look inside the pod, attach an ephemeral container with `kubectl debug`.

## Threats

What paindash reads is written by others. What each of them could try, and what stops it:

| Who | Could | What limits it |
|---|---|---|
| **Whoever writes to the metrics backend** | add a container with an image of their choice: syft then connects to that registry, with your credentials for it, and parses the image | references must be well-formed; `PAINDASH_REGISTRY_ALLOW` limits the registries. Wherever a registry sends syft, it connects to public addresses, to that registry, and to the private hosts that you name (`PAINDASH_REGISTRY_PRIVATE_HOSTS`), never to its link or the instance metadata, and the error of the scan does not have the pages that it was answered. **Not covered:** a registry can be the name or the address of a service of yours, which then gets a `GET /v2/`; a registry can send syft to `localhost`, the ports of its own pod, with a GET: the error then has the status, or the message if the answer is worded as the error of a registry, and a JSON answer with a `token` or an `access_token` is taken for one, and sent to that registry; the same goes for each host of `PAINDASH_REGISTRY_PRIVATE_HOSTS`, that any registry can send syft to; behind `HTTPS_PROXY`, the names are resolved again by your proxy, whose rules then decide. List your registries, and restrict the egress of the scanner. Not covered either: hiding a workload, or lying about its exposure: paindash shows what the metrics say |
| **Whoever builds an image that you run** | craft its content to attack the scanners | syft and grype are separate processes, without paindash's own secrets, as an unprivileged user on a read-only filesystem. They do have the registry credentials: make these read-only. In a pod of their own, the default of the chart, what paindash holds is out of their reach too |
| **The same** | exhaust the memory of the pod, at each restart | bounded outputs, and an image that stops the pod three times is left alone for 6 hours. Meanwhile the UI suffers: the scanners share the memory limit of paindash, unless they have a pod of their own |
| **A scanner that an image took over**, in a pod of its own | answer anything about the images it scans, invent findings or hide them, and about the build date of the vulnerability database; read the SBOMs it is sent at each rematch; pull with the registry credentials | it holds no database URL, no OIDC secret, no session key, and not the role of the pod of paindash (IRSA, EKS Pod Identity). paindash follows none of its redirections, and keeps of an answer what a scan can say: a severity of the scale, scores and links that are ones, never a KEV flag nor an EPSS score. **Not covered:** what it says of the images it scans, and of that date, is shown as it is. That includes telling that a Go binary does not link a vulnerability: the OpenVEX export then says so to other scanners, when asked for these statements (`include=not-linked`) |
| **The same** | choose package names, versions, paths and labels that read as instructions for a coding agent | each is reduced to a single word of a small set of characters, in prompts and in the answers of `paindash-agent` (`api --raw` excepted); the prompts let the agent change the version of what a repository already uses, and add nothing; a Data section that the agent is told not to obey, no advisory text, a source repository that a label alone never decides. **Not covered:** an agent that obeys anyway. Review its pull requests, and protect the default branches |
| **The same** | declare a mass of packages, for the search of a package to weigh on paindash | what is kept of an image is bounded (50,000 packages, 100 versions of a name, 16 MB), and so is an answer; two searches run at a time, one for each user, 5 seconds at most for each query. The answer tells how many images are not listed in full. **Not covered:** two users who keep both places busy: the others are then told to come back, and nothing else waits |
| **The same** | hide a vulnerable package, by removing it from the package database | nothing: no scanner sees what is not declared |
| **A coding agent, or a script, gone wrong** | use its token | it reads `/api/v1/` and, if allowed, says what it works on: it cannot record an exception to silence what it should fix, and a claim hides nothing |
| **Whoever reaches the port, or signs in**, whatever they may read | send tokens that are none, or open streams and searches without end, to keep the others out | the tokens that are none are looked up one at a time, 16 waiting for each address, and never in front of the others; a user has 50 live streams open and one search of a package. **Not covered:** a flood from many addresses, the job of what stands in front of paindash; `disabled`, where nobody is told from anybody |
| **Whoever reads the database or a backup** | list what you run and its vulnerabilities; make a session for anyone if the key is in it | `PAINDASH_SESSION_KEY_FILE`. API tokens are only there as hashes, useless by themselves |
| **Whoever listens between paindash and its scanner, or stands there**: a pod with raw sockets on a bridged network, a node, the network itself | read their token and the SBOMs, ask the scanner in the place of paindash, answer paindash in the place of the scanner | TLS 1.3 between the two, with a certificate that both derive from their token: paindash trusts no other one, says nothing before, and the token itself is never sent. **Not covered:** whoever also reads that Secret, and a token that is not random: the certificate, shown to whoever reaches the port, lets a guess be checked |
| **Whoever reads the Secret of that token**: rights on the namespace or a pod created there, the node of one of the two pods, a backup, the values of the release when the token is in them | make the scanner pull an image with the registry credentials and read its SBOM, and answer paindash in its place | it opens nothing of paindash, of its database nor of the cluster. `PAINDASH_REGISTRY_ALLOW`, registry credentials that only read, and a new token in the Secret: both pods read it again, without a restart |
| **Somebody who reads a part of what runs**, by the access policy | learn about the rest | each answer is made from the part that they read, and the same request is answered the same whatever the others run (a test compares the answers, to the byte); what they ask about by its name, an environment, a workload, a task, an exception, is unknown to them when it is not theirs. **Not covered:** the live stream tells them that something changed in an environment that they read a part of, and when, not what; the OpenVEX export does not excuse an image that also runs where an exception does not apply, wherever that is, so an image of theirs that is missing from a statement runs somewhere else too; the events of an exception that they read, its coming end included, are told in the environments where it covers something, of anybody; their own events are looked for among the last 20000 of an environment, behind which their list ends; the points of their history are recorded once the scans of the environment settle, those of the others included; and the grant `tokens:admin` shows what the tokens of everyone are limited to, names included |
| **Another pod of the cluster** | reach port 9090, port 8080 without the proxy, or the port of the scanner | the chart's NetworkPolicy; port 8080 checks who is asking in every mode but `disabled`; the scanner scans for who holds its token, and for nobody else |

## Verifying a release

The image and the Helm chart are signed by the workflow that built them, without a key to
distribute: the certificate names the workflow and the tag it ran for. With
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3:

```sh
VERSION=0.10.0
for artifact in paindash:$VERSION charts/paindash:$VERSION; do
  cosign verify ghcr.io/n0cl0ud/$artifact \
    --certificate-identity=https://github.com/n0cl0ud/paindash/.github/workflows/docker.yml@refs/tags/v$VERSION \
    --certificate-oidc-issuer=https://token.actions.githubusercontent.com
done
```

A version of the chart that this refuses is not one of ours, whatever the registry lists: name the version
that you install (`--version`), and verify that one.

`paindash-agent` is verified by [its checksums](docs/fixing.md#install). The first signed release is
0.4.0. The digest printed is the one to deploy: the published chart pulls it by itself, and
from a clone it is `image.digest`. The provenance and the SBOM are attached to the image:
`docker buildx imagetools inspect ghcr.io/n0cl0ud/paindash:$VERSION --format '{{json .Provenance}}'`
(or `.SBOM`).

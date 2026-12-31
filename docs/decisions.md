# Design decisions

Why paindash is built the way it is. Each entry: the decision, why, and what it implies. Read this
before changing one of them; add an entry when you make a new structural choice.

**Contents:** [Inventory and scanning](#inventory-and-scanning) ·
[Data and serving](#data-and-serving) · [Prioritization](#prioritization) ·
[Exceptions and security](#exceptions-and-security) · [Fix prompts](#fix-prompts) ·
[Packaging](#packaging)

## Inventory and scanning

### 1. Inventory from kube-state-metrics through PromQL
**Decision.** Read `kube_pod_container_info` (and owner, Ingress, Service, endpoint series) through a
Prometheus-compatible API. No agent, operator or Kubernetes API access.
**Why.** Most clusters already run kube-state-metrics and a Prometheus; multi-cluster comes for free
with Thanos or Mimir; `image_id` carries the digest the kubelet actually pulled (tags are mutable).
**Implies.** Prometheus + kube-state-metrics is a prerequisite. The `inventory.Source` interface
leaves room for a Kubernetes API source (roadmap).

### 2. One scan per digest; syft and grype as CLIs built from source
**Decision.** Scan each digest once, whatever the number of workloads, clusters or envs running it.
Run syft and grype as binaries, built from pinned sources (releases at least two weeks old).
**Why.** Their CLIs and JSON outputs are stable while their Go APIs move fast; building from source
lets us use our Go toolchain and override vulnerable dependencies; a compromised scanner would see
every image, hence the delay before upgrades.
**Implies.** `tools/` holds one Go module per scanner; Dependabot proposes bumps, a human applies the
two-week rule.

### 3. Store the SBOM, rematch instead of rescanning
**Decision.** Keep every SBOM (gzipped) in PostgreSQL. When the grype DB changes (checked hourly),
rematch every stored SBOM of a running image.
**Why.** New CVEs show up within the hour without pulling a single layer again; scanning is the
expensive part, matching is cheap.
**Implies.** Changing pruning or matching rules requires bumping `scan.RulesVersion`, which rematches
everything once at startup. Needing more from the SBOMs requires bumping `scan.SBOMVersion`, which
scans the images concerned again, quietly, once. Images that stopped running keep their SBOM for the
retention period but are not rematched.

### 4. Retries every 6 h, independent of the DB check
**Decision.** Failed scans are retried at startup and every 6 h; the DB check runs hourly.
**Why.** An image that keeps failing would otherwise fail, and be announced in the live feed,
every hour.

### 5. Workload attribution through owner series, names as a fallback
**Decision.** Walk Pod → ReplicaSet → Deployment and Pod → Job → CronJob. When the owner series is
missing, infer the owner from the controller-made name.
**Why.** During a deletion the ReplicaSet disappears before its pods (and a new one may not be
scraped yet): without the fallback, a pod briefly shows up as a new "ReplicaSet" workload, with
spurious deploy and remove events.

### 35. The packages of the images, in a table of their own
**Decision.** List the packages of each SBOM in a table when it is saved, and search a name there, among the
images that the caller reads. It is no part of the dataset that the views share.
**Why.** "Who has this library?" is asked before a vulnerability has a number, so the findings do not answer
it, and reading every SBOM at each question takes minutes. In memory, the packages would weigh far more than
all the rest, for a question that is rare. A plain scan of the table answers in 0.1 to 0.8 second for
600,000 packages (1,000 images, made up for the measure), so no extension of PostgreSQL is asked for.
**Implies.** About 150 bytes of database per package. It is the one read that costs a query of that size: two
at a time, with a time limit, which leaves the scans the other connections of the pool
(`PAINDASH_DB_MAX_CONNS`, 4); and what an image declares is bounded, in the table and in the answer. Listing
something else from the SBOMs requires bumping `scan.PackagesVersion`, which reads the stored ones again. The
answer tells how many images it could not search: a silence must not pass for a no. Versions are listed, not
compared with a range: each ecosystem orders its own.

### 24. Go vulnerabilities by linked function
**Decision.** Record the functions that Go binaries link in the SBOM, and let grype report a Go
vulnerability only when one of its functions is there.
**Why.** Every Go binary contains the standard library and dozens of modules, of which it uses a small
part: matched by version alone, Go findings were the largest source of noise (half of them on a small
Kubernetes cluster: its own components, Prometheus and a few common images).
**Implies.** The SBOMs of images with Go binaries take 0.3 to 1.2 MB gzipped, instead of about 0.1.
`SYFT_GOLANG_CAPTURE_SYMBOLS=extended-stdlib` keeps the functions of the standard library and
`golang.org/x` only: 2 to 5 times less, for most of the benefit.

### 32. Not linked: kept apart, and said by paindash in OpenVEX
**Decision.** A Go vulnerability that grype drops because the binary has none of the functions of its
advisory (decision 24) is kept as a finding that is not linked: in no count, tile, metric, history or
fix task, listed on request with the functions of the advisory. On request too, the OpenVEX export
states it as `not_affected`, `vulnerable_code_not_present`, by paindash itself.
**Why.** Dropped, it vanished without a trace: a vulnerability known to be exploited, listed the day
before, was gone the day the database named its functions, and nobody could review nor record why.
**How.** One grype run, where each Go module that has functions also stands as a twin without them,
with the relationships of the module: what grype finds for the twin alone is what the functions made
it drop. A second run on a copy of the SBOM without functions found the same matches on the three
images tried (one of them with binaries that a package of the distribution owns), and doubles the time
of a match; the twins add 0.2 s to a run of 0.8 s (Prometheus 2.45.0) and of 1.4 s (Grafana 10.0.0).
The functions of the advisories come from `grype db search`: 0.3 s, once per advisory and database.
They only tell the reader why: a match does not fail for them. Only SBOMs with Go functions pay.
**Why paindash says it, rather than an exception in one click.** An exception is a person's judgment
about a package, for a workload, a namespace or everywhere, until it expires: it does not follow an
image. Not linked is a fact about one image, read from its binary at each scan. An exception recorded
from it would go on hiding the vulnerability in the next build of the workload, which may link the
function, and it would take a click per finding (70 on one Prometheus image) every 180 days. The
statement of paindash names the image by its digest, so it ends with that image, and says in
`status_notes` that nobody reviewed it. `vulnerable_code_not_present` is what OpenVEX calls a component
that is in the artifact, built in a way that left the vulnerable code out.
**Implies.** The export has these statements when asked (`?include=not-linked`), not by default: it
was made of what people answer for, and nobody reviewed these. They rest on the comparison of grype,
which so far only decided what paindash left out of its own lists: telling other scanners goes
further, and `status_notes` is for readers. Not for an image that links the vulnerability in another
module, nor without the functions that the binary lacks. A bump of grype can change what the twins
rest on: `TestTwinsAgainstGrype` checks it against the real one ([tools](../tools/README.md)). `findings` has more rows (one per vulnerability and package of an image) for images
of Go binaries: 70 more for 121 on that Prometheus image, 58 for 450 on the Grafana one.

### 25. Upstream builds matched on the version of the project
**Decision.** Give grype, next to each package known to be built by its project rather than by the
distribution, a twin that it matches by CPE on the project's version.
**Why.** The advisories of a distribution describe its own builds. On the official images of
PostgreSQL 16.1, MySQL 8.0.35 and MongoDB 7.0.4, grype reports nothing at all on the server: 94, 241
and 113 vulnerabilities with the twin. A missed vulnerability is worse than a noisy one.
**Implies.** A table to maintain, by name and builder, so that the distribution's builds (with
backported fixes) are never matched this way. Only the server packages are in it: the CVEs cover the
whole product.

## Data and serving

### 6. PostgreSQL only, single replica
**Decision.** One PostgreSQL database for everything (inventory, SBOMs, findings, events, history,
exceptions); migrations embedded and run at startup; one pod (Recreate).
**Why.** Low operational cost. The scan queue, history writer and grype DB cache assume one pod.
**Implies.** No horizontal scaling; Helm chart pins `replicas: 1`.

### 7. In-memory read model, recomputed on change
**Decision.** Load a `Dataset` when the store version changes, compute views per (env, scope) once,
serve every request from them.
**Why.** Every page needs the same few aggregates; recomputing per request is slow on a large inventory.

### 8. Live updates with SSE and invalidations
**Decision.** One Server-Sent Events stream per env: live events plus "invalidate" messages that
make the UI refetch.
**Why.** One-way updates over plain HTTP, through any proxy, with automatic reconnection.

### 9. Distinct counts per environment
**Decision.** Headline numbers count distinct vulnerabilities per env.
**Implies.** A KEV already present elsewhere in the env does not move the KEV tile when another
workload gets it, while that workload's events show "+1 KEV".

### 10. History coalesced, with what moved it
**Decision.** Record the headline numbers per env when they move (at most every 5 min, after scans
settle) and once a day, each point with the events that explain the change.
**Why.** A readable trend, not a noisy one. A change undone within 5 min never shows.

### 11. Filtered history from validity intervals
**Decision.** Record what the headline numbers are made of, one fact per (vulnerability, package,
workload) of an env with the attributes the counts look at, as rows valid from `since` to `until`;
write only changes. Recount the history of a scope at read time, with the same rules as the tiles.
**Why.** Points per scope cannot be precomputed (namespaces × components × exposures), and full
snapshots of the facts would grow at every point even when nothing moves.
**Implies.** A filtered history starts with the release that records the facts, and its points
have no change markers. Any counting change in the summary must be mirrored in `view.CountFacts`.

## Prioritization

### 12. Urgency order
**Decision.** Actively exploited (CISA KEV) first, then severity, exposure (internet first), EPSS.
**Why.** Exploitation in the wild beats theoretical severity; exposure and exploit probability
break ties between equal severities.

### 13. Exposure: three levels, never understated
**Decision.** internet / internal / none, from Ingress classes, the addresses of Services and Gateways, and
the routes of any router: those that paindash knows by their own series, the others through a format that a
configuration of kube-state-metrics gives them (`paindash_route_*`), so that a new router needs no new code. Internal is what is configured so, a private IP, the hostnames that AWS
keeps for internal load balancers, and the classes and entrypoints named so by convention. The addresses
of a Gateway say more than its class, since whoever writes it can ask for a public one; its private IP
says nothing when it is one of the cluster: a load balancer that Kubernetes does not know can stand in
front. Anything else counts as internet-facing, and what is ambiguous is logged.
**Why.** Understating exposure is the dangerous mistake; overstating it is merely noisy. A name that
contains "internal" proves nothing: `internal-tools.example.com` can be public.
**Implies.** Without routing metrics, or in a cluster with routes but no series leading to its pods,
the UI says "exposure not configured" instead of "none". Services lead to pods through
EndpointSlices (by pod name, host network pods included) and Endpoints (by IP, without them); a
slice name shared by two long Service names gets the widest of their levels.

### 14. Fixed version of the installed release line
**Decision.** Show, for each installed version, the lowest fixed version above it, from its own match.
**Why.** Advisories list one fix per release line (e.g. 1.10.28, 2.2.28, 2.9.8); the first one of
the list can be a downgrade. Two releases of a distribution fix the same package in versions of
their own.

### 15. Promotion along a configured chain
**Decision.** `PAINDASH_PROMOTION` (default dev, test, prod). "Already fixed in X → promote" only
suggests images from earlier envs, filtered server-side.
**Why.** An image from a later env without the vuln is usually older: suggesting it would be a
rollback.

### 23. Severity per match, score by who gave it
**Decision.** Keep the severity on each finding: the distribution's for its own packages, elsewhere the
score of the organization that assigned the CVE, then what the advisory says. Keep one CVSS score per
CVE, from the best-placed scorer (assigner, NVD, advisory database, enrichment), and show who gave it.
**Why.** One severity per CVE was the one of the image matched last: the counts moved during each
rematch. The highest score of any scorer let the bulk enrichment of CVE records, which knows nothing of
the product, override the people who do.
**Implies.** The same CVE can have two severities in one environment. A finding shows the worst of its
workloads; counts per workload use their own.

## Exceptions and security

### 16. Exceptions as expiring OpenVEX statements
**Decision.** "Not affected" statements with an OpenVEX justification, a free-text statement, a
scope (vuln + package name, optional namespace, workload, container and highest version) and a mandatory
expiry (at most 180 days); exported as an OpenVEX document.
**Why.** A standard auditors know, and no exception lives forever.
**Implies.** They match the package name in every env, and in any version unless told otherwise; their
events (and history markers) go only to the envs where they cover a container. The export names real
packages and images, so that a scanner can apply it. Scanners know nothing of workloads: an image that
also runs out of the scope is never excused.

### 17. Authentication: Pomerium, OpenID Connect or local accounts
**Decision.** Verify Pomerium's signed assertion (JWKS); or sign in with an OpenID Connect provider
(authorization code with PKCE) or against a file of bcrypt hashes, then keep the user in an
encrypted cookie (AES-256-GCM), the server only remembering the sessions signed out; or `disabled` for
local use, made visible ("No auth" badge, exceptions by "anonymous"). Groups decide who gets in and
who may record exceptions (the others are read-only).
**Why.** Users asked for SSO without running a proxy, and for a few accounts without an identity
provider; a sealed cookie needs no session store and survives restarts of the single replica. The
key lives in the database by default so that there is nothing to configure, and in a file for those
who do not want their backups to open their sessions. Header-trust modes are a classic source of
bypasses, so they wait for a deliberate threat model (roadmap).
**Implies.** Local accounts are checked on every request (removed, locked by a `*` or given a new
password: signed out), OpenID Connect users and groups at sign-in only: their sessions last 1 h
instead of 12, which the UI renews by itself. Refresh tokens would shorten that, for one more secret
to keep per user. OpenID Connect is the only protocol of single sign-on: SAML and LDAP come through a
provider that speaks both (Keycloak). Checking signed XML is where SAML implementations keep being
bypassed, and binding to a directory would show paindash the passwords.

### 26. API tokens that cannot hide anything
**Decision.** Personal tokens for scripts and agents, in every authentication mode: made in the UI,
stored as a hash, 90 days at most, good for `GET /api/v1/` and, if their owner allows it, for claiming fix
tasks. An agent gets one through
the browser of its user (code and PKCE, on a loopback address).
**Why.** Sessions are cookies, out of reach of a script, and each proxy has its own way for programs to
sign in. An agent reads data that comes from images nobody vetted: if one of them talks it into
something, that cannot be silencing a vulnerability.
**Implies.** No token for exceptions: recording one takes a person. In `oidc` and `pomerium` modes a
token has the groups that were last read for its owner, and sleeps when that was more than seven days
ago (decision 33): the tokens of someone who leaves a group follow, those of someone who leaves the
company live until revoked, expired or asleep.

### 33. Access: roles for groups, on what a selector names
**Decision.** An optional policy file (`PAINDASH_ACCESS_FILE`) gives groups one of four nested roles,
`summary` < `reader` < `fixer` < `editor`, on what a selector names: environments, clusters, namespaces
and workloads, by name or with `*`. The dimensions of a binding combine with AND, the names of one
dimension and the bindings with OR. No rule refuses, and who has no role does not get in. Two
grants are about the instance, `tokens:create` and `tokens:admin`. Without a file, the two lists of
groups mean what they always did: they are the same policy, written by paindash.
**Why.** Security reads everything, a team its namespaces, the direction the numbers: one instance,
instead of one per audience. The granularity is on what is read, in four dimensions, not on what is
done: a handful of ordered roles can be reasoned about, a matrix of permissions cannot.
**Where it applies.** In one place for what comes from the read model: each caller is served from a
dataset that holds what it reads (`access.Root` is the only door to the whole one), so that findings,
counts, fix tasks, promotion hints and prompts cannot tell of the rest. What does not come from it
(events and the live stream, history, exceptions, claims, the environments of `meta`) is filtered by the
same access, and a test lists these reads one by one. What exists and that the caller does not read is
answered as what does not exist; a 403 is a role that is missing.
**Exceptions.** They apply in every environment and cluster: recording or revoking one takes an `editor`
binding that names neither, and whose namespaces and workloads cover it. For all workloads, an editor
of everything.
**Tokens.** A role and a scope, chosen when the token is made, only take away: on each workload it
does what its owner may now, capped by its role, where its scope reaches (decision 26).
**Rejected.** Rules that refuse (their order becomes the policy), regular expressions, roles made of
permissions, bindings by e-mail (groups are what the identity provider manages), an `editor` token, a
policy that opens when its file is invalid (paindash does not start; at a reload the previous one
stays), filtering in the browser, a UI that edits the file (it lives with the deployment, reviewed).
**Implies.** `/metrics` and the database are not under it: whoever scrapes or queries them reads
everything, per workload. The live stream tells whoever reads something of an environment that it
changed, not what changed: somebody limited to a namespace sees that the rest moved. The history of
a part of an environment is recounted from the history facts of that part, since the facts of the
instance began. What stays, beside these: `SECURITY.md` lists it. An image older than the policy
ignores it, and lets everybody in: the chart has the image that is about to run check the policy first,
in an init container, where an old one stops.

### 28. Claims that hide nothing
**Decision.** A fix task can be claimed, by a person or an agent, for a day, or two weeks with its pull
request. The claim is about the pull request to make and the images that run: it ends when these change.
**Why.** Several agents on the same list do the same work twice. "Done" is not for them to say: it is when the
images change.
**Implies.** A claimed vulnerability is still listed, counted and alerted on. paindash never asks GitHub about
the pull request: it has no access to it.

### 29. A database without a password, where the cloud signs
**Decision.** `PAINDASH_DATABASE_AUTH=aws-iam`: each new connection signs in with a token made from the
IAM role of the pod, with the AWS SDK. TLS is required, one host only.
**Why.** A password in a Secret is copied, forgotten and rarely rotated. The role of the pod is already
there, its credentials expire by themselves, and one policy says what it opens. The SDK rather than our
own signature: the ways a pod gets its credentials (IRSA, Pod Identity, node role) are many and move.
**Implies.** 3.6 MB more in the binary. Other clouds have their own tokens, to add the same way. The
scanners run beside paindash, as the same user: one that an image takes over reaches the role, whatever
its variables. A narrow role limits that; scanners in a pod of their own (30) end it, with IRSA or EKS
Pod Identity.

### 30. Scanners in a pod of their own, asked over HTTP
**Decision.** `paindash scanner` serves syft and grype to a paindash that asks over HTTP, with a token
they share; the chart deploys it as a second pod. The scanner answers parsed
results and pulls by digest, from the registries of `PAINDASH_REGISTRY_ALLOW` when there is such a list.
paindash keeps of an answer what a scan can say.
**Why.** syft and grype parse images that anyone can publish, and a child process reads what its parent
holds: same user, same container. A second container in the same pod would share its IAM role, which is
given per pod. paindash calls the scanner, not the reverse: the scanner needs no way into paindash nor
into its database. And it is the same image and the same code as the scans in one pod: one pipeline.
**Implies.** One more Deployment, a token to keep, and SBOMs that cross the network, 256 MB at most
each. Neither crosses in clear (31), and a NetworkPolicy lets only paindash in. The default of the chart
since 0.7.1, with a token that the chart makes: the role that pulls changes pods, so the chart refuses
to render what an upgrade would break without a word. `scanner.pod.enabled=false` keeps one pod. A scanner that
an image takes over can still lie about the images it scans. A scanner that is away is no failure of
the images: the scans wait for it. One that goes away during a scan is, as the image may be why.

### 31. Between paindash and its scanner, TLS with the key of their token
**Decision.** The token that paindash and its scanner share never crosses. Both derive from it, with
HKDF-SHA-256, the Ed25519 key and the certificate of the scanner, and what paindash says to be known in
turn. The scanner serves TLS 1.3 with that certificate; paindash trusts it and no other, under a name of
its own, and says its part once the handshake is done. Port 8443, and nothing in clear.
**Why.** The token crossed in clear with each request, and was good until someone changed it: whoever
listened once on the network of the pods could make the scanner pull, and whoever stood in between
could read every SBOM and answer in its place. TLS 1.3, from the standard library, ends the three with
the Secret that was already there: the same values, `existingSecret` included, and nothing to issue or
to renew. What else was weighed:
- **A ServiceAccount token of paindash, that the scanner checks.** No secret to keep, and the kubelet
  renews it. But the scanner checks it with the API of the cluster (TokenReview, behind a
  ClusterRoleBinding) or with the keys that sign it, which only ServiceAccounts read by default: a token
  and a way to that API, in the one pod that reads what anyone can publish (30). And it is still a
  bearer in clear, good for ten minutes at least, said to a scanner that proves nothing of itself.
- **Mutual TLS with certificates.** An authority made by the chart is keys to make and to keep for
  itself, the scanner and paindash, and certificates that nothing renews; cert-manager is a dependency.
  Kubernetes does not issue them by default yet ([Roadmap](../ROADMAP.md)).
- **A mesh.** The chart cannot ask for one.
- **Signed requests.** Nothing to say again either, but SBOMs in clear, and a protocol of our own where
  TLS is one.

**Implies.** The Secret is the whole trust: who reads it asks the scanner, and can answer in its place.
Nothing changes it by itself; changing it is the rotation, without a restart. Both hold the same
secret: on this link, the scanner is nobody else than paindash. What derives the keys is the protocol,
down to the bytes of the certificate as the Go library writes them: a paindash and a scanner that
derive otherwise do not know each other, and the scans wait, so both are upgraded together, as the
chart does. Nothing that ends TLS can stand between them. An `http://` URL is refused at startup, with
the one to set.

### 27. The MCP server runs on the computer of the user
**Decision.** `paindash-agent`, a binary of its own, serves MCP over standard input and output and reads
`/api/v1`. It uses the official Go SDK. Its answers are short, and all it can change is who works on a task.
**Why.** An MCP server inside paindash would need OAuth in every authentication mode, and to be reachable
by the agent. A local one only needs the token of the user, and the API is there for everything else.
**Implies.** One more artifact to release, and to keep compatible: it relies on the additive contract of
`/api/v1`, whose reference files are also its tests.

### 18. Session expiry reloads the page
**Decision.** On a 401 or a login redirect, reload once (not more than once a minute, never while
the exception form is open); otherwise show a banner.
**Why.** The proxy's silent re-login makes a reload enough; a banner for that is friction.

### 34. syft goes out through a proxy of paindash
**Decision.** syft reaches the registries through an HTTP proxy that paindash opens on the loopback for one
pull. It checks each address when it connects to it: public ones, the registry of the image, and the
private hosts that the settings name. The errors of a scan leave out what syft was answered.
**Why.** Who names an image chooses a registry, which chooses where syft goes next: its tokens, its
layers, a redirection. The registry client refuses some private addresses written as such, and leaves
the names to the network. A NetworkPolicy knows ports and ranges, not that a registry in the cluster is
expected and the API next to it is not; and not everyone enforces one. A list of what is allowed only,
`PAINDASH_REGISTRY_ALLOW`, says nothing of where an allowed registry leads. What else was weighed: pulling
the images ourselves, a second client of the registries to keep; and a check of the names before the pull,
which a DNS that changes its answer defeats.
**Implies.** A registry of one's own whose tokens or layers are on another private host needs
`PAINDASH_REGISTRY_PRIVATE_HOSTS`: the error says which one. The storage of ECR and ACR is known. The AWS
credentials leave the environment of syft: the ECR helper talks to AWS outside of that proxy. A syft that an
image took over does not have to use the proxy: that is for the network to hold. Go never uses a
proxy for `localhost` and the loopback addresses: a registry can still make syft send a GET to a port of its
own pod: what it learns is in [SECURITY.md](../SECURITY.md#threats). And a proxy of the settings resolves
the names again: past it, its own rules decide.

## Fix prompts

### 19. Prompts for coding agents, built by the server
**Decision.** Per workload and per vulnerability, a Markdown prompt to paste into Claude Code or
any coding agent: fix, verify, one PR per repo, one-line commits without trailers. Experimental.
**Why.** The fix is usually a dependency or base image bump an agent does well; the dashboard has
all the context. The server builds the text, so that the UI, scripts and agents get the same one,
and that its tests can compare it with files that people read (`internal/fix/testdata`).
**Safety.** Scanner data is sanitized and fenced as data; advisory descriptions (external free text)
are left out. First-party is decided from where the image is pulled (`ghcr.io/<owner>/…`, or a
declared cache of it), never from a label or from the path on another registry, so a third-party
image never sends anyone to edit a repo. The source repo and commit come from the
OCI `source` and `revision` labels, guessed from the image name otherwise (and flagged).

## Packaging

### 20. v0.1 scope
**Decision.** Ship: Prometheus source, Ingress/LB/Traefik exposure, Pomerium, OpenID Connect,
local accounts or disabled auth, minimal Helm chart without bundled PostgreSQL, plain manifests,
compose demo, multi-arch image.
Defer: Kubernetes API source, Gateway API, oauth2-proxy headers.
**Why.** Each generalization built without real users would be subtly wrong; wait for their needs.

### 21. Multi-arch through cross-compilation
**Decision.** Build stages run on the build platform; Go cross-compiles paindash, syft, grype and
the ECR credential helper for the target platform.
**Why.** Emulated arm64 builds of the scanners take far longer.

### 22. Scan and sign what was pushed, then tag it
**Decision.** Build once for both platforms, push by digest without a tag, scan each platform from the
registry, sign the index with cosign (keyless), and only then point the tags to it. The chart of a
release is packaged afterwards, with that digest.
**Why.** Scanning one build and pushing another leaves a gap, and the arm64 image was never scanned.
A tag is what people pull: it must not exist before the checks pass.
**Implies.** A failed scan leaves an untagged image in the registry. The sources cannot name the digest
of their own image: the published chart and manifests do, and the documentation follows after the
release. The chart has it in an annotation, not in its values, which outlive it (`--reuse-values`).

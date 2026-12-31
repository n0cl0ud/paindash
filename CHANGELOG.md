# Changelog

## Unreleased

Exposure is now read from any ingress controller or gateway, the findings API is paginated, and release
artifacts are signed separately from the jobs that build them.

### Highlights

- **Exposure from any router:** Gateway API, Traefik, Istio, Contour, NGINX, HAProxy, Kong, APISIX, Emissary,
  Skipper, AWS target groups, Knative and OpenShift, plus NodePort Services and external IPs.
- **Paginated findings API:** cursor-based pages on `/api/v1/findings`, stable while the data changes.
- **Hardened release pipeline:** build, scan and signature run in separate jobs with separate permissions.

### Before you upgrade

- **Database:** no migration.
- **More workloads can show as exposed.** NodePort Services, external IPs and OpenShift Routes now count.
  Workloads behind a NodePort Service, or behind a LoadBalancer Service that has no address yet, show as
  internal, or as internet-facing when a node has a public address or when the addresses of the nodes are not
  known. Set `exposure.nodePorts` to override it, or to `none` to
  keep the previous behavior.
- **`exposure.ingressClasses` applies to more routes:** an entry named after an OpenShift router (`default`, for
  example) now classifies the Routes of that router.
- **Traefik IngressRoutes:** replace your kube-state-metrics configuration with
  [`deploy/kube-state-metrics.yaml`](deploy/README.md#exposure-data). The previous one still works, but only
  exports the first Service of each route, and nothing for a route without `entryPoints`.
- **Scripts based on `paindash-agent api`:** add `--raw` if they compare package or file names literally.

### Added

- **Exposure:** NodePort Services, external IPs and OpenShift Routes are read without any configuration.
- **Exposure:** a single kube-state-metrics configuration,
  [`deploy/kube-state-metrics.yaml`](deploy/README.md#exposure-data), covers the routes of the Gateway API,
  Traefik, Istio, Contour, NGINX, HAProxy, Kong, APISIX, Emissary, Skipper, the AWS Load Balancer Controller and
  Knative. The Gateway API was tested with Envoy Gateway, HAProxy, Istio, NGINX Gateway Fabric and Traefik.
- **Exposure:** a [documented format](deploy/README.md#another-router) to describe any other router, without a
  change in paindash.
- **Settings:** `exposure.gatewayClasses` (`PAINDASH_GATEWAY_CLASSES`) classifies the Gateways that have no
  address, and `exposure.nodePorts` (`PAINDASH_NODE_PORTS`) the NodePort Services.
- **API:** [pagination](docs/api.md#pages) of `/api/v1/findings`, with `next` in the response and `after=` in the
  request.

### Changed

- **Settings:** `exposure.ingressClasses` also accepts Istio gateways and OpenShift routers.
- **Settings:** `auth.trustedProxies` identifies clients in every authentication mode.
- **API:** findings of the same vulnerability and urgency are always returned in the same order.
- **Fix prompts:** coding agents only change the version of dependencies that the repository already uses, and
  report in the pull request those that they did not find.

### Fixed

- **Exposure:** Services that receive mirrored requests, those behind an ExternalName Service and, with the new
  configuration, every Service of a Traefik route beyond the first and those of an IngressRoute without
  `entryPoints` are no longer reported as not exposed.
- **Monitoring:** two Traefik routes to the same Service no longer produce duplicate series, which could fire
  `PrometheusDuplicateTimestamps`.

### Security

- **Resource limits per caller:** 50 live streams and one package search at a time for each user. Requests with
  an invalid API token are limited by address (429) and no longer delay valid ones.
- **Prompt injection:** `paindash-agent api` prints the text that comes from images (package and file names) as
  single words, as the MCP tools do, so that it no longer reads as a sentence to a model. `--raw` restores the
  original text.
- **Supply chain:** the jobs that build and scan the image, the chart and the agent can no longer sign them. New
  versions of dependencies wait a week before they are proposed, security fixes excepted.

### Dependencies

- syft 1.58.0 and grype 0.124.0. They no longer include a `.deb` reader with a known vulnerability, which image
  scans never used.

## 0.10.0

Who runs a library, before a vulnerability in it has a number; and exceptions that no longer end by surprise.

When upgrading from 0.9.2: back up the database first. It is migrated at startup, by adding a table and three
columns. Nothing has to change in the settings. The packages of the images already scanned are listed in the
background after the start: until then, the search tells how many images it could not search.

What is new:

- **Who runs a package?** The new tab Packages, and `GET /api/v1/packages`, find a library in everything that
  runs, with a known vulnerability or without: its versions, the workloads that have it in every environment,
  and where it is in their images. The images scanned before are listed from their stored SBOM, at the first
  start: nothing is scanned again. The answer is bounded, and tells how many images it could not search. Two
  searches run at a time: a script can be told to come back later (429), or to give
  more of the name (503).
- **An exception tells that it expires**, 14 days before: an event in the live feed, once (at the first start,
  for the ones that are already there). The metric `paindash_exception_expiry_timestamp_seconds` has the date
  of each active one, but for those that another one outlasts, and the alert `PaindashExceptionExpiring`
  fires in its last 7 days.
- The event of an exception that expires is no longer lost when the database is away at that moment.
- `prometheusRule.disabled` takes `PaindashAccessPolicyInvalid` too, which the chart refused.

## 0.9.2

A security release: where a scan may go, whose claim it is, and who answers for the database.

When upgrading from 0.9.1: back up the database first. It is migrated at startup, by adding three columns.
Four things to check.

- **PostgreSQL 15 or later.** PostgreSQL 14 reached its end of life in November 2026, and the driver no
  longer supports it: paindash says so in its log, and starts.
- **`sslmode=verify-ca` without `sslrootcert`** now checks the name of the database too, as `verify-full` does:
  give the CA of the database in `sslrootcert`, or its real name in the URL.
- **A registry on a private address** that gets its tokens or keeps its layers on another private host, such as
  GitLab or a Harbor with an S3 store: name that host in `registry.privateHosts`
  (`PAINDASH_REGISTRY_PRIVATE_HOSTS`), or its images fail to scan. The error says which host. Nothing to do for
  public registries, for a registry that does it all on one host and port, nor for the private endpoints of
  Amazon ECR and Azure Container Registry; those of another cloud may need the host of their
  storage. [Registries on a private network](deploy/README.md#registries-on-a-private-network).
- **A SOCKS proxy** for the registries is no longer supported: `http://` or `https://`.

What is new:

- **syft stays where the registries are.** A registry tells syft where to go for tokens and layers: it now
  connects to public addresses, to the registry of the image and to the private hosts that you name, and never to
  the instance metadata. The error of a scan no longer has the pages that it was answered. What is left is in
  [SECURITY.md](SECURITY.md#threats).
- **syft no longer gets the AWS credentials** of its pod: the ECR credential helper runs beside it.
- **Claims and exceptions belong to an account**, not to the name that it shows: two people with the same name
  no longer release the claims of each other, and an exception keeps the account of who recorded and revoked
  it, in the database and the log.
- **A warning at startup when the database is not verified**, with a password too: `sslmode=verify-full`
  is what the documentation now shows.
- **pgx 5.14.0**, with the fixes of GHSA-w722-7wvf-5whx, GHSA-xj8m-whmx-jxhc and GHSA-6h54-xp68-7vc5.
- The answers of grype are checked the same way whether it runs beside paindash or in its own pod.

## 0.9.1

Sign-in with any OpenID Connect provider, wherever it puts the groups.

When upgrading from 0.9.0, the database does not change. Two things to check.

With the chart, upgrade with your values file (`-f values.yaml`) or `--reset-then-reuse-values`:
`--reuse-values` keeps the digest of the image of 0.9.0, that this chart refuses, for the last time. The
published chart now has the digest of its image by itself: remove `image.digest` from your values,
and `image.tag` too, which now pulls by tag, whatever the version. If you had emptied `image.digest` for
that, set `image.tag`.

With `oidc`, when an ID token has no groups, or only `sub` to name the user, paindash now asks the
userinfo endpoint of the provider:

- The groups found there count: check that the ones your policy names are meant.
- Where egress is filtered, let paindash reach it (`graph.microsoft.com` for Entra ID): a sign-in that needs
  it waits up to 10 seconds, then has only what the ID token says.
- Somebody who was named by an identifier gets their name. Their API tokens and the fix tasks they
  reserved keep the one of before: to revoke all their tokens, see `paindash token list`.

What is new:

- **Groups and names from the userinfo endpoint**, when the ID token has none (Authelia, GitLab): everybody
  was refused, or named by an identifier.
- **Groups under a claim whose name has dots**, such as `https://example.com/groups` (Auth0) or the roles
  of a Keycloak client named by its host, and **roles sent as an object** (Zitadel).
- **The slash at the end of an issuer** (Auth0, Authentik) can be forgotten, or be there for nothing.
- **Entra ID, more than 200 groups:** when the policy keeps the user out, the page says why, and their API
  tokens keep their rights meanwhile.
- `paindash token revoke <user>` also revokes the tokens that the same user made under another name.
- When a sign-in is refused, the log has the groups that the provider sent, or the names of the claims.
- What to set for each provider, for a private CA, and for SAML and LDAP:
  [OpenID Connect](deploy/README.md#openid-connect).
- The change over 90 days no longer sticks out of the History card.

## 0.9.0

Who reads what: an access policy gives each group a role on a part of what runs, and the same paindash
shows a team its namespaces, and a direction the numbers.

When upgrading: back up the database first. It is migrated at startup, and there is no way back without
that backup: a 0.8.0 starts on a migrated database, then fails on every API token, lists no fix task, and
counts vulnerabilities that your binaries do not link.

- Upgrade with your values file (`-f values.yaml`), or with `--reset-then-reuse-values` (Helm 3.14 or
  later). `--reuse-values` keeps the defaults of the chart of before, the digest of its image included:
  this chart refuses that digest, rather than run 0.8.0 under the name of 0.9.0. If your values pin
  `image.digest` or `image.tag`, change them too; the others are good as they are.
- Every image is matched again, once, with new matching rules: the scanner is busy for a while.
- With `oidc` or `pomerium`, an API token now sleeps, a 401 that says so, when paindash has not read the
  groups of its owner for seven days: it does at their sign-in with `oidc`, at any of their requests with
  `pomerium`, and the token wakes up. The owners of the tokens of today count as seen at the upgrade: a
  script whose owner never comes by stops a week later. Raise `PAINDASH_TOKEN_GROUPS_MAX_AGE`
  (`auth.tokenGroupsMaxAge`) for it; there is no "never".
- A scanner of your own (`scanner.pod.enabled=false` and `PAINDASH_SCANNER_URL`) is to upgrade too: the
  scans wait until both have the same matching rules. The chart and the plain manifests hold both: apply
  the whole file.
- Without an access policy nothing else changes, but the words of the 403 answers and a new tab,
  **Environments**. When you write one and it names other groups than your two lists did, the tokens of
  their members are refused until paindash reads these groups: at their next sign-in, or request.

What is new:

- **Who reads what:** an access policy gives groups a role, `summary`, `reader`, `fixer` or `editor`, on
  the environments, clusters, namespaces and workloads that it names: a team reads and fixes its
  namespaces, auditors read everything and change nothing, the direction reads the numbers. It replaces
  the two lists of groups, which keep working as they did
  ([access policy](docs/configuration.md#access-policy), `auth.access.bindings` in the chart,
  [why and how](docs/decisions.md#33-access-roles-for-groups-on-what-a-selector-names)).
- What somebody does not read does not exist for them: lists, numbers, events, the live stream, history,
  exceptions, fix tasks and their prompts are those of their part, marked **Partial view**, and asking
  for something else answers as for something unknown. An editor of some namespaces records exceptions
  for these, not for all workloads.
- **Environments**, a new tab: every environment side by side, by its numbers. It is all that the role
  `summary` sees, with the tiles and the history.
- **API tokens** get a role when they are made, "Numbers only", "Reads" or "Reads and reserves" (the
  checkbox of before), and can be limited to environments, clusters, namespaces and workloads. Both
  only take away from what their owner may, now: somebody who leaves a group takes their tokens along,
  at the next reading of their groups.
  The grant `tokens:admin` lists and revokes the tokens of everyone in the UI.
- The policy file is read again when it changes, without a restart; one that became invalid changes
  nothing and opens nothing: the previous policy stays, `paindash_access_file_valid` goes to 0 and the
  alert `PaindashAccessPolicyInvalid` fires. paindash does not start with an invalid one. Nor does the pod
  of the chart with an image of before 0.9.0, pinned in your values, which would ignore the policy and let
  everybody in: an init container checks the policy with the image that is about to run.
- `paindash access check FILE` tells whether a file is a policy and what it says, `paindash access
  explain FILE GROUPS [ENV CLUSTER NAMESPACE/WORKLOAD]` what these groups may do and why.
  `paindash token list` shows the role and the scope of each token.
- `/api/v1/meta` has `access`: the role of the caller, and `restricted` when it reads a part of what
  runs. `paindash-agent login` says what its token reads, and its `environments` tool too.
- **Not linked, instead of gone:** for a Go binary, a vulnerability whose advisory names functions that
  the binary does not have was dropped without a trace. It is now kept as a finding that is not linked:
  in no count, tile, metric, history point nor fix task, as before, and listed in **All
  vulnerabilities** with **Show not linked**, under a badge, with the functions of the advisory. A
  vulnerability known to be exploited that your images do not link can be reviewed, and found again by
  its ID ([what it means](docs/guide.md#not-linked)).
- The OpenVEX export can state them, `not_affected` with `vulnerable_code_not_present`, for each image
  by its digest: paindash says it, no exception to record
  ([why](docs/decisions.md#32-not-linked-kept-apart-and-said-by-paindash-in-openvex)). On request:
  **with not linked** on the Exceptions page, `/api/exceptions/openvex?include=not-linked`. The export
  of the exceptions does not change.
- `/api/v1`: findings have `linked`, the summary has `notLinked`, and `include=not-linked` lists them.
  The answers to a script that does not ask for them only have these two fields more.
- Every image is matched again once after the upgrade (new matching rules). A match of an image with
  Go binaries takes 0.2 to 0.6 s more, and its findings take more rows in the database: measured on
  images of Prometheus and Grafana, in [the architecture](docs/architecture.md#matching).
- `paindash scan` tells how many matches are not linked, and which.
- The docs said that `govulncheck -mode=binary` tells what a binary links: not when it is stripped, as
  the binaries of this image are. It then reports by module, which errs on the safe side
  ([tools](tools/README.md#checking-the-binaries)). `contribs/audit-scanners` says what it counts.
- The install guide gave the authenticate host as the issuer of Pomerium (`auth.pomerium.issuer`). It is the
  host of the route since Pomerium 0.21.3, and with another one everybody gets a 401
  ([Pomerium](deploy/README.md#pomerium)).

## 0.8.0

The token that paindash and its scanner share no longer crosses the network: the link between the two
pods is TLS, with a key that both derive from it.

When upgrading: with the chart and the scanner it deploys, there is nothing to set. The token stays as
it is, `scanner.pod.existingSecret` included, and both pods are upgraded together; the scans wait while
one of the two is not there yet. Upgrade the image with the chart: an older one, pinned in the values,
does not listen where the new chart asks. With a scanner of your own (`scanner.pod.enabled=false` and
`PAINDASH_SCANNER_URL` in `extraEnv`), or manifests of your own: upgrade that scanner too, and
`PAINDASH_SCANNER_URL` becomes `https://…:8443`. The chart refuses to render with `http://`, and
paindash to start, and both say which URL to set. In your manifests, the port of the scanner becomes
8443 in its Service, its NetworkPolicy and its probes, which get `scheme: HTTPS`: see
`deploy/kubernetes/paindash.yaml`.

- **TLS between paindash and its scanner, with the key of their token:** the token crossed in clear
  with each request, between the two pods, and so did the SBOMs. Both pods now derive from it the
  certificate that the scanner serves TLS 1.3 with, the only one that paindash trusts, and what
  paindash says to be answered. Whoever listens on the network of the pods learns nothing to say
  again, reads no SBOM, and cannot answer in the place of the scanner. No new value, no certificate to
  issue nor to renew, and the token still changes without a restart
  ([why this, rather than a ServiceAccount token or certificates](docs/decisions.md#31-between-paindash-and-its-scanner-tls-with-the-key-of-their-token)).
  Whoever reads the Secret of the token still holds the link.
- The scanner listens on port 8443, with TLS, no longer on 8081 (`PAINDASH_SCANNER_LISTEN`). The port
  of its container has another name, `scanner-tls`: a Service of 0.7.1 finds no such port there.
- A paindash and a scanner on either side of this version do not answer each other: the scans wait
  until both are upgraded, without a failed scan.
- A scanner that can no longer read its token says so in its log, scans for nobody, and goes on
  answering the kubelet: nothing restarts, and the scans go on once the token is back.
- Nothing between the two pods answers in the place of the scanner any more: the 502, 503 and 504 of a
  proxy, which were failed scans, are no longer taken for its answers.
- `paindash-agent api <path>` prints the JSON of a `GET` on `/api/v1`, with the sign-in of the agent: a
  script on the same computer reads paindash without a token of its own
  ([how](docs/fixing.md#from-a-script)).

## 0.7.1

The scanners in a pod of their own, by default: syft and grype read the images away from the database
and the secrets of paindash, without anything to set.

This is what 0.7.0 was to be: its image was built, but neither its chart nor its release, as the
plain manifests could not be packaged with their two images. That is fixed, and checked before a tag.

When upgrading the chart, read "it refuses to render" and "to check by hand" below: what pulls the
images is now a setting of the scanner. The schema does not change. Upgrade with your values file
(`-f values.yaml`), and the image with the chart: `--reuse-values` keeps the single pod of 0.6.0, and an
older image does not read the token again.

- **The scanners in a pod of their own, by default:** the chart now deploys the scanner of 0.6.0 without
  being asked, with a token that it makes and keeps. One pod more, whatever the number of clusters and of
  workloads: syft and grype read images that anyone can publish, away from the database and the secrets
  of paindash ([how](deploy/README.md#scanners-in-a-pod-of-their-own)). `scanner.pod.enabled=false`
  keeps them beside paindash, in one pod. At the upgrade, paindash and its scanner both start, and the
  scanner takes the volume of the grype DB.
- The token of the scanner is read again at each call: a Secret that changes restarts no pod, and the
  scans wait while the two pods do not have the same yet.
- The plain manifests have the two Deployments too, and a second Secret to create, before
  `kubectl apply` when upgrading.

**When upgrading, the chart refuses to render,** and says what to move:

- `registry.ecrRegistries` with a role in `serviceAccount.annotations` and none in
  `scanner.pod.serviceAccount.annotations`, which is where the role that pulls goes;
- the settings of the scans in `extraEnv`: `SYFT_*`, `GRYPE_*`, `XDG_*`, `DOCKER_CONFIG`,
  `PAINDASH_SYFT`, `PAINDASH_GRYPE`, `PAINDASH_PULL_SECRET`, `PAINDASH_ECR_REGISTRIES` and
  `PAINDASH_GRYPE_DB_URL` go to `scanner.pod.extraEnv`;
- `PAINDASH_UPSTREAM_PACKAGES` and `PAINDASH_REGISTRY_ALLOW` in `extraEnv`: they go to
  `scanner.upstreamPackages` and `registry.allow`, for both pods.

**To check by hand,** as the chart cannot tell:

- ECR with a ServiceAccount that the chart does not make, EKS Pod Identity or the role of the node:
  the images are pulled as the ServiceAccount `<name>-scanner`, which needs the role;
- a proxy or a CA that the registries need (`extraEnv`, `envFrom`, `extraVolumes`): copy them to
  `scanner.pod.extraEnv` and `scanner.pod.extraVolumes`;
- `resources` raised for the scans: the same in `scanner.pod.resources`. The requests of the two pods
  add up (500m of CPU, 1Gi of memory), which a ResourceQuota may refuse;
- with `networkPolicy.enabled`, the registries are reached by the scanner, on `scannerEgressPorts`
  (`[443]`) and `scannerExtraEgress`: the rules of `egressPorts` and `extraEgress` that were for them,
  a registry on another port or `169.254.169.254` for the role of the node, go there;
- a chart rendered without the cluster (Argo CD, `helm template`) makes another token each time: give
  it `scanner.pod.existingSecret`.

## 0.7.0

Not released: see 0.7.1. Its image, `ghcr.io/n0cl0ud/paindash:0.7.0`, has no chart.

## 0.6.0

Scanners that can run in a pod of their own, away from the database and the secrets of paindash, and scans
that wait for them instead of failing.

Nothing to do when upgrading from 0.5.0: the schema does not change, and no setting changes its meaning.
With `prometheusRule.enabled`, there is one more alert, `PaindashScansOnHold`.

- **Scanners in a pod of their own:** with `scanner.pod.enabled`, the chart runs syft and grype in a
  second pod, `paindash scanner`, that paindash asks over HTTP: one pod, whatever the number of clusters
  and of workloads, which pulls their images from the registries. What the images contain is then parsed
  away from the database, its IAM role and the secrets of paindash, with its own memory, its own
  ServiceAccount for the registries, and a NetworkPolicy that lets only paindash in
  ([how](deploy/README.md#scanners-in-a-pod-of-their-own)). That scanner only pulls images by their digest,
  from the registries of `registry.allow` when there are some, and never from an address local to its pod.
  Optional for now, meant to become the default.
  Without the chart: `PAINDASH_SCANNER_URL` and `PAINDASH_SCANNER_TOKEN_FILE`
  ([reference](docs/configuration.md#a-scanner-in-its-own-process)).
- **Scans that wait instead of failing:** while that scanner is away, starting, or not set as paindash
  is, no image fails and no attempt is counted, unless a mesh or a proxy answers in its place.
  `paindash_scans_on_hold` is then 1, as it is while paindash waits for its first vulnerability
  database, and the new alert `PaindashScansOnHold` fires after 15 minutes
  ([what to look at](docs/operations.md#scans-are-on-hold)). The scanner loads the vulnerability
  database by itself when it starts: it needs no persistent volume.
- With `PAINDASH_DATABASE_AUTH=aws-iam`, paindash warns at startup while the scanners run in its
  container, where the role of the database is.
- `paindash scan` uses the registry credentials and the vulnerability database mirror of the settings,
  like the server.

## 0.5.0

A database without a password on Amazon RDS and Aurora, and an installation that a coding agent does with you.

Nothing to do when upgrading from 0.4.0: the schema does not change, and no setting changes its meaning.

- **A database without a password** on Amazon RDS and Aurora: with `PAINDASH_DATABASE_AUTH=aws-iam`
  (`database.auth`), paindash signs in with the IAM role of its pod, a token per connection instead of a
  password in a Secret ([how](deploy/README.md#without-a-password-iam-authentication-on-aws)). It requires TLS.
  The scanners are then no longer given the AWS variables of the pod, unless they pull from ECR. Tested
  against a simulation of RDS, not on RDS itself yet: open an issue if yours refuses the token.
- **Install with a coding agent:** [a prompt](deploy/install-prompt.md) to paste to yours. It looks at the
  cluster, asks what it cannot guess, never handles a secret, and installs the chart once you agree, behind
  the Ingress controller that is there or with the route to write for Gateway API, Traefik, OpenShift or
  Istio.

## 0.4.0

Work that is shared: who fixes what, alerts that are ready to use, and exceptions as narrow as their reason.

This is the first release since 0.1.2. The steps on the way, 0.1.3, 0.2.0 and 0.3.0 below, were not published
by themselves: **read what each one changes before upgrading.**

Back up the database (the schema changes), and expect this too:

- **Everyone signs in again once** (`oidc` and `local`).
- **Metrics:** the ServiceMonitor of the chart now honors the labels of paindash. On the workload metrics,
  `namespace` is the one of the workload, as documented, and no longer `exported_namespace`: adapt your
  dashboards and rules if they use the latter.
- **Images of registries local to the pod** (`localhost`, loopback, link-local) are left out, unless
  `PAINDASH_REGISTRY_ALLOW` lists them.

New:

- **Who works on what:** "To fix" can be grouped into the pull requests to open, and a person or an agent can
  take one ("I'm on it", `claim_task` in `paindash-agent`, `POST /api/v1/fix-tasks/{id}/claim`) and tell its
  pull request. It hides nothing, and ends when the images change. An API token only can if its owner allows
  it.
- **Alerting rules** in the chart (`prometheusRule.enabled`): an exploited vulnerability on an
  internet-facing workload, scans failing, a stale vulnerability database, a stale inventory, paindash
  gone. The new metric `paindash_workload_exposure` gives the exposure of each workload.
- **Exceptions** can stop at one container of a workload, and at the version that runs now: the finding
  comes back when a newer one is deployed.
- **The OpenVEX export** names real packages and images instead of `pkg:generic/<name>`, so that grype and
  other scanners can apply it. An image that also runs where the exception does not apply is not excused.

After a security review:

- **An image that stops the pod** while it is scanned (out of memory) is no longer scanned again at each
  restart: after three times, it is left alone for 6 hours and listed as failed. The output of the scanners and
  the answers of Prometheus are bounded.
- **Local accounts:** failed sign-ins from a few addresses can no longer keep the owner of an account out of a
  browser that already signed in to it.
- **API tokens** belong to the identity of their owner at the provider, not to a name that could be chosen.
- **Prompts and agents:** the names, versions and paths that come from images are reduced to single words.

## 0.3.0

*Part of 0.4.0, not published by itself.*

The work to do, ready to hand over: fix tasks, one per pull request, for scripts through `/api/v1` and
for coding agents through `paindash-agent`.

Before upgrading, back up the database (the schema changes), and expect this:

- **Everyone signs in again once** (`oidc` and `local`).
- **With OpenID Connect, sessions last 1 hour by default** instead of 12. The UI renews them by itself;
  `PAINDASH_SESSION_TTL` (`auth.sessionTtl`) sets another duration.
- **`GET /api/origins` is gone.** It was for the UI, which no longer needs it. Scripts now have an API of
  their own, `/api/v1`.

Fixing:

- **`/api/v1`**, a read-only API for scripts and agents, with an additive-only contract
  ([docs/api.md](docs/api.md)). Its **fix tasks** group the work of an environment into pull requests:
  fix a source repository, pin an image that an earlier environment already runs, or bump a
  third-party one. Each has a stable ID, a priority, and a prompt.
- **`paindash-agent`**, a small program that gives the fix tasks to a coding agent over MCP: "fix the most
  urgent task of prod" ([docs/fixing.md](docs/fixing.md)). Signed binaries for Linux, macOS and Windows.
- **Fix prompts** are built by the server: `GET /api/workloads/.../prompt` and `GET /api/prompt`. The
  prompt of a vulnerability gives each image the fix of the version it has, and leaves alone the images
  that no version fixes yet. On a distribution past its end of life, prompts ask for a supported base
  image.

Access:

- **API tokens** for scripts and agents, in every authentication mode: made and revoked in the UI
  (**API tokens**) or with `paindash token`, 90 days at most, stored as a hash. They only read `/api/v1/`.
  Behind Pomerium, that path needs [a route of its own](deploy/README.md#scripts-behind-pomerium).
- **Sessions** end when the user signs out: a copied cookie no longer works, and the live streams stop.
- **The key that seals the sessions** can come from a file, `PAINDASH_SESSION_KEY_FILE`
  (`auth.sessionKey`), instead of the database, and be rotated without signing anyone out.

Documentation:

- [Fixing with coding agents](docs/fixing.md): where a fix goes, the labels to put on your images.
- An [operations runbook](docs/operations.md), and the [threats](SECURITY.md#threats) considered.

## 0.2.0

*Part of 0.4.0, not published by itself.*

Numbers to rely on: each vulnerability is rated for the package it is in, Go binaries by the functions
they link, and packages built by their own project are no longer missed.

Before upgrading, back up the database (the schema changes), and expect this:

- **The counts change once**, when the stored images are matched again with the new rules, in the first
  minutes: down with the severities and the Go binaries, up on the images that ship upstream-built
  packages (see below). The history shows the step.
- **The running images with Go binaries are pulled and scanned again, once**, when no new image is
  waiting. They stay listed meanwhile. Their SBOMs take more room in the database, about 1 MB each for
  a large binary (`SYFT_GOLANG_CAPTURE_SYMBOLS`).
- **Pull-through caches:** if your own images go through one, declare it in
  `PAINDASH_PULL_THROUGH_PREFIXES` (`fixPrompt.pullThroughPrefixes`), or they become third-party.
- **Exposure:** load balancers and Ingress classes that were internal only because their name contains
  "internal" or "private" become internet-facing, until you list them in `PAINDASH_INGRESS_CLASSES` or
  `PAINDASH_LOAD_BALANCERS` (`exposure.loadBalancers`).

The log names the caches, load balancers and classes to check.

Findings:

- **Severity per match:** a distribution's rating now only applies to its own packages. Elsewhere the
  score given by the organization that assigned the CVE decides, when there is one. It used to be the
  severity of whichever image was matched last, so the counts moved during each rematch.
- CVSS: the score of the assigner, then the NVD's, then the advisory's, then CISA's enrichment,
  instead of the highest of all; the UI says who gave it.
- **Go binaries:** a vulnerability of the standard library or of a module is now reported only when the
  binary links one of its vulnerable functions, which the finding drawer lists. On a small Kubernetes
  cluster, half of the Go findings went away.
- **Packages built by their project** (nginx.org, PostgreSQL's repositories, MySQL, MariaDB, MongoDB,
  Redis, NodeSource) are now matched with the CVEs of the project too, which the advisories of the
  distributions do not cover: the official image of PostgreSQL 16.1 had no finding on PostgreSQL, it has
  94. Others can be added with `PAINDASH_UPSTREAM_PACKAGES` (`scanner.upstreamPackages`).
- Fixes per installed version: the fix of one distribution release is no longer offered to a package
  of another. Findings without a fix say whether one is expected ("no fix yet"), excluded ("won't fix")
  or unknown.
- **End-of-life OS:** a badge on the workloads whose distribution gets no more fixes, with a filter and
  the `paindash_workload_eol` metric. Their findings read "end-of-life OS" instead of "no fix".
- KEV: a vulnerability taken off the catalog loses its flag, unless the catalog looks broken.

Inventory and exposure:

- **CronJobs** stay in the inventory between their runs, with the last image they ran: their
  vulnerabilities, the counts and the history no longer blink at every run. This uses one more
  kube-state-metrics series, `kube_cronjob_info`.
- **Exposure:** a name that contains "internal" no longer makes a load balancer or an Ingress class
  internal. Internal AWS load balancers are recognized by their reserved hostnames, classes by a name
  that ends with the word (`nginx-internal`). `PAINDASH_LOAD_BALANCERS` classifies the others by IP, CIDR
  or hostname, private addresses that a NAT exposes included.
- **Image references** read from the metrics are checked: a malformed one no longer reaches syft nor the
  database. `PAINDASH_REGISTRY_ALLOW` (`registry.allow`) limits the registries to scan from, and the new
  metric `paindash_inventory_skipped_containers` counts what is left out of the inventory.
- **First-party images:** an image is yours when it is pulled from `<registry>/<owner>/...`, for one of
  `PAINDASH_GITHUB_OWNERS` on one of `PAINDASH_FIRST_PARTY_REGISTRIES` (default `ghcr.io`). The owner's
  name anywhere else in a path used to be enough: a fix prompt could send an agent to a repository
  guessed from somebody else's image.

Fixes:

- Two images saved at the same time could block each other in the database and lose a scan.
- The "no longer apply" events counted the vulnerabilities gone from one image even when another image
  of the environment still had them.
- EPSS scores are asked together, once a minute, instead of after every scan, with a longer and longer
  wait when the API refuses, and without starting over. Answers of the KEV and EPSS feeds are limited to
  32 MB.

## 0.1.3

*Part of 0.4.0, not published by itself.*

A maintenance and hardening release: patched dependencies, stricter sign-in, and a build that is
scanned and signed before it is tagged. No schema change.

Check these three before upgrading:

- **Metrics port:** 9090 moves to a Service of its own, `<name>-metrics`, always `ClusterIP`, so that
  publishing the UI no longer publishes the metrics. A scrape configuration that names the Service
  must follow; the chart's ServiceMonitor does.
- **OpenID Connect names:** users are named by their email only when the provider says that it is
  verified, else by their username. With a provider that never says so (Entra ID), set
  `PAINDASH_OIDC_TRUST_EMAIL` (`auth.oidc.trustEmail`).
- **Local accounts behind a reverse proxy:** set `PAINDASH_TRUSTED_PROXIES` (`auth.trustedProxies`),
  or the sign-in limits below take all its users for one client.

Security:

- Dependencies: Go 1.27.5 (fixes in `net/http`), go-jose 4.1.9 (denial of service while parsing
  keys), syft 1.57.2 and grype 0.122.1 with patched decompressors and HTTP/2, react-router 8.5.4,
  Node 26 for the build, and every base image.
- Sign-in limits of local accounts: an attempt now counts before its password is compared, so
  parallel guesses no longer slip past the limit. They apply per client address, with a higher
  ceiling per account: one address can no longer lock an account for everyone, nor every account at
  once.
- syft and grype run with a reduced environment: the database URL and the other secrets of paindash
  no longer reach them.
- Scanner errors shown in the UI no longer carry passwords in URLs, bearer or basic tokens, or values
  named as secrets, on top of URL query strings.
- An identity without any name, from OpenID Connect or Pomerium, is refused instead of signing
  exceptions as "anonymous". Pomerium: a warning at startup when the issuer is not checked
  (`PAINDASH_POMERIUM_ISSUER`).
- Exceptions: every field is trimmed, bounded and checked (vulnerability ID, control characters).
- HTTP: read, write and idle timeouts, 64 KB of headers at most, a tighter Content-Security-Policy,
  and HSTS when the public URL is https.
- API: an unknown environment or exposure gets a 400, and the views kept in memory are bounded
  whatever the query strings.

Fixes:

- An image whose scan results could not be saved stayed "scanning", without findings, until the next
  restart. It is now a failed attempt, retried like the others.
- An image whose rematch failed kept the findings of the previous vulnerability DB until the next
  build. Every hourly check now picks up the images left behind, the ones that run again after a
  while included.
- `PAINDASH_ENVS` accepts spaces around its names, like the other lists.

Packaging:

- The image is built once for both platforms, scanned on each as pushed (arm64 was not), signed with
  cosign, and only then tagged ([how to verify](SECURITY.md#verifying-a-release)).
- The Helm chart is published and signed too (`oci://ghcr.io/n0cl0ud/charts/paindash`), and pulls the
  image by digest. New in it: an optional NetworkPolicy (`networkPolicy`), and a schema that refuses
  unknown or mistyped values.
- CI audits the functions that the built syft and grype link (govulncheck), runs CodeQL, staticcheck
  and OpenSSF Scorecard, tests the chart, and tests the store and the pipeline on a real PostgreSQL.

## 0.1.2

The history follows the scope filters, and the suspect flag no longer depends on the scope.

- History under scope filters: with namespace, component or exposure filters, the four history lines
  are recounted for that scope and end on its KPI tiles ("Filtered · since" the first recorded
  facts). paindash now records what the numbers are made of, per vulnerability, package and
  workload, as validity intervals (new table `history_facts`, written only on change); a filtered
  history starts with this release and has no change markers. `/api/history` accepts `ns`, `wl` and
  `exp`.
- History panel: when the history is younger than the range, the trend says since when (e.g.
  "since Oct 26").
- Fix: a finding is flagged suspect (misidentified package) from each container's own version and
  image. It used to compare the group's first version with every image, so the flag changed with
  the scope and could miss a container whose own version was misidentified.

## 0.1.1

A hardened image, and fixes for many environments and the install steps.

- Install: the snapshot check reads the pod's log, as `kubectl run --rm -i` could lose its output.
- Environment switcher: wraps when the environments do not fit the width (a phone) instead of
  widening the page; only the first nine announce a key, as only keys 1 to 9 switch.
- Image: Chainguard static base (Wolfi) instead of Alpine: no shell (`kubectl debug` to look
  inside), no package manager, no libc, only a current CA bundle, time zones and base files. Every
  build input is pinned by digest, BuildKit included.

## 0.1.0

First public release.

- Inventory of the images actually running, from kube-state-metrics through any Prometheus-compatible
  API; several clusters and environments by series labels, or a single Prometheus with defaults.
  Basic auth, a bearer token file (re-read at each sync), extra headers such as `X-Scope-OrgID`, and
  a private CA for that API.
- One scan per digest (syft SBOM stored, grype match), hourly vulnerability DB check and rematch of
  every stored SBOM, CISA KEV and FIRST EPSS enrichment.
- Exposure from Ingresses (by class), LoadBalancer Services and Traefik IngressRoutes, followed to
  the pods through EndpointSlices (the kube-state-metrics default since v2.18.0) or Endpoints.
- UI: To fix, Workloads, All vulnerabilities, Exceptions; scopes by namespace, component and
  exposure; promotion hints along a configurable chain; history per environment; live feed.
- Exceptions as expiring OpenVEX "not affected" statements, exported as an OpenVEX document.
- Fix prompts (experimental) per workload and per vulnerability, for coding agents.
- Prometheus metrics per environment and workload.
- Sign-in through Pomerium (its signed assertion), OpenID Connect (authorization code with PKCE) or
  local accounts from a file of bcrypt hashes (`paindash hash-password`; `*` in front of a hash
  locks an account), the last two kept in an encrypted session cookie; a "Sign out" button.
- Read-only users: `PAINDASH_EDITOR_GROUPS` limits who records and revokes exceptions, in every
  authentication mode.
- Helm chart, plain manifests, docker compose demo; amd64 and arm64 images.

# Configuration

paindash is configured with `PAINDASH_*` environment variables. The Helm chart sets them from its
values, shown under each variable; the few without a value go through `extraEnv`. Every value is
also documented in [`values.yaml`](../deploy/helm/paindash/values.yaml), and empty values keep the
defaults below.

> [!TIP]
> Only three things are required: a database, a Prometheus-compatible API, and the settings of
> one authentication mode. The chart refuses to render without them, and says what is missing.

**Contents:** [Database](#database) · [Inventory](#inventory) · [Exposure](#exposure) ·
[Scanning](#scanning) · [Enrichment](#enrichment) · [Authentication](#authentication) ·
[Fix prompts](#fix-prompts) · [Server](#server)

## Database

| Variable <sub>Helm value</sub> | Default | |
|---|---|---|
| `PAINDASH_DATABASE_URL`<br><sub>`database.url`, or `database.existingSecret`</sub> | | PostgreSQL 15+, e.g. `postgres://paindash:…@db:5432/paindash?sslmode=verify-full` |
| `PGHOST`, `PGUSER`, `PGPASSWORD`, `PGDATABASE`, `PGSSLMODE`<br><sub>`extraEnv` or `envFrom`</sub> | | instead of the URL, the standard libpq variables |
| `PAINDASH_DATABASE_AUTH`<br><sub>`database.auth`</sub> | `password` | `aws-iam` signs in to Amazon RDS or Aurora with the IAM role of the pod: a token per connection instead of a password. The URL then has no password, and must use TLS ([how](../deploy/README.md#without-a-password-iam-authentication-on-aws)) |
| `PAINDASH_DB_MAX_CONNS`<br><sub>`database.maxConns`</sub> | `4` | connection pool size |

Migrations run at startup. Unless `PAINDASH_SESSION_KEY_FILE` is set, the database also holds the key
that seals the session cookies (table `secrets`): whoever reads it, or a backup, can sign in as anyone.

## Inventory

| Variable <sub>Helm value</sub> | Default | |
|---|---|---|
| `PAINDASH_PROMETHEUS_URL`<br><sub>`prometheus.url`</sub> | | **required** (except in demo mode): a Prometheus-compatible API with the kube-state-metrics series; basic auth as `https://user:password@host` |
| `PAINDASH_PROMETHEUS_BEARER_TOKEN_FILE`<br><sub>`prometheus.bearerTokenFile`</sub> | | file holding a bearer token for that API, read at each sync |
| `PAINDASH_PROMETHEUS_CA_FILE`<br><sub>`prometheus.caFile`</sub> | | PEM certificates trusted for that API, on top of the system ones |
| `PAINDASH_PROMETHEUS_HEADERS`<br><sub>`prometheus.headers`</sub> | | `Name=value` headers, comma-separated, e.g. `X-Scope-OrgID=tenant-1` |
| `PAINDASH_ENV_LABEL`<br><sub>`prometheus.envLabel`</sub> | `env` | series label that tells environments apart |
| `PAINDASH_CLUSTER_LABEL`<br><sub>`prometheus.clusterLabel`</sub> | `cluster` | series label that tells clusters apart |
| `PAINDASH_DEFAULT_ENV`<br><sub>`prometheus.defaultEnv`</sub> | | env of the series without the env label (a single Prometheus); turns the env filter off |
| `PAINDASH_DEFAULT_CLUSTER`<br><sub>`prometheus.defaultCluster`</sub> | `default` | cluster of the series without the cluster label |
| `PAINDASH_ENVS`<br><sub>`envs`</sub> | `prod,test,dev` | environments shown, in switcher order; the first one is scanned first |
| `PAINDASH_PROMOTION`<br><sub>`promotion`</sub> | `dev,test,prod` | promotion chain: an image is only suggested from an earlier environment |
| `PAINDASH_SYNC_INTERVAL`<br><sub>`extraEnv`</sub> | `30s` | inventory refresh |

Credentials in `prometheus.url` would show in the pod spec: pass such a URL from a Secret through
`extraEnv` instead (see
[Authentication to the Prometheus API](../deploy/README.md#authentication-to-the-prometheus-api)).

## Exposure

| Variable <sub>Helm value</sub> | Default | |
|---|---|---|
| `PAINDASH_PUBLIC_ENTRYPOINTS`<br><sub>`exposure.publicEntrypoints`</sub> | `web,websecure` | Traefik entrypoints reachable from the internet; `*-internal` and `*-int` are internal, any other is internet-facing (with a warning) |
| `PAINDASH_INGRESS_CLASSES`<br><sub>`exposure.ingressClasses`</sub> | | `class=internet` or `class=internal`, comma-separated; unlisted classes are internal when named `internal`, `int` or `private`, alone or after a dash (`nginx-internal`), internet-facing otherwise. Also for what stands for a class: a router of OpenShift, a gateway of Istio (`istio-system/public=internet`), or the kind of a route that has none (`Mapping=internal`) |
| `PAINDASH_GATEWAY_CLASSES`<br><sub>`exposure.gatewayClasses`</sub> | | `class=internet` or `class=internal`, comma-separated, for the Gateways of a GatewayClass that have no address, or one of the cluster; the unlisted ones are classified by their name, as for an Ingress. `internet` always wins; `internal` does not hide a public address, nor a hostname: list it in `PAINDASH_LOAD_BALANCERS` if it is internal |
| `PAINDASH_LOAD_BALANCERS`<br><sub>`exposure.loadBalancers`</sub> | | `address=internet` or `address=internal`, comma-separated, for the addresses of LoadBalancer Services, Gateways, other routes and nodes: an IP, a CIDR, or a hostname pattern (`*.corp.example.com`). The others are internal with a private IP or the hostname of an internal AWS load balancer, internet-facing otherwise (with a warning when a hostname does not tell) |
| `PAINDASH_NODE_PORTS`<br><sub>`exposure.nodePorts`</sub> | | who reaches the NodePort Services: `internet`, `internal`, or `none` to leave them out. By default the addresses of the nodes tell, as those of a load balancer: internet-facing as soon as a node has a public one |

How each workload gets its exposure:
[Exposure classification](../deploy/README.md#exposure-classification).

## Scanning

| Variable <sub>Helm value</sub> | Default | |
|---|---|---|
| `PAINDASH_PULL_SECRET`<br><sub>`registry.pullSecret`</sub> | | a `.dockerconfigjson` file with the registry credentials (the chart mounts the Secret) |
| `PAINDASH_ECR_REGISTRIES`<br><sub>`registry.ecrRegistries`</sub> | | Amazon ECR registries pulled with the pod's IAM role, through the ECR credential helper |
| `PAINDASH_REGISTRY_ALLOW`<br><sub>`registry.allow`</sub> | | the only registries to scan images from: hosts, with wildcards, and maybe the start of a path (`ghcr.io/acme,docker.io/library,*.dkr.ecr.us-east-1.amazonaws.com`). The containers of the others are left out of the inventory, logged once, and counted in `paindash_inventory_skipped_containers`. Empty: every registry but the ones local to the pod (`localhost`, loopback and link-local addresses). A [scanner in its own process](#a-scanner-in-its-own-process) is given the same list, and pulls from nowhere else |
| `PAINDASH_REGISTRY_PRIVATE_HOSTS`<br><sub>`registry.privateHosts`</sub> | | the hosts with a private address that a pull may reach besides the registry of the image: hosts, with wildcards, and maybe a port (`gitlab.example.com,s3.example.com:9000`). See [Registries on a private network](../deploy/README.md#registries-on-a-private-network) |
| `PAINDASH_GRYPE_DB_URL`<br><sub>`scanner.grypeDbUrl`</sub> | grype's | vulnerability database listing, e.g. a mirror for air-gapped clusters |
| `PAINDASH_UPSTREAM_PACKAGES`<br><sub>`scanner.upstreamPackages`</sub> | | more [packages built by their project](guide.md#packages-built-by-their-project), as JSON: `[{"name": "grafana", "marker": "grafana.com", "cpes": ["grafana:grafana"]}]`. `name` is a regular expression; `marker`, a part of the maintainer, vendor or version of these builds, can be left out when the name is enough; `cpes` are `vendor:product` in the NVD |
| `PAINDASH_REMATCH_INTERVAL`<br><sub>`extraEnv`</sub> | `1h` | vulnerability database check; a new database rematches every running image |
| `PAINDASH_SCAN_CONCURRENCY`<br><sub>`scanner.concurrency`</sub> | `2` | images scanned in parallel |
| `PAINDASH_RETENTION`<br><sub>`retention`</sub> | `720h` | how long images that stopped running, and old events, are kept |
| `PAINDASH_PROGRESS_INTERVAL`<br><sub>`extraEnv`</sub> | `1m` | progress events while the first scan of a fresh install runs |
| `PAINDASH_SYFT`, `PAINDASH_GRYPE`<br><sub>`scanner.pod.extraEnv`</sub> | `syft`, `grype` | scanner binaries, from `PATH` |
| `PAINDASH_SCANNER_URL`<br><sub>set by the chart (`scanner.pod.enabled`)</sub> | | the `https://` URL of a `paindash scanner`: syft and grype then run there, not beside paindash ([below](#a-scanner-in-its-own-process)) |
| `PAINDASH_SCANNER_TOKEN_FILE`<br><sub>`scanner.pod.token`, `scanner.pod.existingSecret`</sub> | | file of the token that paindash and its scanner share: 32 random characters at least, read again at each call, never sent |
| `PAINDASH_SCANNER_LISTEN`<br><sub>not set by the chart (port 8443)</sub> | `:8443` | where `paindash scanner` listens, with TLS |

Failed scans are retried every 6 hours. An image published for a single platform is scanned for
that platform, so amd64 and arm64 nodes can be mixed.

syft and grype do not get paindash's environment, which holds its secrets: only `PATH`, `HOME`,
`TMPDIR`, `DOCKER_CONFIG`, the proxy variables, `SSL_CERT_*`, `XDG_*`, the Go runtime's
(`GOMEMLIMIT`...), and their own `SYFT_*` and `GRYPE_*` settings, which can be set through
`scanner.pod.extraEnv` (`extraEnv` with `scanner.pod.enabled=false`). One of them has another default here: `SYFT_GOLANG_CAPTURE_SYMBOLS` is `all`, to report
the vulnerabilities of Go binaries [by the functions they
link](guide.md#go-binaries-the-functions-they-link). `extended-stdlib` (the standard library and
`golang.org/x`) makes the stored SBOMs of Go images 2 to 5 times smaller, and slightly less precise: the
other modules are matched by their version, and never told [not linked](guide.md#not-linked). It
applies to the next scans.

The proxy that syft gets is one of paindash, on the loopback, which goes through yours: it keeps syft
[where the registries are](../deploy/README.md#registries-on-a-private-network). The `AWS_*` variables are for
the ECR credential helper, and for grype when its database is in a bucket (`s3::https://…`).

### A scanner in its own process

`paindash scanner` runs syft and grype for a paindash that has neither: the same image, started with
that argument, somewhere else. paindash asks it over HTTP for the SBOM of an image, for the matches of
an SBOM, and to update the vulnerability database.

What the images contain is then parsed where there is no database to reach and no secret of paindash to
read, with its own memory: a scan that takes too much of it stops the scanner, not the UI. paindash
still holds each SBOM, 256 MB at most, while it stores it.

- **The scanner** takes the settings of the scans: `PAINDASH_PULL_SECRET`, `PAINDASH_ECR_REGISTRIES`,
  `PAINDASH_REGISTRY_ALLOW`, `PAINDASH_REGISTRY_PRIVATE_HOSTS`, `PAINDASH_GRYPE_DB_URL`,
  `PAINDASH_UPSTREAM_PACKAGES`, `PAINDASH_SYFT`, `PAINDASH_GRYPE`, `SYFT_*` and `GRYPE_*`, with the volume of the vulnerability database. It needs
  neither PostgreSQL nor Prometheus. It pulls an image by its digest only, from the registries of
  `PAINDASH_REGISTRY_ALLOW` when there are some, and never from an address local to its pod, whoever
  asks: its credentials go nowhere else.
- **paindash** keeps `PAINDASH_REGISTRY_ALLOW` and `PAINDASH_UPSTREAM_PACKAGES`: the same as the
  scanner, of the same version. A scanner with other matching rules is refused, and the scans wait
  until both have the same. Of what it answers, paindash keeps what a scan can say: no redirection is
  followed, and a severity, a score or a link that are not ones are dropped.
- **The vulnerability database** is the scanner's. It loads it when it starts and scans nothing
  before (`/readyz` on its port says when), then updates it when paindash asks, every
  `PAINDASH_REMATCH_INTERVAL`.
- **While the scanner is away,** starting, or not set as paindash is, the scans wait: no image fails,
  no attempt is counted, and `paindash_scans_on_hold` is 1. A scanner that goes away during a scan is
  a failed scan, as the image may be why.
- **The token** is read by both from `PAINDASH_SCANNER_TOKEN_FILE`, at each call: a file that changes
  needs no restart, and the scans wait while the two do not have the same yet. It never crosses the
  network. Both derive from it the certificate that the scanner serves TLS 1.3 with, the only one that
  paindash trusts, and what paindash says next: who listens between the two learns nothing to say
  again, and reads no SBOM. Whoever reads the token makes the scanner pull an image with its registry
  credentials, and can answer in its place: give the file to these two only, and let nothing else
  reach the port of the scanner. It is random (`openssl rand -hex 32`, or the one of the chart): the
  certificate is shown to whoever reaches the port, and lets a guessed token be checked.
- **`PAINDASH_SCANNER_URL`** is the address of the scanner itself, in `https://`: its name is not
  checked, its key is. paindash asks for the name `scanner.paindash.internal`, wherever the scanner
  is: what routes or filters on the name of a TLS connection sees that one. What ends TLS in front of
  the scanner, a proxy or an ingress, is not the scanner, and the scans wait. paindash does not start
  with an `http://` URL.

The chart deploys that scanner and sends paindash to it, unless `scanner.pod.enabled=false`:
[Scanners in a pod of their own](../deploy/README.md#scanners-in-a-pod-of-their-own). The settings of
syft and grype (`PAINDASH_SYFT`, `PAINDASH_GRYPE`, `SYFT_*`, `GRYPE_*`, the proxy variables,
`SSL_CERT_*`) are then given by `scanner.pod.extraEnv`, not by `extraEnv`.

## Enrichment

| Variable <sub>Helm value</sub> | Default | |
|---|---|---|
| `PAINDASH_ENRICH`<br><sub>`enrichment.enabled`</sub> | `on` | `off` disables CISA KEV and FIRST EPSS, and their egress |
| `PAINDASH_KEV_INTERVAL`<br><sub>`extraEnv`</sub> | `1h` | CISA KEV refresh; EPSS is refreshed daily |

## Authentication

| Variable <sub>Helm value</sub> | Default | |
|---|---|---|
| `PAINDASH_AUTH`<br><sub>`auth.mode`</sub> | `pomerium` | `pomerium`, `oidc`, `local` or `disabled` |
| `PAINDASH_POMERIUM_JWKS_URL`<br><sub>`auth.pomerium.jwksUrl`</sub> | | `pomerium` (required): the JWKS that signs the `X-Pomerium-Jwt-Assertion` header |
| `PAINDASH_POMERIUM_AUDIENCE`<br><sub>`auth.pomerium.audience`</sub> | | `pomerium` (required): the expected audience, the route host |
| `PAINDASH_POMERIUM_ISSUER`<br><sub>`auth.pomerium.issuer`</sub> | | `pomerium`: the expected issuer (the `iss` claim of the assertion): the route host since Pomerium 0.21.3, the authenticate host before; empty skips the check, with a warning at startup |
| `PAINDASH_PUBLIC_URL`<br><sub>`auth.publicUrl`</sub> | | `oidc` and `local` (required): the URL browsers use (redirect URI, cookies, origin of the sign-in form); https, plain http only on localhost |
| `PAINDASH_OIDC_ISSUER`<br><sub>`auth.oidc.issuer`</sub> | | `oidc` (required): the provider |
| `PAINDASH_OIDC_CLIENT_ID`<br><sub>`auth.oidc.clientId`</sub> | | `oidc` (required): the client |
| `PAINDASH_OIDC_CLIENT_SECRET`<br><sub>`auth.oidc.existingSecret`</sub> | | `oidc`: the client secret; none for a public client (PKCE only) |
| `PAINDASH_OIDC_SCOPES`<br><sub>`auth.oidc.scopes`</sub> | `openid,email,profile` | `oidc`: scopes requested |
| `PAINDASH_OIDC_GROUPS_CLAIM`<br><sub>`auth.oidc.groupsClaim`</sub> | `groups` | `oidc`: claim holding the groups, in the ID token, else at the userinfo endpoint; a dotted path such as `realm_access.roles` reaches into objects. [By provider](../deploy/README.md#openid-connect) |
| `PAINDASH_OIDC_TRUST_EMAIL`<br><sub>`auth.oidc.trustEmail`</sub> | `false` | `oidc`: name users by their email even when the provider does not send `email_verified` (Entra ID); one it says is not verified is never used |
| `PAINDASH_USERS_FILE`<br><sub>`auth.local.existingSecret`</sub> | | `local` (required): the accounts, `name:bcrypt-hash[:group,…]` lines (`paindash hash-password`), read again when the file changes; `*` in front of a hash locks the account |
| `PAINDASH_TRUSTED_PROXIES`<br><sub>`auth.trustedProxies`</sub> | | addresses or CIDRs of the reverse proxies in front of paindash, as narrow as you can: whoever has one of these addresses and reaches port 8080 says it is any client. With the range of the pods (`10.42.0.0/16`), let only the ingress controller reach it ([NetworkPolicy](../deploy/README.md#network-policy)). Their `X-Forwarded-For` then names the client, for the limits on the sign-ins of `local` and on the unknown API tokens of every mode; without it, everyone behind a proxy counts as one client |
| `PAINDASH_SESSION_TTL`<br><sub>`auth.sessionTtl`</sub> | `1h` (`oidc`), `12h` (`local`) | session lifetime. In `oidc` mode it is also how long someone removed from the provider, or from a group, can stay: the UI renews the session by itself at the provider |
| `PAINDASH_SESSION_KEY_FILE`<br><sub>`auth.sessionKey`</sub> | | `oidc` and `local`: file with the keys that seal the session cookies, 32 random bytes in base64 (`openssl rand -base64 32`), one per line. The first one is used, the others still open the sessions they sealed. Read again when it changes |
| `PAINDASH_ALLOWED_GROUPS`<br><sub>`auth.allowedGroups`</sub> | | groups allowed in; empty allows any authenticated user |
| `PAINDASH_EDITOR_GROUPS`<br><sub>`auth.editorGroups`</sub> | | groups that may record and revoke exceptions, the others are read-only; empty: everyone allowed in |
| `PAINDASH_ACCESS_FILE`<br><sub>`auth.access`</sub> | | the [access policy](#access-policy): who reads and does what, by group, in place of the two lists above (set these or that); read again when the file changes |
| `PAINDASH_TOKEN_GROUPS_MAX_AGE`<br><sub>`auth.tokenGroupsMaxAge`</sub> | `168h` | `oidc` and `pomerium`: how old the groups of a user can be for their API tokens to work; past it the tokens sleep until their owner signs in again. There is no "never": `0` or a value that is no duration is the default |

Each mode, with examples: [Authentication](../deploy/README.md#authentication). API tokens:
[Authentication of scripts](api.md#authentication).

> [!WARNING]
> `PAINDASH_AUTH=disabled` serves anyone who reaches port 8080 and records exceptions as
> "anonymous". Use it only for local use, or behind an authenticating proxy that is the only way
> in.

### Access policy

Without it, everyone who gets in reads everything, and the editor groups record exceptions. A policy
says more: which groups read which part, and what they do there. It is a JSON file
(`PAINDASH_ACCESS_FILE`; `auth.access.bindings` in the chart, which writes it):

```json
{"version": 1, "bindings": [
  {"name": "security", "groups": ["sec"], "role": "editor"},
  {"name": "payments", "groups": ["team-pay"], "role": "editor", "namespaces": ["pay", "pay-*"]},
  {"name": "payments on call", "groups": ["pay-oncall"], "role": "fixer", "envs": ["prod"], "namespaces": ["pay", "pay-*"]},
  {"name": "one workload", "groups": ["vendor"], "role": "reader", "clusters": ["prod-1"], "workloads": ["shop/checkout"]},
  {"name": "direction", "groups": ["cto"], "role": "summary"},
  {"name": "tokens", "authenticated": true, "grant": ["tokens:create"]}
]}
```

A binding gives a role, or grants, to the members of `groups` (the groups claim, or the groups of
local accounts), or to anyone who signed in (`authenticated`). Its `name` tells it in the log.

| Role | What it does, where the binding reaches |
|---|---|
| `summary` | reads the numbers: the tiles, the history without what moved it, the environments side by side. No vulnerability, no workload, no image name |
| `reader` | reads everything: findings, workloads, images, events, fix tasks and their prompts, exceptions, the OpenVEX export |
| `fixer` | also reserves fix tasks |
| `editor` | also releases the tasks of the others, and records and revokes exceptions (see below) |

- **What a binding reaches** is what its `envs`, `clusters`, `namespaces` and `workloads`
  (`namespace/name`, whatever the kind) all name. A dimension that is left out names everything, and a
  binding without any reaches everything. A name is taken as it is, or with `*` for any run of
  characters: `pay-*` is not `pay`, and `pay*` is also `payroll` (`paindash access check` warns).
- **Bindings add up.** Somebody has, on each workload, the highest role of the bindings that reach it.
  No binding takes anything away, and who has no role does not get in: a grant alone opens nothing.
- **An exception applies in every environment and cluster.** Recording or revoking one takes an
  `editor` binding that names neither, and whose namespaces and workloads cover the exception: the
  editors of the namespace `pay` answer for `pay`, not for all workloads, which takes an editor of
  everything. An editor of `prod` alone records none.
- **Grants are about the instance**, in a binding of their own, without a selector: `tokens:create`
  to make [API tokens](api.md#authentication), `tokens:admin` to list and revoke those of everyone,
  with their names and what they are limited to. A token has a role and may have a scope of its own,
  which only take away from what its owner may.
- **What somebody does not read does not exist for them**: the lists and the numbers are those of
  their part ("Partial view" in the UI), and asking for something else answers as for something
  unknown. The environments that they are told of are the configured ones that a binding of theirs
  reaches (all of them for a team without `envs`), and those where something of theirs runs.

The file is strict: an unknown field, role or grant is refused, a field written twice or in another
case too, as are more than 500 bindings or 50 names in a list, and a list that is there and empty or `null`
(`"namespaces": []` would name everything, as a list left out does). Check one before it is in force,
and ask what it gives:

```sh
paindash access check access.json
paindash access explain access.json team-pay,pay-oncall prod prod-1 pay/api
```

paindash does not start with a file that it cannot read, with the lists of groups next to it, or with
`PAINDASH_AUTH=disabled`. It looks at the file again at most every 10 s, when a request comes or the
metrics are computed (a mounted ConfigMap changes when the kubelet next syncs it). What a binding
gives or takes applies to the next request, tokens included, and a live stream ends when its
environment is not its listener's anymore. A group that the file newly names counts once the groups
of a user are read again: at their next sign-in with `oidc` (a session keeps the groups that the
policy looked at when it was opened), at their next request with `pomerium`.
A file that became invalid changes nothing: the previous policy stays, the log says so at each look, and
`paindash_access_file_valid` goes to 0 (alert `PaindashAccessPolicyInvalid`).

> [!NOTE]
> The policy is about the UI and the API. `/metrics` has series per workload, and the database
> everything: who scrapes one or queries the other reads all of it. The live stream tells whoever reads
> something of an environment that it changed, never what changed.

## Fix prompts

| Variable <sub>Helm value</sub> | Default | |
|---|---|---|
| `PAINDASH_GITHUB_OWNERS`<br><sub>`fixPrompt.githubOwners`</sub> | | GitHub owners whose images you build (`ghcr.io/<owner>/…`): fixed in their source repo |
| `PAINDASH_FIRST_PARTY_REGISTRIES`<br><sub>`fixPrompt.firstPartyRegistries`</sub> | `ghcr.io` | registries where you push them: the same path on any other registry is third-party |
| `PAINDASH_PULL_THROUGH_PREFIXES`<br><sub>`fixPrompt.pullThroughPrefixes`</sub> | | pull-through caches of these registries, as `host/prefix`: `123456789012.dkr.ecr.us-east-1.amazonaws.com/ghcr` |
| `PAINDASH_GITOPS_REPO`<br><sub>`fixPrompt.gitopsRepo`</sub> | | `owner/name` of the repository holding your manifests, where third-party images are bumped |

## Server

| Variable <sub>Helm value</sub> | Default | |
|---|---|---|
| `PAINDASH_LISTEN`<br><sub>not set by the chart (port 8080)</sub> | `:8080` | UI and API |
| `PAINDASH_INTERNAL_LISTEN`<br><sub>not set by the chart (port 9090)</sub> | `:9090` | `/metrics`, `/healthz` and `/readyz`, without authentication: never route it |
| `PAINDASH_LOG_LEVEL`<br><sub>`extraEnv`</sub> | | `debug` for verbose logs |
| `PAINDASH_DEMO`<br><sub>`demo.enabled`</sub> | `false` | simulated clusters, scanner and vulnerability database (`CVE-2099-*`); still needs PostgreSQL |

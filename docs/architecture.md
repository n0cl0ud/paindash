# How paindash works

![paindash architecture](architecture.svg)

paindash is one Go binary (the React UI is embedded in it) running as a single pod, with
PostgreSQL as its only state, and a second pod of the same binary for its scanners. Background loops turn what runs into an inventory, scan each new image
digest once, rematch stored SBOMs when the vulnerability database changes, and push what changed to
the browsers. This page describes each part. For what the UI shows, see the [user guide](guide.md); to install, see
[Deploying paindash](../deploy/README.md).

**Contents:** [Overview](#overview) · [Inventory](#inventory-and-workload-attribution) ·
[Exposure](#exposure-derivation) · [Scanning](#scanning) ·
[A new image](#sequence-a-new-image-is-deployed) ·
[A database update](#sequence-the-vulnerability-database-updates) ·
[Enrichment](#enrichment-cisa-kev-and-first-epss) · [Data model](#data-model) ·
[Read model](#read-model-and-caching) · [Live feed](#live-feed) · [History](#history) ·
[Security model](#security-model) · [Limits](#limits) · [Debugging](#debugging-commands)

## Overview

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2FF", "primaryBorderColor": "#6366F1", "primaryTextColor": "#1E1B4B", "secondaryColor": "#ECFEFF", "secondaryBorderColor": "#06B6D4", "tertiaryColor": "#F8FAFC", "tertiaryBorderColor": "#94A3B8", "lineColor": "#06B6D4", "edgeLabelBackground": "#FFFFFF", "clusterBkg": "#F5F3FF", "clusterBorder": "#A78BFA", "titleColor": "#7C3AED", "actorBkg": "#EEF2FF", "actorBorder": "#6366F1", "actorTextColor": "#1E1B4B", "actorLineColor": "#A5B4FC", "signalColor": "#06B6D4", "signalTextColor": "#64748B", "labelBoxBkgColor": "#EEF2FF", "labelBoxBorderColor": "#6366F1", "labelTextColor": "#1E1B4B", "loopTextColor": "#64748B", "noteBkgColor": "#FEF3C7", "noteBorderColor": "#F59E0B", "noteTextColor": "#451A03", "activationBkgColor": "#E0E7FF", "activationBorderColor": "#6366F1", "sequenceNumberColor": "#FFFFFF", "attributeBackgroundColorOdd": "#FFFFFF", "attributeBackgroundColorEven": "#F8FAFC"}}}%%
flowchart LR
    subgraph clusters ["Your clusters"]
        KSM["kube-state-metrics"]
    end
    PROM["Prometheus-compatible API<br/>Prometheus, Thanos, Mimir..."]
    KSM -->|"scraped"| PROM

    subgraph scanner ["its scanner, one pod"]
        SYFT["syft<br/>SBOM of a digest"]
        GRYPE["grype<br/>match an SBOM"]
    end

    subgraph pod ["paindash, one pod"]
        SYNC["Inventory sync<br/>every 30 s"]
        QUEUE["Scan queue<br/>priority env first"]
        ENRICH["Enrichment<br/>CISA KEV, FIRST EPSS"]
        READ["Read model<br/>views per env and scope"]
        API["JSON API and SSE stream<br/>port 8080"]
        MET["Prometheus metrics<br/>port 9090"]
    end

    PG[("PostgreSQL")]
    REG["Container registries"]
    VDB["grype vulnerability DB<br/>checked hourly"]
    FEEDS["CISA KEV catalog<br/>FIRST EPSS API"]
    UI["Browser<br/>signed in"]
    SCRAPER["Your Prometheus"]

    PROM -->|"instant queries"| SYNC
    SYNC -->|"containers, new digests, events"| PG
    PG -->|"pending images"| QUEUE
    QUEUE --> SYFT
    REG -->|"pull by digest"| SYFT
    SYFT -->|"gzipped SBOM"| PG
    SYFT --> GRYPE
    VDB --> GRYPE
    PG -->|"stored SBOMs, on a DB update"| GRYPE
    GRYPE -->|"findings"| PG
    FEEDS --> ENRICH
    ENRICH -->|"KEV flags, EPSS scores"| PG
    PG -->|"dataset"| READ
    READ --> API
    READ --> MET
    API -->|"JSON, live events, invalidations"| UI
    MET -->|"scrape"| SCRAPER

    classDef src fill:#ECFEFF,stroke:#06B6D4,stroke-width:1.5px,color:#083344
    classDef core fill:#EEF2FF,stroke:#6366F1,stroke-width:1.5px,color:#1E1B4B
    classDef store fill:#F0FDF4,stroke:#22C55E,stroke-width:1.5px,color:#052E16
    classDef ext fill:#FFFBEB,stroke:#F59E0B,stroke-width:1.5px,color:#451A03
    classDef out fill:#FDF2F8,stroke:#EC4899,stroke-width:1.5px,color:#500724
    class KSM,PROM src
    class SYNC,QUEUE,SYFT,GRYPE,ENRICH,READ,API,MET core
    class PG store
    class REG,VDB,FEEDS ext
    class UI,SCRAPER out
```

| Package | Role |
|---|---|
| `cmd/paindash` | Entry point: the server, `paindash snapshot` (print the inventory), `paindash scan <ref>` (scan one image) and `paindash scanner` (syft and grype for another paindash) |
| `internal/inventory` | Reads the kube-state-metrics series, attributes containers to workloads, derives exposure |
| `internal/pipeline` | Background loops: inventory sync, scan workers, rematch, retries, enrichment, initial scan progress; turns changes into events |
| `internal/scan` | Runs syft and grype, parses their output, prunes misidentified binaries, reads provenance labels, prepares registry credentials |
| `internal/enrich` | CISA KEV and FIRST EPSS clients |
| `internal/store` | PostgreSQL: migrations, writes, the read dataset, events, history, exceptions |
| `internal/view` | Read models: scope, findings, summary, workloads, promotion hints, image origin |
| `internal/fix` | Fix tasks and prompts: which findings, where to fix each image, one task per pull request, the Markdown for the agent |
| `internal/api` | HTTP API, SSE stream, Prometheus metrics, history recording, exceptions and OpenVEX |
| `internal/live` | Fan-out of events and invalidations to connected browsers |
| `internal/auth` | Who is calling: Pomerium assertions, or paindash's own sessions (OpenID Connect, local accounts) |
| `internal/limit` | Shares places at once among users or addresses: streams, searches, lookups of tokens |
| `internal/demo` | Simulated clusters, scanner and history for the demo |
| `web` | React + TypeScript UI, embedded in the binary |

### Cadences

| What | Default | Setting |
|---|---|---|
| Inventory sync | 30 s | `PAINDASH_SYNC_INTERVAL` |
| Vulnerability DB check, rematch on change | 1 h | `PAINDASH_REMATCH_INTERVAL` |
| Retry of a failed scan attempt | 2 min × attempts, 3 attempts | |
| Retry of failed images, fresh budget | every 6 h, and at startup | |
| CISA KEV catalog | 1 h | `PAINDASH_KEV_INTERVAL` |
| EPSS scores of every CVE | 24 h | |
| Initial scan progress events | 1 min | `PAINDASH_PROGRESS_INTERVAL` |
| Metrics snapshot, history check and history facts | 30 s | |
| History point | on change, at least 5 min apart; at least daily | |
| History facts | on change; an environment with pending scans is held up to 12 × 5 min | |
| Live invalidation flush | 1 s | |
| SSE heartbeat | 15 s | |
| Cluster missing from a snapshot | kept 15 min | |
| Pruning of retired images and old events | hourly check, `720h` retention | `PAINDASH_RETENTION` |
| Scanner timeouts | SBOM 15 min, match 10 min, DB update 10 min | |

## Inventory and workload attribution

Every sync runs instant queries (`/api/v1/query`) against the Prometheus-compatible API:

| Series | Used for |
|---|---|
| `kube_pod_container_info`, `kube_pod_init_container_info` | containers, image as deployed (`image_spec`), digest pulled (`image_id`) |
| `kube_pod_owner`, `kube_replicaset_owner`, `kube_job_owner` | workload attribution |
| `kube_cronjob_info` | CronJobs that exist, between their runs |
| `kube_service_status_load_balancer_ingress`, `kube_ingress_info`, `kube_ingress_path`, `kube_service_spec_type`, `kube_service_spec_external_ip`, `kube_node_status_addresses`, `kube_service_info`, `openshift_route_{info,status}`, `kube_traefik_*`, `kube_gatewayapi_*`, `paindash_route_*`, `kube_endpointslice_endpoints`, `kube_endpoint_address`, `kube_pod_info` | exposure |

- **Environments and clusters** come from two series labels (`PAINDASH_ENV_LABEL`, default `env`;
  `PAINDASH_CLUSTER_LABEL`, default `cluster`). Queries carry `{env=~"prod|test|dev"}` built from
  `PAINDASH_ENVS`, unless `PAINDASH_DEFAULT_ENV` is set: then nothing is filtered and series without
  the env label get the default. Series without a cluster label get `PAINDASH_DEFAULT_CLUSTER`
  (`default`).
- **Authentication.** Basic auth from the URL, a bearer token read from
  `PAINDASH_PROMETHEUS_BEARER_TOKEN_FILE` at each query (rotated tokens are picked up), headers from
  `PAINDASH_PROMETHEUS_HEADERS` (`X-Scope-OrgID`...), and the CAs of `PAINDASH_PROMETHEUS_CA_FILE`
  on top of the system ones. A non-JSON error (an authenticating proxy's 401 or 403) is reported
  with the start of its body.
- **Thanos.** Queries send `dedup=true` and `partial_response=false`: if a store is down, the sync
  fails and is retried, instead of concluding that a cluster stopped running. Prometheus ignores
  both parameters.
- **Digest.** From `image_id` (`repo@sha256:…`, with any `docker-pullable://` prefix removed). A
  bare `sha256:…` is an image config ID on some runtimes, not a manifest digest: the digest is then
  taken from `image_spec` if it has one. Containers without an ID (not started yet) are skipped.
- **Checks.** Only a reference that follows the OCI grammar, with a whole sha256 digest, enters the
  inventory, and only from `PAINDASH_REGISTRY_ALLOW` when it is set: whoever can write series decides
  which hosts syft connects to. What is left out is counted by reason
  (`paindash_inventory_skipped_containers`).
- **Workload.** Pod → ReplicaSet → Deployment and Pod → Job → CronJob, from the owner series,
  preferring the controller owner. Other owners (StatefulSet, DaemonSet...) are used as is; a pod
  without owner is its own workload (kind `Pod`).
- **Missing owner series.** A ReplicaSet or Job deleted before its pods, or not scraped yet, has no
  owner series. Its controller-made name then gives the workload: `<deployment>-<pod-template-hash>`
  (6 to 10 characters of the Kubernetes "safe" alphabet) is attributed to that Deployment, and
  `<cronjob>-<8+ digits>` to that CronJob. A ReplicaSet or Job that does have a series, without
  owner, stays one.
- **Deduplication.** Replicas running the same digest are one container
  (cluster, namespace, kind, name, container, digest), with the pods behind it kept for exposure.

The sync then diffs the snapshot with the stored `containers`:

- **Added** rows create the image (status `pending`) if the digest is new, the container and a
  `deployments` row (append-only history of what each workload container ran).
- **Removed** rows are deleted. Images no longer run by any container get `retired_at`; they come
  back to life if the digest runs again.
- **Exposure changes** update the rows in place.
- **A CronJob between two runs** keeps the last image of each of its containers (`keepCronJobs`): its
  pods live as long as a job runs, and a few finished jobs are kept. The rows go when its
  `kube_cronjob_info` series does (CronJob deleted), when it runs a newer image, or when its pods no
  longer have that container. Without that series, CronJobs come and go with their pods.
- **A cluster absent from the snapshot** keeps its rows for 15 minutes (scrape gap, store restart)
  before they count as removed.
- **The very first sync** is quiet: one "Initial inventory: N workloads, M images to scan" event per
  environment instead of one per deployment, images flagged `quiet` (no per-image scan events), a
  progress event per environment every minute, and "Initial scan complete" at the end.
- Afterwards, one **`deployed`** event per changed workload, comparing the new image with the
  previous one of the same workload container when both are scanned, and one **`removed`** event
  per workload gone (Jobs and CronJobs excepted: they can come and go with each run, and a run of an
  image they already ran is not news).
- New digests **wake the scan workers**; the affected environments are invalidated.

Each sync also announces exceptions that just expired, and an hourly prune deletes images retired
for longer than `PAINDASH_RETENTION` (with their SBOM and findings), events older than it, and
repeated deployment rows.

## Exposure derivation

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2FF", "primaryBorderColor": "#6366F1", "primaryTextColor": "#1E1B4B", "secondaryColor": "#ECFEFF", "secondaryBorderColor": "#06B6D4", "tertiaryColor": "#F8FAFC", "tertiaryBorderColor": "#94A3B8", "lineColor": "#06B6D4", "edgeLabelBackground": "#FFFFFF", "clusterBkg": "#F5F3FF", "clusterBorder": "#A78BFA", "titleColor": "#7C3AED", "actorBkg": "#EEF2FF", "actorBorder": "#6366F1", "actorTextColor": "#1E1B4B", "actorLineColor": "#A5B4FC", "signalColor": "#06B6D4", "signalTextColor": "#64748B", "labelBoxBkgColor": "#EEF2FF", "labelBoxBorderColor": "#6366F1", "labelTextColor": "#1E1B4B", "loopTextColor": "#64748B", "noteBkgColor": "#FEF3C7", "noteBorderColor": "#F59E0B", "noteTextColor": "#451A03", "activationBkgColor": "#E0E7FF", "activationBorderColor": "#6366F1", "sequenceNumberColor": "#FFFFFF", "attributeBackgroundColorOdd": "#FFFFFF", "attributeBackgroundColorEven": "#F8FAFC"}}}%%
flowchart LR
    EP["Traefik entrypoint<br/>public, -internal, -int, other"] --> IR["IngressRoute, TCP or UDP<br/>widest of its entrypoints"]
    IR -->|"Services of each rule"| SVC["Service level<br/>widest wins"]
    ING["Ingress class<br/>PAINDASH_INGRESS_CLASSES"] -->|"backend Service of each path"| SVC
    LB["LoadBalancer address or external IP<br/>PAINDASH_LOAD_BALANCERS"] --> SVC
    NP["Addresses of the nodes<br/>PAINDASH_NODE_PORTS"] -->|"NodePort Services"| SVC
    GW["Gateway: its addresses, else its class<br/>PAINDASH_GATEWAY_CLASSES"] --> RT["Gateway API route<br/>widest of its Gateways"]
    RT -->|"backend Services of each rule"| SVC
    OE["Any other entry: its addresses, else its class<br/>PAINDASH_INGRESS_CLASSES"] --> OR["Route of any kind<br/>paindash_route_* series"]
    OR -->|"to another route"| OR
    OR -->|"to a Service"| SVC
    SVC -->|"EndpointSlices, or Endpoints"| POD["Pods, by name<br/>or by IP"]
    POD -->|"widest over the pods"| CT["Workload container"]
```

| Source | Rule |
|---|---|
| Traefik entrypoint | `internet` if in `PAINDASH_PUBLIC_ENTRYPOINTS` (default `web`, `websecure`); `internal` if it ends in `-internal` or `-int`; anything else is `internet`, logged once as "unclassified Traefik entrypoint" |
| IngressRoute | the widest level of its entrypoints, given to the Services of each rule (`service_namespace` when set, else the namespace of the route), those behind a `TraefikService` included. Without entrypoints, Traefik puts it on its default ones: `internet`, logged once |
| Ingress | its class mapped by `PAINDASH_INGRESS_CLASSES` (`class=internet` or `class=internal`); an unlisted class, or none, is `internal` if it is named `internal`, `int` or `private`, alone or after a dash, `internet` otherwise (logged once when the name has one of these words elsewhere); given to the Service of each path (resource backends skipped) |
| Gateway API route (HTTP, gRPC, TLS, TCP, UDP) | the widest level of its Gateways, a `ListenerSet` standing for its Gateway; given to the Services of its backends, and to those that get a copy of the requests (`requestMirror`), in their namespace. A Gateway whose class is `internet` in `PAINDASH_GATEWAY_CLASSES` is so; the others have the widest level of their addresses, classified like the ones of LoadBalancer Services. None, or a private IP that is the one of a Service, a pod or a node, leaves the class to decide: `internal` when listed or named so, as for an Ingress, else `internet`, logged once. A route whose Gateway is not known is `internet`; one attached to a Service (a mesh) is skipped |
| OpenShift Route | the widest of its routers (`openshift_route_status`), each classified by its name as the class of an Ingress; given to the Service of `openshift_route_info` |
| Any other route | `paindash_route_entry_info` says that it is reached from outside; `paindash_route_address_info` gives its addresses, which decide like those of a Gateway; else its class does, in `PAINDASH_INGRESS_CLASSES`: the name of its gateway (`namespace/name`) for Istio, where `mesh` is no entry, or its kind when it has none. `paindash_route_to_*_info` leads to Services, or to other routes, which get the level in turn (included `HTTPProxy`, delegate `VirtualService`, `TraefikService`, `Backend` of Envoy Gateway). A `TargetGroupBinding` that says what it was made for (`owner_*`: an Ingress, a Service, a Gateway) is skipped when that leads to the same Service, which has its exposure from it; anybody can write that label |
| NodePort Service | `PAINDASH_NODE_PORTS` when it is set (`none` skips them); else the widest level of the addresses of the nodes (`kube_node_status_addresses`), classified as below; `internet` without any, logged once. A LoadBalancer Service counts here too when it has no address, or when the setting is `internet` |
| LoadBalancer Service, external IP | its address mapped by `PAINDASH_LOAD_BALANCERS` (IP, CIDR or hostname pattern; the widest when several match); else `internal` if its IP is private (RFC 1918, `fc00::/7`) or, without an IP, if its hostname is the one of an internal AWS Classic or Application Load Balancer (`internal-….elb.amazonaws.com`); `internet` otherwise, logged once when the hostname does not tell |
| Service to pods | `kube_endpointslice_endpoints`: the pods named by `targetref_name`, in slices named after the Service (`<service>-` cut to 58 characters, then 5 random characters, as the apiserver generates them); and `kube_endpoint_address` IPs, mapped back to pods with `kube_pod_info`, where host-network pods share the node IP and are skipped. Both are read; the widest level wins |
| Workload container | the widest level over its pods (replicas can differ during a rollout); `none` without any |

All of it is one graph (`internal/inventory/routes.go`): entries have a level, which spreads along what leads to
what until nothing widens. Routes are keyed by kind, so those with the same name do not collide.
`exposure_available` is recorded at each sync: true when at least one entry of any kind exists (NodePort
Services only count when `PAINDASH_NODE_PORTS` is set, as they do not tell that the other routes are read), and
every cluster that has some also has EndpointSlice or Endpoints series (a cluster without them is logged once).
When false, the UI hides exposure instead of showing every workload as `none`.

## Scanning

### Queue

The `images` table is the queue. A worker claims the next image with
`UPDATE … FOR UPDATE SKIP LOCKED`: status `pending`, retry time reached, still running somewhere,
images running in the first environment of `PAINDASH_ENVS` first, then oldest first.
`PAINDASH_SCAN_CONCURRENCY` workers (default 2) run in parallel; idle workers wake on new digests
or every 30 s. At startup, scanning waits until a vulnerability database is available (retried every
30 s). Images marked `scanning` that no worker scans, left by a previous pod or by a scan whose
outcome could not be recorded (database down), go back to `pending` at startup and whenever the queue
is idle.

### SBOM

`syft scan registry:<repo@sha256:…> -o syft-json` pulls the image straight from the registry, no
container daemon involved.

- **Platform retry.** syft picks the variant of its own platform. When the image has none
  (`no child with platform`), the scan is retried once with the other one (`linux/arm64` from an
  amd64 pod, `linux/amd64` from an arm64 one), for clusters mixing node architectures.
- **Registry credentials.** `PAINDASH_PULL_SECRET` (a `.dockerconfigjson` path) and
  `PAINDASH_ECR_REGISTRIES` (handled by the ECR credential helper with the pod's IAM role) are
  merged into a Docker config that syft uses. Credentials are never logged.
- **Go symbols.** syft also reads the functions that each Go binary links, from the table that the Go
  runtime keeps in every binary (`SYFT_GOLANG_CAPTURE_SYMBOLS=all`: grype does the same when it scans
  an image itself).
- **Storage.** The syft JSON is stored **gzipped** in `images.sbom`, so the image never needs to be
  pulled again: 10 to 250 KB for an image without Go binaries, 0.3 to 1.2 MB with them, mostly the
  function names.
- **SBOM version.** When a release needs something that the stored SBOMs lack, `scan.SBOMVersion`
  changes. The running images that `scan.Outdated` picks (for version 2, the ones with Go binaries)
  are then scanned again, once, whenever no image waits for its first scan. It is quiet: they stay
  `scanned`, and keep their results if the scan fails (tried again after 6 hours, or after the next
  rematch). One event per environment tells what changed at the end.
- **Provenance.** The OCI labels `org.opencontainers.image.source` and
  `org.opencontainers.image.revision` recorded in the SBOM are stored on the image (bounded to 300
  characters: they come from the image). They decide where fix prompts send a fix. Images scanned
  before this existed are backfilled from their stored SBOM at startup.
- **Packages.** What the SBOM lists goes to the `packages` table, for the search of a package, less the
  misidentified binaries that the matching leaves out too. An image declares what it wants: 50,000
  packages at most, 100 versions of a name, 5 paths for each, 512 bytes for each text, 16 MB in all; past
  that, `images.packages_partial`. `images.packages_version` tells the images that are listed; at startup,
  then every hour, the others are, from their stored SBOM. One that is being rematched waits for the next
  hour.

### Matching

`grype sbom:<file> -o json`, with `GRYPE_DB_AUTO_UPDATE=false`: the database only changes through
`grype db update`, so every image of a rematch run is matched against the same build.

- **Pruning.** Before matching, packages that syft's binary classifier guessed for a file already
  identified from build information (Go module binary, Rust cargo-auditable) are dropped. The
  classifier pattern-matches version strings and can pick the wrong one (for example, the Go
  toolchain version of a traefik v3 binary, read as traefik 1.x). Pruning happens at match time,
  so stored SBOMs benefit at the next rematch.
- **IDs.** A match reported under an advisory such as `GHSA-…` uses its CVE alias when there is one,
  so that KEV and EPSS (keyed by CVE) apply and the same flaw is not counted twice.
- **Severity, per match.** The distribution's rating for its own packages, else the score of the CVE's
  assigner, else what grype reports (`severityOf`). Debian does not rate everything, and Alpine or
  Wolfi nothing: grype then copies the NVD record, recognized by its named sources. Stored on the
  finding: what one image says of a CVE never changes another's numbers.
- **CVSS, per vulnerability.** The best-placed scorer wins (`bestScore`): assigner, NVD, advisory
  database, enrichment. In the NVD records, any source that is neither the NVD nor a known enrichment
  provider is the assigner: checked against the grype database, which names it, for the 204,317 CVEs
  that have one. Images can know a CVE by different records, so among the ones matched against the
  same database build, the better-placed score stays.
- **Fix, per match.** Fixed versions are kept only when grype's fix state is `fixed`, with the version
  grype suggests for the installed one (it compares by the rules of the ecosystem). `not-fixed` and
  `wont-fix` are told apart.
- **Upstream builds.** A package built by its project (`internal/scan/upstream.go`: a name, and a part
  of the maintainer, vendor or version) gets a synthetic twin in the SBOM given to grype: the version
  of the project, its CPEs, no distribution. What the twin matches is reported on the package itself,
  and replaces what the distribution says of the same vulnerability. Twins are never stored.
  `PAINDASH_UPSTREAM_PACKAGES` is part of the matching rules: changing it rematches every image.
- **Go functions.** For a Go binary, grype drops the vulnerabilities whose advisory names functions that
  are not in the SBOM, and lists the ones that are: `findings.symbols`, public APIs first. Without names
  in the advisory, or without any function of the module in the binary, it falls back to the module
  version. The read model only loads the first 6 and their number.
- **Not linked.** What grype drops that way is kept, apart. Each Go module that has functions gets a
  twin without them in the SBOM given to grype (`addUnlinked`, never stored), with the relationships of
  the module: what grype finds for the twin alone is what the functions made it drop, not what it
  ignores because the package of the distribution that owns the binary fixed it. These matches are
  saved with `findings.linked = false` and, as `symbols`, the functions that the advisory names, read
  from the vulnerability DB with `grype db search` and kept in memory for the images that follow, until
  the next DB. A match whose advisory names none is dropped, as before; when the DB cannot be searched
  within a minute, the matches are kept without their functions, a warning says so once for that DB,
  and the OpenVEX export leaves them out. Nothing counts them: the store
  queries behind events and deltas read linked rows only (`TestQueriesTellLinked`), the dataset keeps
  the others in `NotLinked`, and only `view.NotLinked` (the findings list with `include=not-linked`)
  and the OpenVEX export asked with them read them. On two images with large Go binaries (Prometheus
  2.45.0, Grafana 10.0.0), it adds 0.5 to 0.6 s to a match of 0.8 and 1.4 s, 0.2 s once the functions
  of the advisories are in memory, and rows to `findings` (one per vulnerability and package of an
  image): 70 to 121, 58 to 450.
- **End of life.** grype says when the distribution of the image is past its end of life, from the dates
  of its database. It looks them up by the exact release: an image that reports a minor version
  (Debian 11.7, from `/etc/debian_version`) finds none when the database dates major versions only.
  paindash gives grype the major version for those (Debian, AlmaLinux, Oracle Linux): their
  vulnerabilities are matched by major version anyway.
- **Source.** Each finding records how its package was identified, from the syft cataloger: OS
  package database, build info, language manifest, or heuristic (binary classifier).
- **Saving.** In one transaction: vulnerabilities upserted (EPSS and KEV kept), the image's findings
  replaced (each one keeps its `first_seen`), the image marked `scanned`, and the change computed
  (vulnerabilities added and removed), from which the events are built.

### Rematch

Every `PAINDASH_REMATCH_INTERVAL` (1 h), `grype db update` then `grype db status` give the build
time of the database. Every running, scanned image with a stored SBOM that was last matched against
another build (`images.db_built_at`) is matched again, with the scan concurrency. That is all of them
after an update. At the following checks, it is only the ones whose rematch failed or was
interrupted, and the ones that were not running: retired images are not rematched, and if their
digest runs again, their stored findings apply at once and are refreshed within the hour. An image is
either scanned or rematched, never both at once.

When the matching rules of this release (`RulesVersion` in `internal/scan`) differ from the ones that
produced the stored findings, the build of every image is forgotten at startup: they are all rematched
with the new rules ("Matching rules updated"), and the ones that fail are retried the same way.

### Failures and retries

A failed attempt (scan, match, or saving the results) records the error and schedules a retry after
`attempts × 2 min`. After 3 attempts the image is `failed`, with a `scan_failed` event (not during
the initial scan). At startup and every 6 hours, failed images that still run go back to `pending`
with a fresh budget, so that fixed causes (credentials, network policies) heal on their own. Errors
keep the end of the scanner's stderr, without the credentials a registry client can print
(`scan.Redact`): URL query strings (blob redirects are pre-signed) and passwords, bearer and basic
tokens, values named as secrets.

### Vulnerability database and scanners

- `PAINDASH_GRYPE_DB_URL` points grype at a mirror of its database listing (it sets
  `GRYPE_DB_UPDATE_URL`), for air-gapped clusters. The database (about 4 GB) lives in
  `GRYPE_DB_CACHE_DIR`, on a persistent volume in the provided manifests.
- syft and grype run with a **reduced environment** (`scannerEnv`): what they need to run and to
  reach registries, never the database URL or the credentials of paindash. They parse whatever the
  images contain. The AWS variables of the pod are for the ECR credential helper, which paindash runs
  itself (`ecrLogin`): syft gets the login of one registry. All of this is what a scanner inherits, not what it can reach: it
  runs as the same user, in the same container, unless the scanners have [a pod of their
  own](#scanners-in-a-pod-of-their-own).
- syft reaches the registries through **a proxy of its own** (`scan/egress.go`), on the loopback, made for
  one pull and closed with it. It checks each address when it connects, after the DNS: public, or
  private and expected ([the rules](../deploy/README.md#registries-on-a-private-network)), never the
  loopback, the link or the instance metadata. The name of the registry keeps its first addresses during the pull. TLS is
  between syft and the registry, and a proxy of the settings comes after this one. The body of an HTTP
  error is left out of the error of a scan ([why](decisions.md#34-syft-goes-out-through-a-proxy-of-paindash)).
- syft and grype are **built from source** in the Dockerfile, pinned to releases at least two weeks
  old, compiled with the project's Go toolchain and with dependency overrides (see
  [tools/README.md](../tools/README.md)). They are run as CLIs rather than imported as libraries:
  their JSON outputs are stable, their Go APIs move fast.

### Scanners in a pod of their own

With `PAINDASH_SCANNER_URL`, which the chart sets, syft and grype run in another process,
`paindash scanner`: the same image, started with that argument, in a second pod. The scan queue and the
rematch are unchanged: they call a `scan.Scanner`, which is then `scan.Remote` instead of `scan.CLI`.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2FF", "primaryBorderColor": "#6366F1", "primaryTextColor": "#1E1B4B", "secondaryColor": "#ECFEFF", "secondaryBorderColor": "#06B6D4", "tertiaryColor": "#F8FAFC", "tertiaryBorderColor": "#94A3B8", "lineColor": "#06B6D4", "edgeLabelBackground": "#FFFFFF", "clusterBkg": "#F5F3FF", "clusterBorder": "#A78BFA", "titleColor": "#7C3AED", "actorBkg": "#EEF2FF", "actorBorder": "#6366F1", "actorTextColor": "#1E1B4B", "actorLineColor": "#A5B4FC", "signalColor": "#06B6D4", "signalTextColor": "#64748B", "labelBoxBkgColor": "#EEF2FF", "labelBoxBorderColor": "#6366F1", "labelTextColor": "#1E1B4B", "loopTextColor": "#64748B", "noteBkgColor": "#FEF3C7", "noteBorderColor": "#F59E0B", "noteTextColor": "#451A03", "activationBkgColor": "#E0E7FF", "activationBorderColor": "#6366F1", "sequenceNumberColor": "#FFFFFF", "attributeBackgroundColorOdd": "#FFFFFF", "attributeBackgroundColorEven": "#F8FAFC"}}}%%
flowchart LR
    subgraph pd ["paindash pod"]
        WORKER["Scan queue and rematch<br/>scan.Remote"]
    end
    subgraph sc ["scanner pod: paindash scanner"]
        HANDLER["scan.Server<br/>port 8443, TLS 1.3"]
        SYFT["syft"]
        GRYPE["grype"]
        VDB[("grype DB<br/>on its volume")]
    end
    PG[("PostgreSQL")]
    REG["Container registries"]

    WORKER -->|"POST /sbom: a reference by digest"| HANDLER
    WORKER -->|"POST /match: an SBOM"| HANDLER
    WORKER -->|"POST /db: update the DB"| HANDLER
    HANDLER --> SYFT
    HANDLER --> GRYPE
    REG -->|"pull by digest"| SYFT
    VDB --> GRYPE
    WORKER -->|"SBOMs, findings"| PG
```

- **Three calls**, over TLS 1.3: the SBOM of a reference, the matches of an SBOM (parsed by the scanner,
  answered as JSON), and the update of the vulnerability database. A reference is 4 KiB at most, an SBOM
  and an answer 256 MB.
- **Each knows the other by the token** that both read from `PAINDASH_SCANNER_TOKEN_FILE`, and that never
  crosses (`scan/link.go`). Both derive from it, with HKDF-SHA-256, the Ed25519 key and the certificate
  that the scanner serves with, and what paindash says once the handshake is done. paindash trusts that
  certificate and no other: neither the authorities of the system, nor the name in the URL. The token is
  read again at each call, on both sides: a Secret that changes restarts nothing
  ([why](decisions.md#31-between-paindash-and-its-scanner-tls-with-the-key-of-their-token)).
- **The scanner checks what it pulls:** a reference with its digest, of a registry of
  `PAINDASH_REGISTRY_ALLOW` when there is such a list, and never of an address local to its pod, whoever
  asks. Its credentials are the ones of the registries: the pull secret, and its own ServiceAccount for
  ECR.
- **paindash checks what comes back:** the scanner is the side that parses what anyone can publish. No
  redirection is followed, no proxy is used, and an answer keeps what a scan can say: a severity of the
  scale, scores and links that are ones, valid identifiers, never a KEV flag nor an EPSS score.
- **The same matching rules** on both sides (`scan.Rules`: the version of the rules and the packages of
  `PAINDASH_UPSTREAM_PACKAGES`), sent with each call: a scanner with other ones answers nothing.
- **In the chart:** a second Deployment with its Service, its ServiceAccount, the volume of the grype DB
  and a NetworkPolicy that lets only paindash in ([Scanners in a pod of their
  own](../deploy/README.md#scanners-in-a-pod-of-their-own)).
- **A scanner that could not be asked** says nothing of the image (`scan.ErrUnavailable`): not
  reached, starting without its vulnerability DB yet (it loads it by itself, and answers a 503 of its
  own until then), another token, another version of the link or other rules. The image
  goes back in the queue without a counted attempt, the scans wait 30 seconds, and
  `paindash_scans_on_hold` is 1. One that goes away once asked is a failed scan, counted: the image
  may be what stopped it.

## Sequence: a new image is deployed

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2FF", "primaryBorderColor": "#6366F1", "primaryTextColor": "#1E1B4B", "secondaryColor": "#ECFEFF", "secondaryBorderColor": "#06B6D4", "tertiaryColor": "#F8FAFC", "tertiaryBorderColor": "#94A3B8", "lineColor": "#06B6D4", "edgeLabelBackground": "#FFFFFF", "clusterBkg": "#F5F3FF", "clusterBorder": "#A78BFA", "titleColor": "#7C3AED", "actorBkg": "#EEF2FF", "actorBorder": "#6366F1", "actorTextColor": "#1E1B4B", "actorLineColor": "#A5B4FC", "signalColor": "#06B6D4", "signalTextColor": "#64748B", "labelBoxBkgColor": "#EEF2FF", "labelBoxBorderColor": "#6366F1", "labelTextColor": "#1E1B4B", "loopTextColor": "#64748B", "noteBkgColor": "#FEF3C7", "noteBorderColor": "#F59E0B", "noteTextColor": "#451A03", "activationBkgColor": "#E0E7FF", "activationBorderColor": "#6366F1", "sequenceNumberColor": "#FFFFFF", "attributeBackgroundColorOdd": "#FFFFFF", "attributeBackgroundColorEven": "#F8FAFC"}}}%%
sequenceDiagram
    autonumber
    participant K as kube-state-metrics
    participant P as Prometheus API
    participant S as Inventory sync
    participant DB as PostgreSQL
    participant W as Scan worker
    participant R as Registry
    participant H as Live hub
    participant B as Browser

    K->>P: kube_pod_container_info with the pulled digest in image_id
    S->>P: instant queries, every 30 s
    P-->>S: series
    S->>S: attribute to workloads, derive exposure, diff with stored containers
    S->>DB: container and deployment rows, image row if the digest is new
    alt digest already scanned, for example promoted from test
        S->>DB: deployed event with the delta against the previous image
        S->>H: publish the event, invalidate the env
    else new digest
        S->>DB: deployed event marked scanning
        S->>H: publish the event, invalidate the env
        S->>W: wake
        W->>DB: claim the image, priority env first
        W->>R: syft pulls the image by digest
        R-->>W: manifest and layers
        W->>W: SBOM, OCI labels, pruning, grype match
        W->>DB: gzipped SBOM, provenance, findings, image scanned
        W->>W: KEV flags from the cached catalog, new CVEs queued for EPSS
        W->>DB: scan_completed event per workload, delta against the previous image
        W->>H: publish the event, invalidate every env
    end
    H-->>B: SSE live event at once
    H-->>B: SSE invalidate, coalesced, within 1 s
    B->>B: refetch summary, findings and workloads
```

The previous image of the workload stops being counted at the sync that no longer sees it. The
"Deployed" event can then show `−N` vulnerabilities, and an open finding drawer "no longer
detected".

## Sequence: the vulnerability database updates

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2FF", "primaryBorderColor": "#6366F1", "primaryTextColor": "#1E1B4B", "secondaryColor": "#ECFEFF", "secondaryBorderColor": "#06B6D4", "tertiaryColor": "#F8FAFC", "tertiaryBorderColor": "#94A3B8", "lineColor": "#06B6D4", "edgeLabelBackground": "#FFFFFF", "clusterBkg": "#F5F3FF", "clusterBorder": "#A78BFA", "titleColor": "#7C3AED", "actorBkg": "#EEF2FF", "actorBorder": "#6366F1", "actorTextColor": "#1E1B4B", "actorLineColor": "#A5B4FC", "signalColor": "#06B6D4", "signalTextColor": "#64748B", "labelBoxBkgColor": "#EEF2FF", "labelBoxBorderColor": "#6366F1", "labelTextColor": "#1E1B4B", "loopTextColor": "#64748B", "noteBkgColor": "#FEF3C7", "noteBorderColor": "#F59E0B", "noteTextColor": "#451A03", "activationBkgColor": "#E0E7FF", "activationBorderColor": "#6366F1", "sequenceNumberColor": "#FFFFFF", "attributeBackgroundColorOdd": "#FFFFFF", "attributeBackgroundColorEven": "#F8FAFC"}}}%%
sequenceDiagram
    autonumber
    participant W as Rematch loop
    participant G as grype
    participant DB as PostgreSQL
    participant E as Enrichment
    participant H as Live hub
    participant M as Metrics collector
    participant B as Browser

    loop every PAINDASH_REMATCH_INTERVAL, 1 h by default
        W->>G: grype db update, then grype db status
        G-->>W: build time of the database
        W->>DB: vulndb_checked_at
        opt build time changed
            W->>DB: vulndb_built_at
            W->>DB: load the SBOM of every running scanned image
            W->>G: match each SBOM against the same build
            G-->>W: matches
            W->>DB: replace findings, diff per image
            W->>E: KEV flags of the new CVEs, queued for EPSS
            W->>DB: per env, vulns_new or vulns_fixed event
            W->>DB: kev_added events, db_updated event for every env
            W->>H: publish the events, invalidate
            H-->>B: SSE live events, then invalidate
        end
        opt 6 h since the last retry
            W->>DB: failed images back to pending
        end
    end
    loop every 30 s
        M->>M: summary of each env from the read model
        M->>DB: history point when the numbers moved and scans settled
        M->>DB: history facts that changed, once scans settled
    end
```

Per environment, the `vulns_new` event says how many vulnerabilities were added on how many
workloads, with their severities ("New CVEs published: 3 vulnerabilities on 5 workloads (1
critical, 2 high)"); `vulns_fixed` says how many no longer apply. The UI refetches `/api/meta` on
`db_updated`, which updates the CVE DB badge.

## Enrichment: CISA KEV and FIRST EPSS

- **KEV.** The catalog is downloaded every `PAINDASH_KEV_INTERVAL` (1 h), again after 10 minutes when
  that fails, and kept in memory. Known vulnerabilities newly listed are flagged, with a `kev_added`
  event per environment running them (not on the first load, which flags everything at once), and new
  ones are flagged as they are found. A vulnerability that CISA took off the catalog loses its flag.
- **A broken catalog changes nothing.** One without the number of entries it announces is refused. One
  that lost more than 5% of its entries since the last time still adds flags, but takes none away.
- **EPSS.** The CVEs without a score wait in a queue, emptied every minute by requests of 100. Every
  stored CVE joins it every 24 hours. After a failure the wait doubles, up to an hour, or follows the
  server's `Retry-After`; the batches already stored are not asked again.
- **Answers** are limited to 32 MB. `PAINDASH_ENRICH=off` disables both feeds.

## Data model

The schema is created and migrated by paindash at startup, from `internal/store/migrations/*.sql`,
each migration in a transaction under an advisory lock and recorded in `schema_migrations`. There
are no down migrations.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2FF", "primaryBorderColor": "#6366F1", "primaryTextColor": "#1E1B4B", "secondaryColor": "#ECFEFF", "secondaryBorderColor": "#06B6D4", "tertiaryColor": "#F8FAFC", "tertiaryBorderColor": "#94A3B8", "lineColor": "#06B6D4", "edgeLabelBackground": "#FFFFFF", "clusterBkg": "#F5F3FF", "clusterBorder": "#A78BFA", "titleColor": "#7C3AED", "actorBkg": "#EEF2FF", "actorBorder": "#6366F1", "actorTextColor": "#1E1B4B", "actorLineColor": "#A5B4FC", "signalColor": "#06B6D4", "signalTextColor": "#64748B", "labelBoxBkgColor": "#EEF2FF", "labelBoxBorderColor": "#6366F1", "labelTextColor": "#1E1B4B", "loopTextColor": "#64748B", "noteBkgColor": "#FEF3C7", "noteBorderColor": "#F59E0B", "noteTextColor": "#451A03", "activationBkgColor": "#E0E7FF", "activationBorderColor": "#6366F1", "sequenceNumberColor": "#FFFFFF", "attributeBackgroundColorOdd": "#FFFFFF", "attributeBackgroundColorEven": "#F8FAFC"}}}%%
erDiagram
    images ||--o{ containers : "runs as"
    images ||--o{ findings : "has"
    images ||--o{ packages : "contains"
    vulns ||--o{ findings : "matched as"
    images |o..o{ deployments : "digest, no FK"
    vulns |o..o{ exceptions : "vuln_id, no FK"

    images {
        text digest PK "sha256 manifest digest"
        text ref "pullable repo@sha256"
        text status "pending, scanning, scanned, failed"
        text error "last scanner error, redacted"
        int attempts
        timestamptz retry_at
        boolean quiet "found by the initial sync"
        timestamptz first_seen
        timestamptz retired_at "stopped running"
        bytea sbom "gzipped syft JSON"
        timestamptz sbom_at
        timestamptz matched_at
        timestamptz db_built_at
        text source "OCI image.source label"
        text revision "OCI image.revision label"
        integer sbom_version "scan.SBOMVersion that made it"
        text distro "debian 11.7"
        boolean distro_eol "past its end of life at the last match"
        integer packages_version "scan.PackagesVersion that listed its packages, 0: none"
        boolean packages_partial "it declares more than what is listed"
    }
    containers {
        text cluster PK
        text namespace PK
        text kind PK
        text name PK
        text container PK
        text digest PK, FK
        text env
        text image "as deployed"
        text exposure "internet, internal, none"
        timestamptz first_seen
        timestamptz last_seen
    }
    deployments {
        bigserial id PK
        text env
        text cluster
        text namespace
        text kind
        text name
        text container
        text digest
        text image
        timestamptz deployed_at
    }
    vulns {
        text id PK "CVE or advisory ID"
        text_array aliases
        text severity "fallback, see findings"
        double cvss
        text cvss_source "assigner, nvd, advisory, enrichment"
        text cvss_scorer "who, when known"
        double epss
        double epss_percentile
        boolean kev
        timestamptz kev_added
        text description
        text url
        timestamptz db_built_at "grype DB the row comes from"
        timestamptz updated_at
    }
    findings {
        text digest PK, FK
        text vuln_id PK, FK
        text purl PK
        text pkg_name
        text pkg_version
        text pkg_type
        text severity "in this package"
        text_array fixed_in
        text fix_target "lowest fix above the version"
        text fix_state "fixed, not-fixed, wont-fix, unknown"
        text url "advisory matched"
        text_array symbols "vulnerable Go functions linked, or the ones of the advisory"
        boolean linked "false: the binary has none of them"
        timestamptz first_seen
        text source "os, build-info, manifest, heuristic"
        text location "file in the image"
    }
    packages {
        text digest FK
        text name
        text version
        text type
        text_array locations "the first 5"
    }
    exceptions {
        bigserial id PK
        text vuln_id
        text pkg_name
        text namespace "empty for any"
        text workload "empty for any"
        text container "empty for any"
        text max_version "empty for any"
        text justification "OpenVEX justification"
        text statement
        text author
        timestamptz created_at
        timestamptz expires_at
        timestamptz revoked_at
        text revoked_by
        text author_subject "account, empty before 0.9.2"
        text revoked_by_subject
        boolean expiry_notified
        boolean expiring_notified "14 days before"
    }
    events {
        bigserial id PK
        timestamptz ts
        text env "star for every env"
        text cluster
        text type
        text title
        text severity
        jsonb workload
        text image
        jsonb delta "added, removed, kev"
    }
    history {
        text env PK
        timestamptz taken_at PK
        integer kev
        integer critical_fixable
        integer high_fixable_internet
        integer excepted
        jsonb changes "events explaining the move"
    }
    history_facts {
        bigserial id PK
        text env
        text cluster
        text namespace
        text kind
        text name
        text vuln_id
        text pkg_name
        text pkg_type
        text severity
        boolean kev
        boolean has_fix
        boolean suspect
        boolean covered "by an active exception"
        text exposure
        timestamptz since
        timestamptz until "null while it holds"
    }
    state {
        text key PK
        text value
        timestamptz updated_at
    }
    schema_migrations {
        text name PK
        timestamptz applied_at
    }
```

`text_array` stands for PostgreSQL `text[]` and `double` for `double precision`. Dashed lines are
matched by value, without a foreign key. Deleting an image cascades to its findings
and its packages.

| Table | Holds |
|---|---|
| `images` | one row per digest ever seen: scan status, SBOM, provenance; the scan queue |
| `containers` | what runs now; rows are deleted when they stop running |
| `deployments` | append-only: what each workload container ran, to compare a new image with the previous one |
| `vulns`, `findings` | vulnerability metadata, and matches per image digest and package (purl) |
| `packages` | what each image contains, from its SBOM, for the search of a package. Not in the dataset: it is asked for the images that the caller reads |
| `exceptions` | OpenVEX statements; never deleted (revoked and expired ones are the audit trail) |
| `events` | the live feed, per environment (`*` for every one), pruned after the retention period; the events of an exception carry its namespace and workload (`scope`), for who may read it |
| `history` | headline numbers per environment over time |
| `history_facts` | what those numbers are made of, as validity intervals, to recount any scope |
| `secrets`, `revoked_sessions` | the key of the session cookies, unless it comes from a file; the sessions signed out, until their expiry |
| `fix_claims` | who works on which fix task, and its pull request, until it expires: one row per place (workload and image) that the task was claimed for. It belongs to an account (`claimed_subject`), whatever the name it shows |
| `api_tokens` | hash, owner, role, scope and expiry of the API tokens; deleted when revoked, or a week after their expiry |
| `principals` | the groups of each user as they were last read from the identity provider, and when: what their API tokens have (`oidc`, `pomerium`) |
| `state` | `inventory_last_sync`, `vulndb_built_at`, `vulndb_checked_at`, `kev_loaded`, `initial_scan_done`, `match_rules_version`, `exposure_available`, `history_exception_markers_pruned` |

## Read model and caching

paindash is the only writer of its database. The store bumps an in-memory **version counter** after
every committed write that changes what readers see (inventory syncs that change nothing do not).

1. **Dataset.** The API loads everything the views need in one read-only, repeatable-read
   transaction: running containers with their image provenance, the findings and vulnerabilities of
   running digests, image statuses and errors, active exceptions, and the state keys. The findings
   that are not linked are loaded apart (`Dataset.NotLinked`): the views that count never see them.
2. **Reload.** The dataset is reloaded only when the store version changed, and at most every 2
   seconds: while scans write every second or so, a burst of requests (an invalidation reaching
   every browser) costs one load.
3. **Views.** For each (dataset, environment, `ns`, `wl`, `exp`) the findings, summary and
   workloads are computed once and shared by every request: a page loads the summary, two findings
   lists and the workloads of the same scope, and prefetches the other environments. The parameters
   are sorted and deduplicated first, and the 200 most recently used views are kept.
4. **Findings view.** Containers of the environment, findings grouped by (vulnerability, package
   name, package type) with versions merged (each keeps its own fixes, and each container its own
   severity), suspect detection, exceptions applied, exposure, then promotion hints from the
   unscoped dataset (filtered to earlier environments of `PAINDASH_PROMOTION`), sorted by KEV,
   severity, exposure, EPSS, then fix availability.
5. **Metrics.** A background loop computes the Prometheus metrics every 30 seconds from the same
   views (unscoped) and keeps a snapshot that scrapes read: computed at scrape time, they can
   exceed a 10 s scrape timeout on a large inventory.
6. **Access.** The loaded dataset is held by `access.Root`, which gives each caller the one of what it
   reads: the whole dataset, as it is, to who reads everything, else a copy without the containers,
   findings, image statuses and exceptions that are out of its reach, built once per access and role
   and kept while the dataset lasts (bounded to 8 times its containers and to 256 copies, all callers together). The
   views are computed on that copy, and cached with it: the numbers, the fix tasks and the promotion
   hints of a caller are those of its part by construction. Nothing but the metrics, the history
   writer and the OpenVEX export asks for the whole: the export names the images and the packages of
   the part, and takes from the whole that an image also runs where an exception does not apply.

The browser caches each query by environment and scope, refreshed by invalidations from the live
stream.

## Live feed

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2FF", "primaryBorderColor": "#6366F1", "primaryTextColor": "#1E1B4B", "secondaryColor": "#ECFEFF", "secondaryBorderColor": "#06B6D4", "tertiaryColor": "#F8FAFC", "tertiaryBorderColor": "#94A3B8", "lineColor": "#06B6D4", "edgeLabelBackground": "#FFFFFF", "clusterBkg": "#F5F3FF", "clusterBorder": "#A78BFA", "titleColor": "#7C3AED", "actorBkg": "#EEF2FF", "actorBorder": "#6366F1", "actorTextColor": "#1E1B4B", "actorLineColor": "#A5B4FC", "signalColor": "#06B6D4", "signalTextColor": "#64748B", "labelBoxBkgColor": "#EEF2FF", "labelBoxBorderColor": "#6366F1", "labelTextColor": "#1E1B4B", "loopTextColor": "#64748B", "noteBkgColor": "#FEF3C7", "noteBorderColor": "#F59E0B", "noteTextColor": "#451A03", "activationBkgColor": "#E0E7FF", "activationBorderColor": "#6366F1", "sequenceNumberColor": "#FFFFFF", "attributeBackgroundColorOdd": "#FFFFFF", "attributeBackgroundColorEven": "#F8FAFC"}}}%%
flowchart LR
    LOOPS["Sync, scan, rematch,<br/>enrichment, exceptions"] -->|"event"| STORE[("events table")]
    LOOPS -->|"event, at once"| HUB["Live hub"]
    LOOPS -->|"invalidate env"| HUB
    HUB -->|"coalesced every 1 s"| SSE["SSE stream per browser"]
    SSE -->|"live: prepend to the feed"| UI["Browser cache"]
    SSE -->|"invalidate: refetch"| UI
```

- **Events** are stored first, then published at once to the browsers subscribed to their
  environment (or to every browser for `*` events).
- **Invalidations** (`summary`, `findings`, `workloads`) are coalesced and flushed once per second,
  so a burst of writes costs one refetch. Each published event also invalidates its environment.
- Each browser has a 64-message buffer; a client too slow to drain it misses messages and catches up
  with the next invalidation. After a reconnection, the UI refetches everything.
- A user has 50 streams open at most (`maxStreams`), one for each tab; the next one is a 429, and its tab
  tries again. Without authentication, there is no such limit.
- The stream sends `retry: 3000` and a ping comment every 15 seconds, so that proxies keep it open
  (the Pomerium route needs `timeout: 0s`). On shutdown, streams are closed so that browsers
  reconnect to the new pod.
- Events are not scoped server-side: the UI hides workload events outside the scope filters and
  always shows environment-wide ones.

## History

The metrics loop (every 30 s) also feeds the `history` table, through a per-environment recorder:

- **Coalescing.** When an environment's numbers (KEV, critical with fix, high with fix on
  internet-facing workloads, excepted) differ from its last point, a new point is written at most
  every 5 minutes.
- **Settle wait.** While images are pending, numbers are still moving: the point waits for the scans
  to finish, up to 12 × 5 minutes.
- **Daily point.** A point is written at least every 24 hours, even when nothing moved.
- **Changes.** Each point stores up to 20 of the events since the previous point that can move the
  numbers: deployments, scans and database updates with a non-zero delta, removals, KEV additions,
  and exception events.
- **Per-env exception events.** An exception is announced only in the environments where it covers
  a running container (all of them, as `*`, when it covers none). `*` exception events are left out
  of the history, since they move no environment's numbers.
- `/api/history` returns every environment's points over the window, preceded by the last point
  before it and followed by the live values, so that each line ends at the tiles.

### Filtered history

The points above hold environment totals: a scope cannot be cut out of them, and precomputing
points per scope is out of reach (namespaces × components × exposures). The same loop therefore
records the facts behind the numbers in `history_facts`, and any scope is recounted at read time.

- **Facts.** One per (vulnerability, package name, package type, workload) of an environment, with
  what the counts look at: severity, KEV, a fix on any of its rows, misidentified on any of the
  workload's containers, covered by an active exception on that workload, and the widest exposure
  of the containers that carry it (`view.HistoryFacts`). Only the vulnerabilities that can count
  are kept: KEV, critical, high, or covered by an exception somewhere.
- **Validity intervals.** A fact's row is open (`until` null) while it holds. When any attribute
  changes, the row is closed and a new one opened, at the same instant; only changes are written.
  The recorder keeps the open facts in memory (loaded at startup, duplicates closed) and does
  nothing while the dataset has not changed. An environment with pending scans is held, its facts
  untouched, up to 12 × 5 minutes: otherwise a rollout would dip the numbers until the new image
  is scanned.
- **Recounting.** With `ns`, `wl` or `exp`, `/api/history` reads each environment's rows that
  overlap the window and sweeps them in time order (+1 at `since`, −1 at `until`). It applies every
  change up to the start of the window (or of the facts, if later) and emits a point there, then one
  at each later change instant that moves the numbers, and appends the live values of the same
  scope. `view.CountFacts` counts the in-scope facts exactly like `view.Summary` counts the findings
  of that scope; `TestCountFactsMatchesSummary` holds them together.
- **Limits.** A filtered history starts when the facts were first recorded (`scopedSince`) and its
  points carry no change markers. A workload whose containers carrying a vulnerability have
  different exposures (during a rollout) is one fact, at the widest of them.

## Security model

From [SECURITY.md](../SECURITY.md), and how the code enforces it:

- **Read-only on clusters.** The inventory comes from a Prometheus-compatible API. There is no
  Kubernetes API access; the provided manifests do not even mount a ServiceAccount token.
- **Metrics are an input.** Whoever can write to the metrics backend can add containers to the
  inventory. Their image references must be well-formed, and `PAINDASH_REGISTRY_ALLOW` limits the
  registries that syft connects to with your credentials. Where a registry then sends syft is checked at
  each connection.
- **Prometheus API credentials** (in the URL or a token file) are never logged; HTTP client errors
  print the URL without its password.
- **Registry credentials** are used by syft to pull the running images. They are never logged, and
  removed from the scanner errors before these are stored and shown.
- **Outbound traffic:** the Prometheus API, PostgreSQL, the registries, the grype database (or its
  mirror), the Pomerium JWKS, CISA and FIRST unless `PAINDASH_ENRICH=off`, and AWS STS with
  `PAINDASH_DATABASE_AUTH=aws-iam`.
- **Database credentials.** A password in the URL, or with `aws-iam` a token per connection
  (`internal/dbauth`): signed locally with the credentials of the pod, for one endpoint, one user and 15
  minutes. The store refuses to send it without TLS, drops the fallback in clear of `sslmode=prefer`, takes
  one host only, and warns when the certificate or its name is not verified, as with a password. syft is
  given no AWS variable, and grype only to read a mirror of its database in a bucket. In a pod of their own, they have another ServiceAccount: the
  role of the database is not theirs, with IRSA or EKS Pod Identity.
- **Writes** go to its own database only. Fix prompts are text; paindash runs nothing.
- **Sensitive data.** The database and the UI list everything you run and its vulnerabilities:
  restrict access to both.
- **Authentication**, by `PAINDASH_AUTH`:
  - `pomerium`: paindash verifies the signed `X-Pomerium-Jwt-Assertion` on every request (ES256 or
    RS256, against the JWKS, the audience and optionally the issuer), so a request bypassing
    Pomerium is rejected. An assertion that names nobody is too.
  - `oidc`: authorization code flow with PKCE; state, nonce and verifier travel in a sealed cookie
    for 10 minutes; the ID token is verified (signature, issuer, audience, expiry, nonce). The name
    that signs exceptions is the email only when the provider says it is verified, or is trusted to
    (`PAINDASH_OIDC_TRUST_EMAIL`).
  - `local`: bcrypt hashes from `PAINDASH_USERS_FILE`, read again when it changes (`*` in front of
    a hash locks the account); an unknown or locked account takes as long as a wrong password; at
    most 4 hashes compared at once, 64 attempts waiting (16 per address). An attempt counts before
    its password is compared, so parallel guesses cannot slip under a limit: 5 failures in 15
    minutes refuse an account to an address, 20 refuse it to all, but to a browser that
    already signed in to it (a sealed cookie, which is no identity). Nothing locks every account:
    spraying only delays attempts (3 s at most). The address is the peer's, or the one named by
    `X-Forwarded-For` behind `PAINDASH_TRUSTED_PROXIES` (an IPv6 client is its /64).
  - Sessions of `oidc` and `local`: an AES-256-GCM sealed cookie (random ID, name, the groups the
    policy uses, sign-in method and time, expiry), HttpOnly, SameSite=Lax, Secure and `__Host-` over
    HTTPS. The key comes from `PAINDASH_SESSION_KEY_FILE`, which can hold previous ones for a rotation,
    else from the `secrets` table. The server only knows the sessions that ended early: a sign-out
    writes the ID to `revoked_sessions` until its expiry, and the list is read in memory on every
    request. The live stream checks its session again at each ping (15 s). Local accounts are checked
    on every request (a removed or locked account, or a new password, ends its sessions); the users
    and groups of an OpenID Connect provider are read at sign-in, hence the shorter sessions (1 h,
    instead of 12 h). The sign-in form and sign-out accept posts from
    `PAINDASH_PUBLIC_URL` only (`Origin`, `Sec-Fetch-Site`), and redirects after sign-in stay on
    the site.
  - A user is known by the issuer and its subject, not by the name shown, which some providers let people
    choose: API tokens belong to the former.
  - API tokens: `pd_` and 200 random bits, kept as a SHA-256 hash, 90 days at most, 20 per user. The
    middleware only lets them `GET` under `/api/v1/`, and `POST` the claim of a fix task when their role
    is `fixer`; the other write handlers refuse them again. A token has the groups of its owner now: those
    of the account in `local` mode, checked at each use with the account itself, else those of
    `principals`, written at each sign-in (`oidc`) or once a minute along the requests (`pomerium`), and
    too old to be used after `PAINDASH_TOKEN_GROUPS_MAX_AGE`. Its role and its scope cap what these
    groups give, workload by workload. A token never falls back on a session cookie, nor works in
    another mode. A client gets its own through the browser of its user: a code, valid once and for 2
    minutes, goes to a loopback address, and is only exchanged with the secret that the client started
    with (PKCE).
  - Access: `PAINDASH_ALLOWED_GROUPS` decides who gets in, `PAINDASH_EDITOR_GROUPS` who may record and
    revoke exceptions; or `PAINDASH_ACCESS_FILE` gives roles on environments, clusters, namespaces and
    workloads ([access policy](configuration.md#access-policy)). Both are one policy for the code
    (`internal/access`), evaluated at each request from the groups of the caller: no role is in a cookie,
    which holds the groups that the policy looked at when the session was opened. Every route is declared with the role it takes (`internal/api/access.go`); a handler reads
    the dataset of its caller (above), and what it reads beside it, events, the live stream, history,
    exceptions, claims, is filtered by the same access. What is out of reach is answered as what does
    not exist, so that an identifier tells nothing; 403 is for a missing role. Tests hold it: the same
    requests are answered the same, to the byte, whatever the others run
    (`TestAccessNonInterference`), and the reads beside the dataset are listed one by one.
  - `PAINDASH_AUTH=disabled` serves anyone reaching the port and records exceptions as `anonymous`:
    only for local use or behind a trusted authenticating proxy.
- **Internal port.** `/metrics`, `/healthz` and `/readyz` are served on a separate port
  (`PAINDASH_INTERNAL_LISTEN`, `:9090`) without authentication: never route it. The chart and the
  manifests give it a Service of its own, always `ClusterIP`, so that publishing the UI does not
  publish it.
- **Browser hardening.** A strict Content-Security-Policy (`default-src 'self'`,
  `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'self'`), `X-Content-Type-Options:
  nosniff`, `Referrer-Policy: same-origin`, and HSTS when `PAINDASH_PUBLIC_URL` is https.
  Writes require `Content-Type: application/json` and refuse cross-site requests (`Sec-Fetch-Site`),
  and need an identity in an editor group when authentication is on.
- **Connections.** Requests are read within 30 seconds, headers included (64 KB at most), responses
  written within a minute, and idle connections closed after two; each write to the live stream has
  a minute of its own.
- **Prompt injection.** Strings that an image can choose are reduced to single words, and fenced as data, in fix prompts and in
  the answers of `paindash-agent`;
  advisory texts are left out.
- **Supply chain.** syft and grype are built from pinned sources; base images and CI actions are
  pinned by digest. The image is built once for both platforms and pushed without a tag; what was
  pushed is scanned on each platform, signed, and only then tagged. It carries SLSA provenance and
  an SBOM ([verifying a release](../SECURITY.md#verifying-a-release)).

To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Limits

- **Single replica.** The store's version counter, the read cache, the live hub and the history
  recorder live in the process: run exactly one pod (`replicas: 1`, `Recreate`). An upgrade makes
  the UI unavailable for a few seconds.
- **Prometheus prerequisite.** Clusters must run kube-state-metrics (v2.6.0 or later, scraped with
  `honor_labels: true`), with their series queryable through one Prometheus-compatible API. There
  is no Kubernetes API inventory source yet.
- **Finished pods.** Pods of completed Jobs, and failed or evicted pods, stay in the inventory as
  long as their pod object exists: kube-state-metrics exports their containers whatever the phase.
- **Memory.** The read dataset (every finding of every running image) is held in memory.
- **Exposure.** Routes other than Ingresses and those of OpenShift need the kube-state-metrics custom resource
  configuration, which exports the first 32 rules of a route at most; host-network pods are only attributed
  through EndpointSlices; a pod on a port of its node or behind a tunnel shows as not exposed. Internal AWS Network
  Load Balancers count as internet-facing and private load balancers behind a NAT as internal until
  `PAINDASH_LOAD_BALANCERS` lists them, and an Ingress with only a `defaultBackend` exposes nothing.
- **Authentication.** Pomerium, OpenID Connect or local accounts, or none behind another
  authenticating proxy. With OpenID Connect, someone removed from the provider or from a group stays
  in until the session expires (1 h by default).
- **Fix prompts.** GitHub repositories only.
- **Rematch scope.** Images that stopped running are not rematched until they run again, then within
  the hour.
- **Not linked.** It is said of Go binaries only, for the advisories that name functions, and as far as
  grype compares them: it may not recognize a method of a generic type instantiated with another
  generic type, and the vulnerability is then told not linked.

## Debugging commands

| Command | |
|---|---|
| `paindash snapshot` (or `make snapshot PROMETHEUS_URL=…`) | Prints every container seen through Prometheus (env, cluster, namespace, kind, name, container, image, digest, exposure), without a database |
| `paindash scan <repo@sha256:…>` | Runs the real pipeline (database update, syft, grype, parsing) on one image and prints its matches: registry access, platform, results. With the scanner of the server: its settings, here or [in its own process](configuration.md#a-scanner-in-its-own-process) |
| `paindash scanner` | Serves syft and grype to a paindash that runs elsewhere (`PAINDASH_SCANNER_URL`) |
| `PAINDASH_LOG_LEVEL=debug` | Debug logs (JSON on stdout) |

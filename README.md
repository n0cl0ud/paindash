<div align="center">

<img src="web/public/favicon.svg" alt="" width="76" height="76">

# paindash

**The CVEs of what actually runs on your Kubernetes clusters.**<br>
Per environment, in real time, sorted by what to fix first.

[![Build](https://github.com/n0cl0ud/paindash/actions/workflows/docker.yml/badge.svg?branch=main)](https://github.com/n0cl0ud/paindash/actions/workflows/docker.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![Helm chart](https://img.shields.io/badge/Helm-chart-0F1689?logo=helm&logoColor=white)](deploy/README.md)
![Image for amd64 and arm64](https://img.shields.io/badge/image-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)

[**Try it**](#try-it-in-one-command) · [**Features**](#what-you-get) · [**Install**](#install) ·
[**Docs**](docs/README.md) · [**Roadmap**](ROADMAP.md)

</div>

<br>

![To fix in prod: the actively exploited vulnerability first, then what dev and test already have fixed, with the history of the environment and the live feed](docs/screenshots/todo.png)

paindash reads the image digests your kubelets actually pulled, from the kube-state-metrics series
you already collect. It scans each image once with [syft](https://github.com/anchore/syft) and
[grype](https://github.com/anchore/grype), keeps the SBOM, and rematches it whenever the
vulnerability database changes. A new CVE shows up within the hour, with no rescan and no
redeploy.

## Why paindash

- **What runs, nothing else.** The digest each kubelet pulled, not the tag or what git says. An
  image promoted from test to prod is scanned once.
- **New CVEs without a rescan.** SBOMs are stored and rematched when the vulnerability database
  changes (checked hourly). A deployment shows up in about 30 seconds.
- **What to fix first.** Actively exploited (CISA KEV) first, then severity, exposure and EPSS,
  with the fixed version of the release line you run and "already fixed in test, promote" hints.
- **Nothing to install in your clusters.** No agent, no operator, no CRD, no access to the
  Kubernetes API: paindash reads the metrics you already have.

## Try it in one command

The demo simulates four clusters, a scanner and a vulnerability database (`CVE-2099-*`): releases
land in dev, get promoted to test then prod, and new CVEs come out every two minutes.

```sh
docker compose --profile demo up --build
```

Then open http://localhost:8080.

## What you get

**Know what to fix first**

- Findings sorted by urgency: actively exploited (CISA KEV), severity, exposure, EPSS.
- The fixed version of the release line you run, not the first one of the advisory.
- Who runs a library, in which versions and where, before a vulnerability in it has a number.
- "Already fixed in test, promote" hints along your promotion chain (dev → test → prod).
- The exposure of each workload (internet-facing, internal or not exposed), from Ingresses,
  LoadBalancer and NodePort Services, and the routes of the Gateway API, Traefik, Istio, Contour, OpenShift and
  [others](deploy/README.md#exposure-data), or of [any router](deploy/README.md#another-router) that you describe.

**Stay on top of it**

- A live feed of deployments, new CVEs and additions to the KEV catalog.
- History per environment (actively exploited, critical with a fix, high with a fix on
  internet-facing workloads, excepted), with what moved each curve, also recounted for any
  namespace, component or exposure filter.
- Prometheus metrics per environment and workload, with ready-made alerting rules in the chart.
- Scopes by namespace, component and exposure, kept in the URL: every view is a link to share.

**Get it fixed**

- **Fix prompts** *(experimental)*: per workload or vulnerability, a Markdown prompt for Claude
  Code or any coding agent, to fix and open the pull requests, one per repository. Your own images
  are fixed in their source repository (from their OCI `source` and `revision` labels),
  third-party ones bumped in your manifests, or pinned to the image already fixed in an earlier
  environment.
- **The pull requests to open**: "To fix" also shows the work grouped by pull request. Take one, and the others
  see who is on it.
- **Coding agents** can fetch the work by themselves: `paindash-agent` serves the same tasks over MCP
  ([how](docs/fixing.md)), and [`/api/v1`](docs/api.md) serves them to scripts, with tokens that can never hide
  a vulnerability.
- **Exceptions as OpenVEX**: "not affected" statements with a justification, a scope (down to a container and a
  version) and a mandatory expiry, exported as an OpenVEX document for auditors, that grype applies too.

**Fit your setup**

- Sign in through Pomerium, your OpenID Connect provider or local accounts.
- **Who reads what**, by group: a team its namespaces, auditors everything without changing it, the direction the
  numbers of each environment ([access policy](docs/configuration.md#access-policy)). API tokens have a role and a
  scope of their own.
- PostgreSQL with a password, or without one on Amazon RDS and Aurora (IAM authentication).
- Several clusters and environments in one instance, told apart by series labels.
- A Helm chart and plain manifests; signed amd64 and arm64 images with SLSA provenance and an SBOM.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/workloads.png" alt="The workloads of prod, with their vulnerabilities, exposure and KEV count"></td>
    <td width="50%"><img src="docs/screenshots/workload.png" alt="A workload: its image and source commit, and its vulnerabilities, already fixed in dev and test"></td>
  </tr>
  <tr>
    <td align="center"><sub>Every workload, by severity, exposure and KEV</sub></td>
    <td align="center"><sub>A workload, its source commit and what to promote</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/finding.png" alt="A vulnerability: the fix already deployed in dev and test, CVSS, EPSS and the affected package"></td>
    <td width="50%"><img src="docs/screenshots/pull-requests.png" alt="The work of prod grouped by pull request, one of them already open"></td>
  </tr>
  <tr>
    <td align="center"><sub>A vulnerability, and where it is already fixed</sub></td>
    <td align="center"><sub>The pull requests to open, and who is on it</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/environments.png" alt="The environments side by side by their numbers, as somebody with the role summary sees them, without the name of a vulnerability or a workload"></td>
    <td width="50%"><img src="docs/screenshots/history.png" alt="The history of prod, with what moved each curve, above all its vulnerabilities"></td>
  </tr>
  <tr>
    <td align="center"><sub>The numbers only: all that a direction needs to follow</sub></td>
    <td align="center"><sub>The history of an environment, and what moved it</sub></td>
  </tr>
</table>

### Why not Trivy Operator or Kubescape?

They scan from inside each cluster and report per resource. paindash is a single view across
clusters and environments, built on the metrics you already collect: no agent or operator in the
clusters, a promotion view ("fixed in test, not in prod yet"), continuous rematching of stored
SBOMs instead of rescans, history, expiring exceptions, and prompts to get the fixes done.

## How it works

![How paindash works: kube-state-metrics through Prometheus, inventory, syft, grype, enrichment, read model, outputs](docs/architecture.svg)

1. **Inventory.** Every 30 seconds, paindash reads the running containers and their image digests
   from kube-state-metrics, through your Prometheus, and attributes them to workloads and
   environments.
2. **Scan once.** Each new digest gets an SBOM from syft, stored in PostgreSQL.
3. **Match again and again.** grype matches the SBOMs of running images, and matches them all
   again when its vulnerability database changes.
4. **Rank.** CISA KEV, FIRST EPSS and the exposure of each workload sort the findings by urgency.
5. **Serve.** A web UI, a live feed, Prometheus metrics and an OpenVEX export.

The details, from data model to security model: [How paindash works](docs/architecture.md).

## Install

> [!IMPORTANT]
> **Prerequisites:** kube-state-metrics 2.6.0 or later, scraped with `honor_labels: true`
> (kube-prometheus-stack does both); a Prometheus-compatible API holding its series (Prometheus,
> Thanos, Mimir, VictoriaMetrics...); PostgreSQL 15 or later. paindash needs no access to the
> Kubernetes API. Details: [Prerequisites](deploy/README.md#prerequisites).

> [!TIP]
> **With a coding agent** (Claude Code, Codex, Gemini CLI...), paste this: it looks at your cluster, asks what it
> cannot guess, and installs once you agree.
>
> ```text
> Install paindash on my Kubernetes cluster. Read
> https://raw.githubusercontent.com/n0cl0ud/paindash/main/deploy/install-prompt.md
> and follow its instructions for the agent, step by step. Ask me before anything that changes the cluster.
> ```

**1. See what paindash will see.** A one-off pod prints the inventory it reads from your
Prometheus (or why it cannot):

```sh
kubectl run paindash-snapshot --restart=Never --image=ghcr.io/n0cl0ud/paindash:0.10.0@sha256:3a881431c54e41cbfc0ca4da187f24fa3c5e8b2b6505a2baaf3361a69a49b6bd \
  --env=PAINDASH_PROMETHEUS_URL=http://prometheus-operated.monitoring.svc:9090 -- snapshot
kubectl wait pod/paindash-snapshot --timeout=2m \
  --for=jsonpath='{.status.containerStatuses[0].state.terminated}'
kubectl logs paindash-snapshot; kubectl delete pod paindash-snapshot
```

Add `--env=PAINDASH_ENVS=prod,staging,dev` when your environments are not prod, test and dev, and
`--env=PAINDASH_DEFAULT_ENV=prod` when the series carry no `env` label (a single Prometheus).

**2. Write your values**, here with your OpenID Connect provider:

```yaml
prometheus:
  url: http://prometheus-operated.monitoring.svc:9090
envs: [prod, test, dev]                # your environments, in switcher order
database:
  existingSecret: paindash-db          # key "url": postgres://paindash:...@db:5432/paindash
auth:
  mode: oidc                           # or pomerium, local, disabled
  publicUrl: https://paindash.example.com
  oidc:
    issuer: https://sso.example.com/realms/main
    clientId: paindash                 # redirect URI: <publicUrl>/auth/callback
    existingSecret: paindash-oidc      # key "client-secret"
  editorGroups: [security]             # may record exceptions; the others read
  # or auth.access.bindings: teams that read their namespaces, a direction that reads the numbers
```

**3. Install the chart** published with each release, signed, which pulls the image by digest:

```sh
kubectl create namespace paindash
kubectl -n paindash create secret generic paindash-db \
  --from-literal=url="$DATABASE_URL"
kubectl -n paindash create secret generic paindash-oidc \
  --from-literal=client-secret="$CLIENT_SECRET"
helm install paindash oci://ghcr.io/n0cl0ud/charts/paindash --version 0.10.0 \
  -n paindash -f values.yaml
```

Route your public URL to the `paindash` Service, port 8080 (`ingress.enabled` creates an
Ingress). `/metrics` has its own Service, `paindash-metrics`, without authentication: keep it
internal.

Local accounts, Pomerium, private registries, plain manifests and upgrades:
[Deploying paindash](deploy/README.md). Every variable and its Helm value:
[Configuration](docs/configuration.md).

## Security

paindash reads cluster metadata through Prometheus and pulls images with the credentials you give
it; it never writes to a cluster or a registry. Its database and its UI list everything you run
and its vulnerabilities: treat both as sensitive. Groups decide who gets in and who may record
exceptions; everyone else is read-only.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Documentation

| Document | For |
|---|---|
| [**User guide**](docs/guide.md) | Concepts, a tour of the UI, fix prompts, workflows, metrics, API, FAQ |
| [**Deploying paindash**](deploy/README.md) | Prerequisites, Helm and kubectl, authentication, exposure, upgrades |
| [**Installing with a coding agent**](deploy/install-prompt.md) | A prompt that does the installation with you |
| [**Operations**](docs/operations.md) | Health checks, restarts, backups, and what to do in each common situation |
| [**Fixing with coding agents**](docs/fixing.md) | Where a fix goes, the labels to put on your images, `paindash-agent` |
| [**API**](docs/api.md) | `/api/v1` for scripts and agents: fix tasks, findings, what runs from a repository |
| [**Configuration**](docs/configuration.md) | Every `PAINDASH_*` variable, its default and its Helm value |
| [**How paindash works**](docs/architecture.md) | Inventory, scanning, data model, live feed, history, security model, limits |
| [**Design decisions**](docs/decisions.md) | Why paindash is built the way it is, and what each choice implies |
| [**Roadmap**](ROADMAP.md) · [**Changelog**](CHANGELOG.md) | What is next and the known limits; what changed |

## Contributing

```sh
make demo                # demo mode on http://localhost:8080, database in docker compose
make test                # go vet + go test
cd web && npm run dev    # UI with hot reload
```

The UI is React, TypeScript and Tailwind, embedded in the Go binary. syft and grype are built from
source, pinned to releases at least two weeks old. CI pins every action and image by digest and
runs `go vet`, `go test -race`, govulncheck, `npm audit`, gitleaks, Trivy and actionlint; images
are scanned on each platform, then signed, before they are tagged. See [CONTRIBUTING.md](CONTRIBUTING.md); coding agents and new
maintainers start with [CLAUDE.md](CLAUDE.md).

Next on the [roadmap](ROADMAP.md): a Kubernetes API inventory source and passkeys
for local accounts. paindash is maintained on a best-effort basis.

## License

[Apache-2.0](LICENSE)

# paindash: notes for coding agents and new maintainers

paindash is a real-time CVE dashboard of what actually runs on Kubernetes: it reads image digests
from kube-state-metrics through a Prometheus-compatible API, scans each digest once (syft SBOM,
stored), matches it with grype, rematches the SBOMs of running images when the vulnerability DB
changes, and serves a React UI, a live SSE feed and Prometheus metrics. Read [README.md](README.md)
first, then [docs/architecture.md](docs/architecture.md), [docs/decisions.md](docs/decisions.md)
(why things are the way they are) and [ROADMAP.md](ROADMAP.md) (what is next, known issues).

## Commands

```sh
make demo        # Postgres in docker compose + server in demo mode → http://localhost:8080
make test        # go vet + go test
make test-db     # all the tests: the ones of the store and the pipeline need a PostgreSQL (docker compose)
make build       # web (npm ci + vite build) then the Go binary in bin/
cd web && npm run dev        # UI with hot reload, proxied to :8080
cd web && npm run typecheck && npm run lint && npm test   # tsc, oxlint, vitest (the pure helpers of src/lib)
contribs/smoke-test [image]  # the demo of an image, opened in a browser (web/e2e, needs Docker only)
make snapshot PROMETHEUS_URL=http://localhost:9090   # inventory seen through Prometheus, no DB
paindash scan <repo@sha256:…>                         # syft + grype on one image
paindash scanner                                      # syft + grype for another paindash (PAINDASH_SCANNER_URL)
paindash hash-password                                # bcrypt hash for PAINDASH_USERS_FILE (local accounts)
paindash access check FILE                            # is it an access policy, and what does it say?
paindash access explain FILE GROUP[,GROUP]            # what its members may do (PAINDASH_ACCESS_FILE)
docker compose --profile demo up --build              # the demo, fully in containers
contribs/check-chart                                  # Helm unit tests, lint, kubeconform (needs Docker only)
contribs/audit-docker-digests --check                 # are the pinned images current? (--fix re-pins them)
contribs/set-version 1.2.3 [sha256:…]                 # version everywhere; releases: see CONTRIBUTING.md
```

The Go binary embeds `web/dist` (`web/embed.go`): build the UI before `go build`, or the embed fails.

## Layout

| Path | What |
|---|---|
| `cmd/paindash` | entry point: configuration from `PAINDASH_*` env vars, wiring, `snapshot`, `scan`, `scanner`, `hash-password`, `token` and `access` subcommands |
| `cmd/paindash-agent`, `internal/agent` | client of `/api/v1` on a user's computer: sign-in through the browser, MCP server on stdio, `api` for scripts; tested against `internal/api/testdata/v1` |
| `internal/inventory` | `Source` interface; `Prometheus` reads kube-state-metrics series, attributes pods to workloads, derives exposure |
| `internal/pipeline` | `Syncer` (inventory every 30 s, events), `Worker` (scan queue, hourly DB check, rematch, retries), `Enricher` (KEV, EPSS) |
| `internal/scan` | syft/grype CLIs, here (`CLI`) or in another process (`Remote`, served by `Server` over TLS: `link.go`), SBOM pruning and match rules (`RulesVersion`), registry auth, OCI provenance labels |
| `internal/dbauth` | passwords of the database that are not in its URL: IAM tokens for Amazon RDS (`PAINDASH_DATABASE_AUTH`) |
| `internal/store` | PostgreSQL (pgx), embedded migrations `migrations/NNN_*.sql` run at startup; `Dataset` loads the read model |
| `internal/view` | pure read model: findings, summary, workloads, scope, promotion hints, image origin |
| `internal/fix` | fix prompts for coding agents; their text is compared with `testdata/*.md` (`go test ./internal/fix -update`, then read the diff) |
| `internal/api` | HTTP API, SSE stream, exceptions (OpenVEX), history, `/metrics` |
| `internal/demo` | simulated clusters, scanner and DB (`CVE-2099-*`), history backfill |
| `internal/access` | what a caller may read and do: the policy (roles for groups on envs, clusters, namespaces, workloads), its file, and `Root`, which gives each caller the dataset of what it reads |
| `internal/auth` | who is calling: Pomerium JWT assertions, or paindash's own sessions (OpenID Connect, local accounts) and their `/auth/` pages, or API tokens, which only read `/api/v1` |
| `internal/limit` | so many places at once for each user or address: streams, searches of packages, unknown API tokens |
| `web/src` | React 19 + TypeScript + Tailwind 4 + TanStack Query; `api/` (types mirror `internal/model`), `views/`, `components/`, `lib/` |
| `deploy/` | Helm chart, plain manifests, install guide |
| `tools/` | Go modules that pin syft and grype, built from source in the Dockerfile |

`web/src/api/types.ts` is the contract of the UI's API: keep it in sync with `internal/model/model.go`.
`/api/v1` (`internal/api/v1.go`, `docs/api.md`) is another one, for users' scripts: fields are only ever
added. `internal/api/testdata/v1` shows what a change does to it.

## Conventions

- **English everywhere**: code, comments, UI, docs, commit messages.
- **Match the surrounding code**: comment density, naming, idioms. Comments explain why, briefly.
- **Commits**: one short line in the imperative ("Fix nav scrollbar"). No trailers (no Co-Authored-By).
- **Tests next to the code** (`*_test.go`, table-driven; `storetest.Open` for a real database). The UI
  has no test runner: verify UI changes in the demo (and with headless Chrome screenshots, light and
  dark, desktop and 390 px wide).
- **Pin everything**: Go and npm versions, GitHub Actions by commit SHA, base images by digest.
  syft and grype only move to releases at least two weeks old (`tools/README.md`).
- **Never commit** credentials, internal hostnames, real cluster names or real scan results.
  Demo and test data use the fictitious `acme` org and `prod-1`-style cluster names.
- **Pragmatic first**: measure before optimizing; the simplest change that solves the problem; no
  speculative infrastructure.
- **UI quality matters**: consistent with the existing design tokens (`web/src/index.css`), light and
  dark themes, accessible (labels, keyboard), no layout shift; charts follow the same palette.

## Things that bite

- **Labels.** Envs and clusters come from series labels (`PAINDASH_ENV_LABEL`, default `env`;
  `PAINDASH_CLUSTER_LABEL`, default `cluster`). paindash's own metrics use `environment`, because
  Thanos external labels named `env` overwrite series labels.
- **Workload attribution** walks Pod → ReplicaSet → Deployment and Pod → Job → CronJob through
  owner series. When an owner series is missing (deleted before its pods, or not scraped yet) the
  owner is inferred from the controller-made name (`<deploy>-<pod-template-hash>`,
  `<cronjob>-<minutes>`); a standalone ReplicaSet stays one.
- **CronJobs** have no pod between two runs: the syncer keeps their last image while
  `kube_cronjob_info` has them (`keepCronJobs`).
- **Findings are per env**: a finding merges every container of the env with that vuln and package.
  Workload pages request a workload-scoped view (`wl=ns/name`) so versions and locations are its own.
- **Promotion hints** are filtered server-side to earlier envs of `PAINDASH_PROMOTION`
  (`view.KeepPromotions`); the UI never re-filters.
- **Fixed versions**: show the lowest fix above each installed version (`fixTargets`, from the API),
  never the first entry of `fixedIn`.
- **Severity** belongs to a finding row, not to the CVE: distributions rate the same CVE differently.
  Use `AffectedContainer.Severity` for what a workload has, `Finding.Severity` for the worst of them.
- **Counts are distinct vulns per env**: a KEV already present elsewhere in the env does not move
  the KEV tile when another workload gets it.
- **Exceptions** match vuln + package name (any version), optionally a namespace or workload, in
  every env. Their events go only to the envs where they cover a container.
- **History** points are written by the `/metrics` collection loop: coalesced over 5 min, after
  scans settle, at least daily. A change undone within 5 min never shows in history.
- **Filtered history** is recounted from `history_facts` by `view.CountFacts`: any counting change
  in `view.Summary` must be mirrored there. `TestCountFactsMatchesSummary` guards it.
- **Images that stop running** keep their SBOM for `PAINDASH_RETENTION` (instant re-analysis when
  they come back) but are not rematched meanwhile. `images.db_built_at` says which DB an image was
  matched against: any other build than the current one makes it a rematch candidate at each check.
- **Scans**: a digest is scanned once; failures retry every 6 h; single-arch images are retried on
  the other platform. Changing pruning or matching rules: bump `scan.RulesVersion` (rematches all).
  Changing what `scan.Packages` lists: bump `scan.PackagesVersion` (reads the stored SBOMs again).
  A scanner that could not be asked (`scan.ErrUnavailable`) is no failure: the image goes back in the
  queue, the scans wait (`Worker.OnHold`, `paindash_scans_on_hold`).
- **Session expiry**: API calls get a 401 (paindash's sessions) or a redirect/HTML page (Pomerium);
  the UI reloads itself once a minute at most, never while the exception form is open
  (`holdReload`). A JSON 403 is a role that is missing (a read-only user), not an ended session.
- **Access** (`internal/access`, decision 33): a handler gets its dataset from `s.load`, which holds
  what the caller reads and nothing else; the whole one is behind `access.Root`. A new route goes in
  the table of `internal/api/access.go` with the role it takes. Whatever a handler reads beside its
  dataset (the store, `s.everything`) must be filtered by the access of the caller, and is listed in
  `TestReadsBesideLoadAreListed`; `TestAccessNonInterference` compares, to the byte, what somebody
  reads before and after the others have something: add the new route to its list. Out of reach is
  answered as unknown (the same 404 or 400), 403 is for a missing role. Without a policy file, the
  two lists of groups are a policy too (`access.FromGroups`): there is one code path.
- **API tokens** do what their owner may now, capped by their role and scope (`access.Restriction`).
  Their groups come from `principals`, written at each sign-in (`oidc`) or along the requests
  (`pomerium`), never from the token: a token whose owner was not seen for
  `PAINDASH_TOKEN_GROUPS_MAX_AGE` sleeps.
- **Single replica**: the scan queue, history writer and RWO grype cache assume one pod (Recreate).
- **Not linked**: a Go vulnerability whose functions the binary does not have is a row with
  `findings.linked = false` (`model.Match.NotLinked`), kept in `Dataset.NotLinked`, apart from
  `Dataset.Findings`. Nothing must count it: a new store query over `findings` that feeds events,
  deltas or counts needs `AND linked`, and only `view.NotLinked` and the OpenVEX export read
  `Dataset.NotLinked` (`TestNotLinkedCountNowhere`, in `view` and `api`, guards it).
- **Scanner pod** (the default of the chart, `scanner.pod.enabled`): a second Deployment of the same image
  (`templates/scanner-deployment.yaml`), with the settings of the scans and nothing of paindash (database,
  auth, `extraEnv`). A new setting of the scans goes to both templates, or to the right one, and to
  `deploy/kubernetes/paindash.yaml`. The binary alone still runs syft and grype itself.
- **The link to the scanner** (`internal/scan/link.go`) is TLS 1.3 with a certificate that both sides
  derive from the token they share, byte for byte. The salt, the labels and that certificate are the
  protocol: with other ones, a paindash and a scanner of two versions refuse each other (`TestLinkKeys`
  has the values), which is to say in the changelog. No `InsecureSkipVerify`: paindash trusts that
  certificate only.

## Before you open a PR

`make test-db`, `cd web && npm run lint && npm test && npm run build`, and for deploy changes `contribs/check-chart` (a new value
goes to `values.yaml` and `values.schema.json`). CI also runs gofmt, staticcheck, govulncheck,
`npm audit`, gitleaks, Trivy, actionlint and CodeQL. Update `docs/` (variables:
`docs/configuration.md`, with `values.yaml`) when behavior or variables change, and `CHANGELOG.md`.

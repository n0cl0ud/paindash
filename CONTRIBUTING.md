# Contributing

Issues and pull requests are welcome. For anything larger than a fix, open an issue first so we can
agree on the approach.

## Development

You need Go (see `go.mod`), Node 26 and Docker.

```sh
make demo               # the database in docker compose, then the server in demo mode → http://localhost:8080
make test               # go vet + go test
make test-db            # with the tests that need a PostgreSQL (docker compose)
cd web && npm run dev   # UI with hot reload, proxied to the server on :8080
```

`make snapshot PROMETHEUS_URL=…` prints the inventory paindash sees, without a database. Coding
agents and new maintainers start with [CLAUDE.md](CLAUDE.md): commands, code layout, conventions
and pitfalls.

## Pull requests

- Keep them focused: one change, with its tests (next to the code, table-driven).
- `make test-db` and `cd web && npm run build` must pass, and `contribs/check-chart` for deploy
  changes (Helm unit tests, lint, kubeconform; it only needs Docker). CI also runs govulncheck, `npm audit`, gitleaks, Trivy and actionlint.
- UI changes: check them in the demo, in light and dark themes, on desktop and 390 px wide.
- When behavior or variables change, update `docs/` (variables: `docs/configuration.md` and
  `values.yaml`) and `CHANGELOG.md`.
- Commit messages: one short line in the imperative.
- New dependencies, CI actions and base images are pinned (versions, SHAs, digests). syft and grype
  only move to releases at least two weeks old (see `tools/README.md`).
- Never commit credentials, internal hostnames or real scan results: demo and test data use the
  fictitious `acme` org.

## Dependency updates

Dependabot opens its pull requests on Monday; a maintainer goes through them every week. A pull
request that fixes a published advisory never stays open more than 14 days: merge it, replace it with
a newer bump, or say in it why the advisory does not apply. Then release: the fix only reaches users
in a new image.

By contributing, you agree that your contributions are licensed under the [Apache-2.0](LICENSE)
license.

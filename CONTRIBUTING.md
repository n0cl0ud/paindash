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
- `make test-db` and `cd web && npm run lint && npm test && npm run build` must pass, and
  `contribs/check-chart` for deploy changes (Helm unit tests, lint, alerting rules, kubeconform; it only
  needs Docker). CI also runs gofmt, staticcheck, govulncheck, `npm audit`, gitleaks, Trivy, actionlint
  and CodeQL.
- UI changes: `contribs/smoke-test` opens the demo in a browser; also check them yourself, in light and dark themes, on desktop and 390 px wide.
- When behavior or variables change, update `docs/` (variables: `docs/configuration.md` and
  `values.yaml`) and `CHANGELOG.md`.
- Commit messages: one short line in the imperative.
- New dependencies, CI actions and base images are pinned (versions, SHAs, digests). syft and grype
  only move to releases at least two weeks old (see `tools/README.md`).
- Never commit credentials, internal hostnames or real scan results: demo and test data use the
  fictitious `acme` org.

## Releasing

For maintainers. A release is a tag: CI builds the image once for both platforms, scans it, signs
it, tags it, publishes the chart, builds `paindash-agent` and drafts the GitHub release.

The versions follow [Semantic Versioning](https://semver.org). Until 1.0.0:

- **0.x.0** has something new, or something to do when upgrading: "When upgrading from" says what.
- **0.x.y** only fixes: upgrading is always safe, and asks for nothing.

`/api/v1`, the settings and the values of the chart only change by addition, or say it there.

A version is something to install, so changes wait for each other: they gather under "Unreleased", and a
release has a set of them that is worth an upgrade. Bumps of dependencies go out with the next one. What does
not wait is a fix of a vulnerability in paindash or in its image, and of something that broke.

1. `contribs/set-version 1.2.3`, then in `CHANGELOG.md` rename "Unreleased" to the version and
   check that it reads as the notes of a release: a summary of a sentence or two, "Highlights", "Before you
   upgrade", then one category for each change (Added, Changed, Deprecated, Removed, Fixed, Security,
   Dependencies). Merge it as "Bump the version to 1.2.3".
2. `git tag -a v1.2.3 -m "paindash 1.2.3" && git push origin v1.2.3`.
3. When the build is green, read the draft release (its notes come from `CHANGELOG.md`, see
   `contribs/release-notes`), [verify](SECURITY.md#verifying-a-release)
   the signatures, and publish it.
4. `contribs/set-version 1.2.3 sha256:...` with the digest of the notes, so that the manifests and
   the commands of the documentation name the image by digest. Merge it as "Pin the 1.2.3 image by
   digest".

A tag never moves: fix a bad release with the next one.

## Dependency updates

Dependabot opens its pull requests on Monday; a maintainer goes through them every week. A pull
request that fixes a published advisory never stays open more than 14 days: merge it, replace it with
a newer bump, or say in it why the advisory does not apply. Then release, when paindash runs the code
that it fixes: the fix only reaches users in a new image. Other bumps wait for the next release.

By contributing, you agree that your contributions are licensed under the [Apache-2.0](LICENSE)
license.

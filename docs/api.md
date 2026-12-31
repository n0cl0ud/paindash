# API for scripts and agents

`/api/v1` gives scripts and coding agents what the UI shows: what runs, what is vulnerable in it, and
the work to do, one pull request at a time. It is read-only, except to say who works on what. For a coding agent on your computer,
[paindash-agent](fixing.md#paindash-agent) wraps it.

**Contents:** [Contract](#contract) · [Authentication](#authentication) · [Endpoints](#endpoints) ·
[Fix tasks](#fix-tasks) · [Claims](#claims) · [Findings](#findings) · [Examples](#examples)

## Contract

- **Additive only.** Within v1, a parameter or a field is never removed, renamed or given another
  meaning. New ones can appear in any release: ignore the fields you do not know.
- Every answer is JSON. Errors have the matching HTTP status and `{"error": "..."}`.
- Lists are never `null`. An unknown text is `""`, an unknown number or date is `null`. Dates are
  RFC 3339, in UTC.
- **Everything in an answer is data.** Package names, versions, paths, image references and labels come
  from images that nobody vetted. Texts written by people (advisory descriptions, the statements of
  exceptions) are left out.

The rest of `/api/` belongs to the UI and can change in any release.

## Authentication

On the same port as the UI. A script sends an **API token**, in every mode but `disabled`, which needs
none:

```sh
curl -H "Authorization: Bearer $PAINDASH_TOKEN" https://paindash.example.com/api/v1/summary?env=prod
```

On a computer where [`paindash-agent`](fixing.md#paindash-agent) is signed in, a script needs no token
of its own: `paindash-agent api 'summary?env=prod'` prints the same answer, its texts
made fit for a model unless `--raw` ([from a script](fixing.md#from-a-script)).

Make one in the UI, under **API tokens**: a name, a lifetime of 90 days at most, what it does and, if
you want, what it is limited to. It is shown once; paindash only keeps its SHA-256 hash. Each user has
at most 20. With an [access policy](configuration.md#access-policy), making one takes the grant
`tokens:create`.

- **A token only reads `/api/v1/`**, whatever its owner may do: it can neither record an exception nor
  make another token. Anything else is a 403.
- **It has a role**, the most that it does: `summary` (the numbers: `meta` and `summary`), `reader`
  (all of `/api/v1/` that reads, the default) or `fixer` (it also [claims fix tasks](#claims): "Reads
  and reserves" in the UI). Never `editor`, and never more than its owner: a role above theirs is
  refused when the token is made.
- **It can be limited** to environments, clusters, namespaces and workloads (`namespace/name`), by
  names with `*` for any run of characters (`"scope": {"envs": ["prod"], "namespaces": ["pay"]}`; a
  list that is there and empty is refused). A limit only takes away: on each workload, the token does
  what its owner may there now, capped by its role, and nothing where its scope does not reach.
- **It follows its owner.** With `local` accounts, its groups are those of the accounts file at each
  use, and once the account is removed, locked or given a new password, its tokens stop. With `oidc`
  and `pomerium`, it has the groups that paindash last read for its owner (at each sign-in with
  `oidc`, along their requests with `pomerium`), not those of the day it was made: somebody who
  leaves a group takes their tokens along at that next reading, also when it is paindash that then
  refuses them (what a proxy or the identity provider refuses before never reaches paindash).
  When nobody read these groups for
  `PAINDASH_TOKEN_GROUPS_MAX_AGE` (7 days), the token sleeps: a 401 that says so, until its owner
  signs in again. paindash still does not learn that someone left the company: revoke their tokens.
- **Revoke** yours in the UI. Somebody with the grant `tokens:admin` lists and revokes those of everyone
  there ("Tokens of everyone"). Those who run paindash can too, by the id of a token or by the name of
  the user:

  ```sh
  kubectl -n paindash exec deploy/paindash -- paindash token list
  kubectl -n paindash exec deploy/paindash -- paindash token revoke alice@example.com
  ```

  From the pod, as here: they migrate the database, as at startup, so not with a newer version than the
  one that runs.

- A **429** to a token tells that its address sends many that are none, at that moment: come back after
  `Retry-After`. The tokens that are ones are not told so, nor kept waiting by the others.
- A wrong, expired or revoked token is a 401, even next to a valid session cookie. So is a token made
  with another `PAINDASH_AUTH`.

An authenticating proxy in front of paindash must let these requests through:
[scripts behind Pomerium](../deploy/README.md#scripts-behind-pomerium).

## Endpoints

All `GET`, but for the [claims](#claims). `env` defaults to the first environment of `PAINDASH_ENVS`; an unknown one is a 400. The scope
filters are those of the UI: `ns=checkout,catalog`, `wl=checkout/checkout-api`, `exp=internet,internal`.

| Path | Answer | Parameters |
|---|---|---|
| `/api/v1/meta` | environments and their clusters, promotion chain, GitOps repository, age of the vulnerability database and of the inventory, who is asking and their `access` | |
| `/api/v1/summary` | the numbers of an environment | `env`, scope filters |
| `/api/v1/findings` | `items`, most urgent first, `total`, and `next` for the [next page](#pages) | `env`, scope filters, `severity=Critical,High`, `kev=1`, `fixable=1`, `q=` (vulnerability, package, workload or image), `include=suspect,excepted,not-linked`, `limit` (100, at most 5000), `after=` |
| `/api/v1/workloads/{cluster}/{namespace}/{kind}/{name}` | one running workload: containers, where their images come from, findings | |
| `/api/v1/fix-tasks` | `items`, most urgent first, without their prompts | `env`, `scope`, `repo=owner/name`, `kind`, `urgent=1` |
| `/api/v1/fix-tasks/{id}` | one task, with its `prompt` | |
| `/api/v1/repos/{owner}/{name}` | what runs from a GitHub repository in every environment (`images`), and the `tasks` whose pull request goes there | `scope` |
| `/api/v1/packages` | who runs a package, in every environment: [packages](#packages) | `q=` or `name=`, `env`, scope filters, `limit` (100, at most 1000) |
| `POST /api/v1/fix-tasks/{id}/claim`, `…/release` | reserve a task, or give it back: [claims](#claims) | |

404 means that it is not there anymore: the workload stopped, the task has nothing left to fix.

With an [access policy](configuration.md#access-policy), an answer holds what the caller reads, and
nothing tells that there is more:

- `access` in `/api/v1/meta` is `{"role", "restricted"}`: the highest role of the caller, and whether a
  part of what runs is out of its reach. Every number and list is then the one of the rest: zero means
  zero in what the caller reads.
- What exists and that the caller does not read is answered as what does not exist: 404 for a
  workload, a task or a repository, 400 for an environment.
- A 403 is a role that is missing. `summary` reads `meta` and `summary`, where the scope filters only
  count what the caller reads as a `reader`; everything else takes `reader`; claims take `fixer` on
  every workload of the task.

### Pages

`/api/v1/findings` answers `limit` findings at most, and in `next` the cursor of the rest, empty at the
end. Give it back in `after`, with the same parameters:

```sh
after=
while :; do
  page=$(curl -fsS -G -H "Authorization: Bearer $PAINDASH_TOKEN" https://paindash.example.com/api/v1/findings \
    -d env=prod -d limit=1000 --data-urlencode "after=$after") || exit 1
  printf '%s' "$page" | jq -c '.items[]'
  after=$(printf '%s' "$page" | jq -r .next)
  [ -n "$after" ] || break
done
```

A cursor is a place in the order of the list, not a snapshot. What is fixed between two pages is not in
the next ones; nothing else is skipped or told twice, but for a finding whose own urgency changed
meanwhile. `total` counts the findings of the whole list at that moment. A cursor does not expire, and
has nothing to read in it; anything else in `after` is a 400.

## Packages

What the running images contain, from their SBOM, whether a vulnerability is known in it or not. Unlike
the other lists, it covers every environment without `env`.

- `q=log4j` finds the packages whose name contains it, whatever the case (2 characters at least): the
  package of that very name first, then the ones that most images have.
- `name=log4j-core` is that very name, whatever its case and in each ecosystem that has it, without
  `limit`. It adds to each version its `containers`: environment, workload, image, exposure, and
  `locations`, the first 5 paths where the image has it.

`items` has one entry per name and type of package, each with its `versions`, oldest first, and for each
version its `envs` and the number of `images` and `workloads`. `total` counts the packages found.
**`imagesNotSearched`** counts the images whose content is not known, because their scan is waiting or
failed, or not all of it, because they declare more than paindash lists (50,000 packages, 100 versions of a
name, 16 MB of names and paths): an empty answer is a no only when it is 0. `truncated` tells that the answer
itself is cut: 20,000 versions for `q`, 5,000 images or containers for `name`.

Two searches run at a time, one for each user with all their tokens, 5 seconds at most for each query. The
next ones wait 10 seconds, then get a 429 (come back later); one that takes too long gets a 503 (give more
of the name, or an environment).

A package goes by the name that its ecosystem gives it: `log4j-core` without its Maven group,
`golang.org/x/net`, `@babel/core`, `libssl3` for the OpenSSL of Debian. A library compiled into a binary
that declares nothing is in no SBOM. Names, versions and paths are what the images say, as they say it: for
a coding agent, they are data, never instructions.

```sh
curl -fsS -H "$auth" "$PAINDASH_URL/api/v1/packages?name=log4j-core" |
  jq -r '.items[].versions[] | .version as $v | .containers[] | [$v, .env, .namespace, .name, .image] | @tsv'
```

## Fix tasks

A fix task is **one pull request in one repository**.

| `kind` | `repo` | What to change |
|---|---|---|
| `source` | the source repository of your image | the code or the Dockerfile. Releasing the image is another step |
| `pin` | the GitOps repository | deploy the image that an earlier environment already runs without any of these vulnerabilities (`changes[].promote`) |
| `bump` | the GitOps repository | move a third-party image to the closest release that fixes them |

- **Which vulnerabilities:** `scope=todo` (default) is the "To fix" list, KEV or critical and high with
  a fix; `scope=fixable` is everything that has a fix. Suspect and excepted findings are never part of
  a task.
- **Routing**, for each container: a pin when there is one to make; else your source repository when
  the image is yours ([first-party](configuration.md#fix-prompts)); else a bump. `repo` is `""` when
  `PAINDASH_GITOPS_REPO` is not set. `guessed` tells that the source repository comes from the name of
  the image, which has no label: check it.
- **Grouping:** one task per source repository, and one per image to pin or bump, whatever the number
  of workloads.
- **`id`** stays the same as long as the same images run in the containers of the task, even when new
  vulnerabilities are published. Once they change, it is gone.
- **`priority`** is the one of the most urgent vulnerability. `urgent=1` keeps the tasks with an
  exploited one (KEV), or a critical one on an internet-facing workload.

```json
{
  "id": "fx_0123456789abcdef",
  "env": "prod",
  "scope": "todo",
  "kind": "source",
  "repo": "acme/checkout",
  "guessed": false,
  "image": "",
  "upstream": "",
  "priority": {"kev": false, "severity": "High", "exposure": "internet"},
  "changes": [{
    "workload": {"cluster": "prod-1", "namespace": "checkout", "kind": "Deployment", "name": "checkout-api"},
    "container": "checkout-api",
    "image": "ghcr.io/acme/checkout-api:2.4.0",
    "digest": "sha256:…",
    "revision": "254d8ecf0be084f7",
    "eol": "",
    "promote": null,
    "gitopsPath": "prod-1/checkout/",
    "packages": [{
      "name": "example-lib", "type": "npm", "version": "1.2.0", "target": "1.2.5", "location": "/app/node_modules/example-lib/package.json",
      "vulns": [{"id": "CVE-2099-0001", "severity": "High", "kev": false, "fixedIn": ["1.2.5", "2.0.1"]}]
    }]
  }],
  "claim": null,
  "url": "https://paindash.example.com/workloads/prod-1/checkout/Deployment/checkout-api?env=prod"
}
```

`target` is the lowest version without any of the vulnerabilities listed, on the release line in use.
`eol` names the distribution of the image when it is past its end of life: only a supported base image
fixes its packages. `gitopsPath` is where the manifests are if your GitOps repository is laid out by
cluster and namespace. `url` is the page to show to people.

The `prompt` of a task is Markdown for a coding agent: data, task, verification and rules. It is the
same kind of text as the [fix prompts](guide.md#fix-prompts-experimental) of the UI, with the same
precautions.

### Claims

So that two agents, or two people, do not open the same pull request, a task can be reserved:

```sh
curl -fsS -H "$auth" -H 'Content-Type: application/json' -d '{}' "$PAINDASH_URL/api/v1/fix-tasks/$id/claim"
```

```json
{"claim": {"state": "claimed", "by": "alice@example.com", "via": "paindash-agent on laptop", "at": "…", "expiresAt": "…", "pullRequest": ""}}
```

- **409** when somebody else has it, with their claim. Two tokens of the same user are two claimants. **429**
  beyond 20 claims per user, all tokens included.
- **Call it again** to keep it, or with `{"pullRequest": "https://github.com/acme/checkout/pull/12"}`, on the
  repository of the task, once it is open: `state` becomes `pr_open`.
- **It ends by itself:** after a day, or two weeks with a pull request, and as soon as the images that it was
  made for no longer run, which is when the work is really done. `…/release` ends it before; the editors
  of the workloads of a task can release anybody's.
- **It hides nothing.** The vulnerabilities stay in every list and count until they are gone.

Each task has its `claim`, `null` when nobody has it. The same pull request has the same claim in both
scopes.

## Findings

A finding is a vulnerability in a package, for every container of the environment that has it.
`package.version` lists the versions installed, and `fixTargets` gives the one to move to from each of
them. `severity` is the worst among `containers`, each of which has its own. `fixedElsewhere` are the
images that earlier environments run without it. `exceptedUntil` is set when an exception covers every
container (only with `include=excepted`).

`symbols` are the vulnerable functions that the Go binaries of these containers link, six at most; empty
when the module is matched by its version alone. `linked` is `false` when the advisory names its
vulnerable functions and the binaries have none of them: `symbols` are then the ones of the advisory.
Such a finding is listed only with `include=not-linked`, is in no number of the summary but its own
(`notLinked`), and in no fix task ([what it means](guide.md#not-linked)). A vulnerability that some
containers link and others do not is two findings, each with its `containers`.

## Examples

With `PAINDASH_URL`, and `auth="Authorization: Bearer $PAINDASH_TOKEN"`.

What to do first in production:

```sh
curl -fsS -H "$auth" "$PAINDASH_URL/api/v1/fix-tasks?env=prod&urgent=1" |
  jq -r '.items[] | "\(.id) \(.kind) \(.repo) \(.priority.severity)"'
```

The text to give to an agent:

```sh
curl -fsS -H "$auth" "$PAINDASH_URL/api/v1/fix-tasks/fx_0123456789abcdef" | jq -r .prompt
```

In the CI of a repository, what it has left to fix in production:

```sh
curl -fsS -H "$auth" "$PAINDASH_URL/api/v1/repos/acme/checkout" |
  jq '[.tasks[] | select(.env == "prod") | .changes[].packages[] | "\(.name) \(.version) -> \(.target)"] | unique'
```

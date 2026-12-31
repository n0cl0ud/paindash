# Fixing with coding agents

paindash knows what to fix, in which repository, and what "fixed" means. This page is about handing
that work to a coding agent, which opens the pull requests for you to review. paindash itself changes
nothing: it has no access to your repositories.

**Contents:** [Three ways](#three-ways) · [Where a fix goes](#where-a-fix-goes) ·
[What your repositories need](#what-your-repositories-need) · [paindash-agent](#paindash-agent) ·
[Safety](#safety)

## Three ways

| | What the agent gets | Good for |
|---|---|---|
| [**Fix prompt**](guide.md#fix-prompts-experimental) | a text to paste, for one workload or one vulnerability | trying it, a one-off |
| [**paindash-agent**](#paindash-agent) | the list of tasks, and their instructions, through MCP | an agent on your computer: "fix the most urgent task of prod", or "what does paindash want fixed in this repository?" |
| [**`/api/v1`**](api.md) | the same, over HTTP | your own scripts and CI; on your computer, [`paindash-agent api`](#from-a-script) signs them in |

## Where a fix goes

For each container with something to fix:

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2FF", "primaryBorderColor": "#6366F1", "primaryTextColor": "#1E1B4B", "secondaryColor": "#ECFEFF", "secondaryBorderColor": "#06B6D4", "tertiaryColor": "#F8FAFC", "tertiaryBorderColor": "#94A3B8", "lineColor": "#06B6D4", "edgeLabelBackground": "#FFFFFF", "clusterBkg": "#F5F3FF", "clusterBorder": "#A78BFA", "titleColor": "#7C3AED", "actorBkg": "#EEF2FF", "actorBorder": "#6366F1", "actorTextColor": "#1E1B4B", "actorLineColor": "#A5B4FC", "signalColor": "#06B6D4", "signalTextColor": "#64748B", "labelBoxBkgColor": "#EEF2FF", "labelBoxBorderColor": "#6366F1", "labelTextColor": "#1E1B4B", "loopTextColor": "#64748B", "noteBkgColor": "#FEF3C7", "noteBorderColor": "#F59E0B", "noteTextColor": "#451A03", "activationBkgColor": "#E0E7FF", "activationBorderColor": "#6366F1", "sequenceNumberColor": "#FFFFFF", "attributeBackgroundColorOdd": "#FFFFFF", "attributeBackgroundColorEven": "#F8FAFC"}}}%%
flowchart TD
    C["A container with<br/>something to fix"] --> P{"Does an earlier environment<br/>run the same image repository<br/>without any of it?"}
    P -->|yes| PIN["<b>pin</b><br/>GitOps repository: deploy that image"]
    P -->|no| O{"Is the image yours?<br/>PAINDASH_GITHUB_OWNERS"}
    O -->|yes| SRC["<b>source</b><br/>source repository: code or Dockerfile"]
    O -->|no| BUMP["<b>bump</b><br/>GitOps repository: closest release that fixes it"]
    SRC -.->|"you release it, it reaches<br/>an earlier environment"| P
```

- **Pin first:** when test already runs a fixed image, the work in prod is to deploy it, not to fix the
  code again. If it only fixes a part, it is not a pin: the prompt mentions it as a lead.
- **A source fix takes two tasks:** the pull request in the source repository, then, once the image is
  released and runs in an earlier environment, the pin in the next one.
- **Past its end of life,** a distribution gets no more fixes: the task asks for a supported base image.

## What your repositories need

Nothing is required: without any of this, prompts still work, and say what they could not tell. Each line
makes them more precise.

**Images that you build**

| | Why |
|---|---|
| Push them as `<registry>/<owner>/<name>`, with the owner in `PAINDASH_GITHUB_OWNERS` and the registry in `PAINDASH_FIRST_PARTY_REGISTRIES` | that is what makes an image yours. A label does not: anybody can write one |
| Set `org.opencontainers.image.source` to `https://github.com/<owner>/<repo>`, on the **final** stage | the repository to fix. Without it, it is guessed from the name of the image, and flagged |
| Set `org.opencontainers.image.revision` to the commit, on the final stage too | the agent compares it with the default branch, which may already have the fix |

With GitHub Actions, [docker/metadata-action](https://github.com/docker/metadata-action) sets both. In a
Dockerfile:

```dockerfile
FROM gcr.io/distroless/static
ARG REVISION
LABEL org.opencontainers.image.source=https://github.com/acme/checkout \
      org.opencontainers.image.revision=$REVISION
```

The labels of the base image are inherited. If you do not set yours, `source` names the project of the base
image: as it is not one of your owners, paindash ignores it and guesses.

To check an image:

```sh
docker buildx imagetools inspect ghcr.io/acme/checkout-api:2.4.0 --format '{{json .Image}}' |
  jq '[.. | .Labels? // empty][0] | with_entries(select(.key | test("source|revision")))'
```

**Environments**

Keep the same namespace, kind, workload name and container name from one environment to the next, and the
same image repository: that is how "already fixed in test" is found. Set the order of the chain in
`PAINDASH_PROMOTION`.

**The GitOps repository**

Name it in `PAINDASH_GITOPS_REPO`. Any layout works: prompts tell the agent to search it for the image. If
yours is `<cluster>/<namespace>/`, with the names that paindash shows, `changes[].gitopsPath` in the
[API](api.md#fix-tasks) is the directory to change.

## paindash-agent

A small program for your computer. It signs in once, then serves the [fix tasks](api.md#fix-tasks) to
your coding agent as an [MCP](https://modelcontextprotocol.io) server, over standard input and output.
It reads, and can reserve the tasks that it works on; nothing else.

### Install

From the [releases](https://github.com/n0cl0ud/paindash/releases), for Linux, macOS (`darwin`) and
Windows, on `amd64` and `arm64`:

```sh
VERSION=0.11.0
file=paindash-agent-$VERSION-linux-amd64
url=https://github.com/n0cl0ud/paindash/releases/download/v$VERSION
curl -fLO "$url/$file" -O "$url/paindash-agent-$VERSION.sha256" -O "$url/paindash-agent-$VERSION.sha256.sigstore.json"
cosign verify-blob --bundle "paindash-agent-$VERSION.sha256.sigstore.json" \
  --certificate-identity="https://github.com/n0cl0ud/paindash/.github/workflows/docker.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com "paindash-agent-$VERSION.sha256"
sha256sum --ignore-missing -c "paindash-agent-$VERSION.sha256"   # macOS: shasum -a 256
install -m 755 "$file" ~/.local/bin/paindash-agent
```

Or from the sources, with Go: `go install github.com/n0cl0ud/paindash/cmd/paindash-agent@latest`.

### Sign in

```sh
paindash-agent login https://paindash.example.com
```

Your browser opens on paindash, which asks whether to allow this computer, for how long (90 days at most),
what it does (read, or read and reserve tasks) and, if you want, what it is limited to. The command then
says what the token reads. The agent has an [API token](api.md#authentication) of yours, listed under **API tokens**,
where you can revoke it. It is kept in your configuration directory (`paindash/agent.json`, readable by
you only), and signing in again replaces it: a server that runs picks the new one up by itself.

| Variable | |
|---|---|
| `PAINDASH_URL`, `PAINDASH_TOKEN` | instead of signing in, where there is no browser: a token made in the UI |
| `PAINDASH_CONFIG` | another place for the configuration file |

Plain http is refused, except on the computer itself.

### Connect your agent

Claude Code:

```sh
claude mcp add paindash -- paindash-agent mcp
```

Others take the same thing as JSON, in a file of their own:

```json
{"mcpServers": {"paindash": {"command": "paindash-agent", "args": ["mcp"]}}}
```

Then ask: *"What is the most urgent fix task of prod? Do it."*, or from inside a repository, *"What does
paindash want fixed here?"*.

| Tool | Answers |
|---|---|
| `fix_tasks` | the tasks of an environment, most urgent first; by repository, kind or urgency |
| `fix_task` | the full instructions of one |
| `claim_task`, `release_task` | reserves a task before working on it, adds its pull request, or gives it back ([claims](api.md#claims)) |
| `repo` | what runs from a GitHub repository, and the tasks whose pull request goes there |
| `environments`, `summary`, `workload`, `findings` | the context: what runs, what is vulnerable in it |

Answers are cut to what a model can read: about 8,000 tokens, with the total. Advisory descriptions are
left out.

### From a script

`paindash-agent api` prints the JSON of a `GET` on [`/api/v1`](api.md#endpoints), whole, with the sign-in
of the agent: a script on the same computer reads paindash without a token of its own. Since what a
script prints often ends in front of a model, each text becomes one word: any character but letters,
digits and `._/@+:~=-` is a `_`, 200 at most, and two keys of one object can so become the same. The prompt of a task, the links and the cursor of the next
page stay as they are. `paindash-agent api --raw` prints the texts as paindash gives them, for what
compares them to the letter (the paths of files, `package.version` when it lists several).

```sh
paindash-agent api 'fix-tasks?env=prod&urgent=1' | jq -r '.items[] | "\(.id) \(.repo)"'
paindash-agent api fix-tasks/fx_0123456789abcdef | jq -r .prompt
```

The path is one of `/api/v1/`, with or without that prefix; any other, a full address, or a path that
a proxy could read as another one (`..`, an escaped `%`, `;`, a backslash) is refused, so the token
only goes there. So are parameters that are not ones (`q=100%`), which paindash would drop without a
word. It only reads: a claim goes through the MCP tools or the API itself. An error of paindash is
printed on the standard error, with a status other than 0.

It is for scripts. A coding agent reads paindash through the MCP tools, which also cut the answers and
tell it to take them as data: the names in them come from images that nobody vetted. Never give it what
`--raw` prints.

### When it does not work

| Message | |
|---|---|
| `not signed in` | run `paindash-agent login` |
| `unknown, expired or revoked API token` | sign in again |
| `is there a proxy in front of it?` | the proxy answers in place of paindash: give `/api/v1/` [a route of its own](../deploy/README.md#scripts-behind-pomerium) |
| `nobody allowed it in time` | the browser must run on the same computer: over SSH, make a token in the UI and set `PAINDASH_URL` and `PAINDASH_TOKEN` |

## Safety

An agent that writes to repositories reads, through paindash, names that come from images nobody vetted.

- **The agent cannot hide anything.** No exception can be recorded with its token, whatever it is talked
  into. All it can write is who works on a task, and only if you allowed it.
- **Texts from images are data.** They are reduced to a small set of characters in prompts and in what
  `paindash-agent` answers; advisory descriptions are left out. Prompts and the MCP server tell the agent
  to treat all of it as data.
- **A package that a repository does not use is not added.** An image can declare what it does not have:
  the prompts only let the agent change the version of what is already in the repository.
- **That is a mitigation, not a guarantee.** Review the pull requests, protect the default branches, and
  give the agent no more rights than it needs to open them.

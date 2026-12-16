# Fixing with coding agents

paindash knows what to fix, in which repository, and what "fixed" means. This page is about handing
that work to a coding agent, which opens the pull requests for you to review. paindash itself changes
nothing: it has no access to your repositories.

**Contents:** [Three ways](#three-ways) · [paindash-agent](#paindash-agent) · [Safety](#safety)

## Three ways

| | What the agent gets | Good for |
|---|---|---|
| [**Fix prompt**](guide.md#fix-prompts-experimental) | a text to paste, for one workload or one vulnerability | trying it, a one-off |
| [**paindash-agent**](#paindash-agent) | the list of tasks, and their instructions, through MCP | an agent on your computer: "fix the most urgent task of prod", or "what does paindash want fixed in this repository?" |
| [**`/api/v1`**](api.md) | the same, over HTTP | your own scripts and CI |

## paindash-agent

A small program for your computer. It signs in once, then serves the [fix tasks](api.md#fix-tasks) to
your coding agent as an [MCP](https://modelcontextprotocol.io) server, over standard input and output.
It can only read.

### Install

From the [releases](https://github.com/n0cl0ud/paindash/releases), for Linux, macOS (`darwin`) and
Windows, on `amd64` and `arm64`:

```sh
VERSION=0.2.0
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

Your browser opens on paindash, which asks whether to allow this computer, and for how long (90 days at
most). The agent then has an [API token](api.md#authentication) of yours, listed under **API tokens**,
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
| `repo` | what runs from a GitHub repository, and the tasks whose pull request goes there |
| `environments`, `summary`, `workload`, `findings` | the context: what runs, what is vulnerable in it |

Answers are cut to what a model can read: about 8,000 tokens, with the total. Advisory descriptions are
left out.

### When it does not work

| Message | |
|---|---|
| `not signed in` | run `paindash-agent login` |
| `unknown, expired or revoked API token` | sign in again |
| `is there a proxy in front of it?` | the proxy answers in place of paindash: give `/api/v1/` [a route of its own](../deploy/README.md#scripts-behind-pomerium) |
| `nobody allowed it in time` | the browser must run on the same computer: over SSH, make a token in the UI and set `PAINDASH_URL` and `PAINDASH_TOKEN` |

## Safety

An agent that writes to repositories reads, through paindash, names that come from images nobody vetted.

- **The agent cannot change paindash.** Its token only reads: no exception can be recorded with it,
  whatever the agent is talked into.
- **Texts from images are data.** They are reduced to a small set of characters in prompts, and to one
  short line elsewhere; advisory descriptions are left out. Prompts and the MCP server tell the agent to
  treat all of it as data.
- **That is a mitigation, not a guarantee.** Review the pull requests, protect the default branches, and
  give the agent no more rights than it needs to open them.

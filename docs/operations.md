# Operating paindash

What to look at when something is off, and what each sign means. Installation and upgrades:
[Deploying paindash](../deploy/README.md).

**Contents:** [Is it healthy?](#is-it-healthy) · [Restarting](#restarting) · [Backups](#backups) ·
[Situations](#situations)

Commands assume the namespace and the release are both named `paindash`.

## Is it healthy?

| Check | Healthy |
|---|---|
| `kubectl -n paindash get pods` | two pods, `1/1`: paindash and its scanner (one with `scanner.pod.enabled=false`) |
| `/healthz`, on port 9090 | the process answers |
| `/readyz`, on port 9090 | the database answers too |
| `paindash_inventory_last_sync_timestamp_seconds` | less than a minute old |
| `paindash_vulndb_built_timestamp_seconds` | less than two days old |
| `paindash_images{status="failed"}` | 0: a failed image is a blind spot |
| `paindash_scans_on_hold` | 0: the scans wait for nothing |
| `paindash_access_file_valid` | 1, with an [access policy](configuration.md#access-policy): the file is one |

```sh
kubectl -n paindash port-forward svc/paindash-metrics 9090 &
curl -s localhost:9090/readyz
curl -s localhost:9090/metrics | grep '^paindash_' | grep -v workload
kubectl -n paindash logs deploy/paindash | grep -E '"level":"(WARN|ERROR)"'
```

[Alerting rules](guide.md#prometheus-metrics) come with the chart and cover the last four. Logs are JSON, one line per event;
`PAINDASH_LOG_LEVEL=debug` (through `extraEnv`) says more.

## Restarting

```sh
kubectl -n paindash rollout restart deploy/paindash
```

Always safe. The UI is away for a few seconds: there is one replica, and the old pod stops first. Scans
in progress start again, failed ones are tried again, sessions go on, and the vulnerability database is
still on its volume. Without one (`persistence.enabled=false`), it is downloaded again, and nothing is
scanned until then.

With [scanners in a pod of their own](../deploy/README.md#scanners-in-a-pod-of-their-own),
`deploy/paindash-scanner` restarts the same way. The scans wait for it meanwhile.

## Backups

Only PostgreSQL matters. Losing it costs the exceptions, the history and the tokens; the rest comes
back by itself: the inventory within a minute, the findings once every image has been scanned again. A
backup holds everything that you run and its vulnerabilities, and, unless
[the session key is in a file](../deploy/README.md#sessions), what it takes to sign in as anybody.

## Situations

### The pod restarts in a loop

Its last line says why: `kubectl -n paindash logs deploy/paindash --previous | tail -1`.

- `database: …`: PostgreSQL is unreachable, or refuses the credentials. paindash does not start without
  it.
- `database: … PAM authentication failed` with `database.auth=aws-iam`: RDS refuses the token. Check that
  the user has `rds_iam`, that the role of the pod has `rds-db:connect` on the resource ID of that
  instance and that user, and that the host of the URL is the endpoint of RDS, not an alias.
- `database: database token: …`: the pod has no AWS credentials, or no region. Check the annotation of
  the ServiceAccount (IRSA) or the Pod Identity association, and the egress to STS.
- `database: migrate: …`: a migration failed, and was undone. The previous version still runs on that
  database: go back to it, and open an issue with the message.
- `PAINDASH_…: …`: that setting is not valid.
- No such line, and `OOMKilled` in `kubectl describe pod`: raise `resources.limits.memory`. Scanning a
  very large image is what takes the most.

### The database is down

`/readyz` answers 503 and the pod leaves the Service: the proxy in front shows an error. It comes back by
itself with the database. Nothing is lost: the inventory and the scans resume where they were.

### An environment shows nothing, or lost workloads

A cluster whose series disappear keeps its workloads for 15 minutes, then they are removed, with
"Removed" events in the live feed. When the series come back, so do the workloads, with their findings:
nothing is scanned again within `PAINDASH_RETENTION`.

1. See what paindash sees: `kubectl -n paindash exec deploy/paindash -- paindash snapshot`.
2. Nothing for that environment? The label changed (`PAINDASH_ENV_LABEL`), its value is not in
   `PAINDASH_ENVS`, or kube-state-metrics is not scraped there anymore. In your Prometheus:
   `count by (env, cluster) (kube_pod_container_info)`.

### One workload is missing

In this order: is it in `paindash snapshot`? Does `paindash_inventory_skipped_containers` count it?

| `reason` | |
|---|---|
| `no_digest` | the image was loaded on the node, not pulled from a registry: there is nothing to scan |
| `registry` | its registry is not in `PAINDASH_REGISTRY_ALLOW`, or, without that list, is local to the pod (`localhost`, loopback and link-local addresses) |
| `invalid` | the image reference is malformed |

A container that never started has no digest either, and shows up once it runs.

### The inventory is frozen

Deployments no longer show up, and `paindash_inventory_last_sync_timestamp_seconds` gets old. The log says
`inventory sync failed` with the cause: the Prometheus API is unreachable, refuses the token, or answers
partially (Thanos with a store down, which paindash refuses so as not to take its workloads for removed).
What is shown stays what ran at the last sync.

### Scans are on hold

New images stay `pending`, nothing fails, and `paindash_scans_on_hold` is 1. The log of paindash says
why, every 30 seconds:

- `vulnerability DB not ready, scans on hold`: paindash could not get or update the vulnerability
  database when it started. See [egress](../deploy/README.md#network-egress), or `scanner.grypeDbUrl`.
- `scanner not available, scans on hold`: the [scanner in a pod of its
  own](../deploy/README.md#scanners-in-a-pod-of-their-own) could not be asked.

With such a scanner, both messages give its answer. At each start of the two pods, paindash waits that
way until the scanner has loaded its database:

| The error mentions | |
|---|---|
| `the scanner does not hold the token` | the two pods do not have the same token yet: each reads it again within a minute or two after the Secret changes. If it lasts, they do not mount the same Secret, or a proxy or an ingress ends TLS in front of the scanner: the end of the message says why its certificate was refused |
| `the scanner refuses the token` | the same, when the token changed during the call, or when the scanner can no longer read its own |
| `the token of the scanner, PAINDASH_SCANNER_TOKEN_FILE` | paindash cannot read the token, and says why: a file that is missing, or a token of less than 32 characters |
| `the scanner has other matching rules` | the two pods are not of the same version, or only one of them has `PAINDASH_UPSTREAM_PACKAGES` (set through `extraEnv` instead of `scanner.upstreamPackages`) |
| `the vulnerability DB of the scanner is not ready` | the scanner is starting, or cannot get the database: its own log says why (`vulnerability DB not ready, scans refused`) |
| `scanner: Post "https://…:8443/…"`, then `connection refused` or a timeout | the pod of the scanner is away, or a NetworkPolicy of yours keeps paindash from its port |
| `scanner: Post "https://…"`, then `tls:` or `HTTP response to HTTPS client` | what answers there is not a scanner with TLS: one of 0.7.1 or before, which listened in clear. Both pods are upgraded together |

The scans go on by themselves once the scanner answers: no attempt was counted. The metric goes
back to 0 with the next scan, or the next update of the database, that works. A scanner that goes
away during a scan is another matter: that scan failed, as the image may be why ([A scan
failed](#a-scan-failed)).

**To change the token** that paindash and its scanner share, change its Secret: `scanner.pod.token`
and a `helm upgrade`, or the Secret of `scanner.pod.existingSecret`. Each pod reads it again within a
minute or two, nothing restarts, and the scans wait while the two do not have the same. With a token
that is not one (less than 32 characters), the scans wait and the scanner goes on answering the
kubelet: put a token back, and they go on. paindash says why when it reads the same Secret, and the
scanner in its own log (`the token of the scanner cannot be read`). The chart never changes the token
it made.

### A scan failed

The **Images scanned** tile lists the images and the error of the scanner. They are tried again every 6
hours and at each restart.

The first line that matches, from the top:

| The error mentions | |
|---|---|
| `not a registry that the scanner pulls from` | the [scanner in a pod of its own](../deploy/README.md#scanners-in-a-pod-of-their-own) has another `PAINDASH_REGISTRY_ALLOW` than paindash (set through `extraEnv` instead of `registry.allow`) |
| `scanner: Post "https://…:8443/…": EOF`, `connection reset` | that scanner went away during the scan: restarted, or out of memory (`scanner.pod.resources`) |
| `scanner: Post … context deadline exceeded` | that scanner did not answer in 20 minutes |
| `syft was led to …, which has a private address` | the registry gets its tokens or keeps its layers on that host: add it to [`registry.privateHosts`](../deploy/README.md#registries-on-a-private-network) if it is one of yours |
| `syft was led to …: never reached` | an address of the pod, of its link or of the instance metadata: look at where that image comes from |
| `docker-credential-ecr-login get` | the role of the pod that pulls, or its egress to STS and ECR: [registry credentials](../deploy/README.md#registry-credentials) |
| `401`, `403`, `unauthorized`, `denied` | [registry credentials](../deploy/README.md#registry-credentials) |
| `timeout`, `no such host`, `connection refused` | [egress](../deploy/README.md#network-egress), or a registry that is down |
| `manifest unknown`, `404` | the image was deleted from the registry while it still runs: redeploy one that exists |
| `no space left on device` | raise `scratch` and the ephemeral storage of `resources` |
| `signal: killed` | the memory of the scans: raise `resources.limits.memory`, or the one of `scanner.pod.resources` for scanners in a pod of their own |
| `paindash stopped during each…` | the memory of the pod of paindash: raise `resources.limits.memory`. An image that stops the whole pod three times is left alone for 6 hours |
| `more than 256 MB of output` | an abnormal image: look at what it contains |

### The "CVE DB" badge is a warning

- **Built more than two days ago:** the feed is not published anymore, or your mirror does not follow it.
  Known vulnerabilities are still there; those of the last days are missing.
- **Not checked for 3 hours:** look for `vulnerability DB refresh failed` in the log. Usually the egress to
  the database, or a full volume (it takes about 4 GB).

### The live feed is "Offline"

The browser cannot keep `/api/stream` open. The rest works, and refreshes on reload. A proxy in front
buffers the stream, or closes it: give that path no response timeout (with Pomerium, `timeout: 0s`). If it
reconnects every minute, that is the idle timeout of the proxy: paindash sends something every 15 seconds.

### "Session expired, reload the page"

The session ended and the page could not renew it by itself. Reload. If it comes back at once:

- `oidc`: the provider refuses the user, and the log says why (`sign-in refused …`);
- `PAINDASH_PUBLIC_URL` is not the address in the browser: the cookie is not sent back;
- several replicas: there must be exactly one.

### Sign-in is refused: "Access denied"

The provider signed the user in, and none of their groups is one that paindash lets in. Its log says which
ones it read:

- `sign-in refused: in none of the allowed groups`, with `groups`: write them in the policy as they are
  there. Entra ID sends object IDs, Keycloak a leading slash (`/paindash`).
- `the identity provider gave no groups`, with `claims`, the names of what the ID token has: the groups are
  under another name (`auth.oidc.groupsClaim`), need a scope (`auth.oidc.scopes`), or the client is not
  set to send them. [By provider](../deploy/README.md#openid-connect).

"You are in too many groups" and "The identity provider did not give your groups" are not refusals:
paindash does not know the groups, and the policy lets nobody in without one. The API tokens of the user keep theirs meanwhile. If the userinfo
endpoint fails before it gave groups to anybody since paindash started, paindash cannot tell, and refuses:
"Access denied", and the tokens of the user stop until their next sign-in.

### Someone left, or a token leaked

[Who loses access, and when](../deploy/README.md#sessions). Revoke their API tokens:
`kubectl -n paindash exec deploy/paindash -- paindash token revoke alice@example.com`, or in the UI
with the grant `tokens:admin` (**API tokens**, "Tokens of everyone"). A token has the name its owner had
that day: give one that `paindash token list` shows, and all the tokens of that user go, whatever their name.
A name that is only an identifier is the `sub` of the user at the provider.

With `oidc` and `pomerium`, a token has the groups that were last read for its owner, and sleeps
when that was more than `PAINDASH_TOKEN_GROUPS_MAX_AGE` ago (7 days): somebody who is gone from the
identity provider cannot wake theirs up. Do not wait for it: revoke.

### "This API token sleeps"

A 401 with that message: the token is valid, and nobody read the groups of its owner for more than
`PAINDASH_TOKEN_GROUPS_MAX_AGE` (7 days), so paindash does not know what they may read anymore. Its
owner signs in to paindash (`oidc`), or opens it (`pomerium`), and the token works again. For a script
that runs longer than its owner comes by, raise the setting; `local` accounts are not concerned.

### Somebody does not see what they should

```sh
kubectl -n paindash exec deploy/paindash -- paindash access explain /etc/paindash/access/access.json team-pay prod prod-1 pay/api
```

tells what the members of these groups may do, which bindings say so, and their role on that workload.
Their groups are in the tooltip of their name, in the top bar, and the bindings that apply are logged at
each sign-in (`"msg":"signed in"`). With `oidc`, groups are read at sign-in: a new group shows after the
session ends (`PAINDASH_SESSION_TTL`), or after signing out and in.

### The access policy is not read

`PaindashAccessPolicyInvalid`, or `paindash_access_file_valid` at 0: the file changed and is no policy
anymore. Nothing opened: the policy of before the change is still in force, and so is not the change.
The log says why at each look (`"access policy not read again"`), and so does:

```sh
kubectl -n paindash exec deploy/paindash -- paindash access check /etc/paindash/access/access.json
```

Fix the file (`auth.access.bindings`, or your ConfigMap): paindash reads it again by itself. A restart
with an invalid file does not start: with the chart, the pod stays in `Init`, and the log of its init
container says why:

```sh
kubectl -n paindash logs deploy/paindash -c access-policy
```

When that log asks for `PAINDASH_DATABASE_URL`, the image is older than 0.9.0: it knows nothing of access
policies, and would let everybody in. Look for `image.tag` or `image.digest` in your values.

### No exposure badges

Or "not configured": [what the exposure needs](guide.md#why-is-exposure-not-configured-or-my-app-not-exposed).

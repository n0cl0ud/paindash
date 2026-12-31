# Deploying paindash

paindash runs as two pods: paindash itself, and its scanner. It reads the kube-state-metrics series
of your clusters through a Prometheus-compatible API, has each running image digest scanned with
syft and grype, and stores the results in PostgreSQL. It never calls the Kubernetes API: no RBAC, no
ServiceAccount token. Nothing runs beside your workloads.

- [`helm/paindash`](helm/paindash): the Helm chart.
- [`kubernetes/paindash.yaml`](kubernetes/paindash.yaml): the same defaults as plain manifests.

> [!TIP]
> **At a glance**, you need: kube-state-metrics 2.6.0 or later scraped with `honor_labels: true`,
> a Prometheus-compatible API holding its series, PostgreSQL 15 or later, pull credentials for your
> private registries, and one [authentication](#authentication) mode.

**Contents:** [Prerequisites](#prerequisites) · [Install with Helm](#install-with-helm) ·
[Install with kubectl](#install-with-kubectl) · [Authentication](#authentication) ·
[Exposure classification](#exposure-classification) · [Upgrades](#upgrades)

## Prerequisites

### Cluster resources

Two pods, each with 250m CPU and 512Mi requested, up to 4Gi of memory. The one of the
[scanner](#scanners-in-a-pod-of-their-own) has a 10Gi ReadWriteOnce volume for the grype DB (about
4 GB), and a 10Gi scratch volume where syft unpacks image layers, on node ephemeral storage (2Gi
requested, 12Gi limit). That is for any number of clusters and of workloads.

### kube-state-metrics and a Prometheus-compatible API

Every cluster to inventory runs kube-state-metrics, and its series are queryable through one
`/api/v1/query` endpoint (Prometheus, Thanos Query, Mimir, VictoriaMetrics...). paindash reads:

| For | Series |
|---|---|
| Inventory | `kube_pod_container_info`, `kube_pod_init_container_info`, `kube_pod_owner`, `kube_replicaset_owner`, `kube_job_owner`, `kube_cronjob_info` |
| Exposure | `kube_service_status_load_balancer_ingress`, `kube_ingress_info`, `kube_ingress_path`, the optional [`kube_traefik_*`](#exposure-data) series |
| From Services to pods | `kube_endpointslice_endpoints`, or `kube_endpoint_address` with `kube_pod_info` |

- **Several clusters:** the series must carry an env label and a cluster label (default `env` and
  `cluster`, set with `prometheus.envLabel` and `prometheus.clusterLabel`). They are usually
  external labels set per cluster and kept by Thanos, Mimir, or a Grafana Agent or Alloy remote
  write. Only series whose env is in `envs` are read.
- **One Prometheus without such labels:** set `prometheus.defaultEnv` (and optionally
  `prometheus.defaultCluster`): series without the env label get that env, and the env filter is
  off.

> [!IMPORTANT]
> kube-state-metrics must be scraped with `honor_labels: true`, so that its series keep their own
> `namespace`, `pod` and `container` labels. kube-prometheus-stack and kube-prometheus set it; the
> standalone `kube-state-metrics` chart does not (`prometheus.monitor.http.honorLabels: true`).
> Without it, Prometheus renames them `exported_*`, and paindash attributes containers to the
> kube-state-metrics pod and loses the exposure. To check,
> `kube_pod_container_info{exported_namespace!=""}` must return nothing.

> [!NOTE]
> Google Cloud Managed Service for Prometheus is not supported yet: its kube-state-metrics example
> keeps only part of these series, and its documentation says that it renames a scraped
> `namespace` label `exported_namespace`.

### Authentication to the Prometheus API

When the API asks for one:

- **Basic auth:** credentials in the URL (`https://user:password@host`). Pass such a URL from a
  Secret rather than `prometheus.url`, which would show it in the pod spec:

  ```yaml
  extraEnv:
  - name: PAINDASH_PROMETHEUS_URL
    valueFrom:
      secretKeyRef: {name: paindash-prometheus, key: url}
  ```

- **Bearer token:** `prometheus.bearerTokenFile`, a file read at each sync, so that a rotated
  token (a projected ServiceAccount token) is picked up.
- **Private CA:** `prometheus.caFile`, PEM certificates trusted for this API only, on top of the
  system ones.
- **Headers:** `prometheus.headers`, e.g. `X-Scope-OrgID: tenant-1` for a multi-tenant Mimir.

Mount the token and CA files with `extraVolumes` and `extraVolumeMounts`. OpenShift's Thanos
Querier, for example, takes the pod's ServiceAccount token once that ServiceAccount is bound to the
`cluster-monitoring-view` ClusterRole, and its certificate is signed by the service CA, published in
every namespace as the `openshift-service-ca.crt` ConfigMap:

```sh
kubectl create clusterrolebinding paindash-monitoring-view \
  --clusterrole=cluster-monitoring-view --serviceaccount=paindash:paindash
```

```yaml
prometheus:
  url: https://thanos-querier.openshift-monitoring.svc:9091
  bearerTokenFile: /var/run/secrets/paindash/token
  caFile: /var/run/secrets/paindash/service-ca.crt
extraVolumes:
- name: prometheus-auth
  projected:
    sources:
    - serviceAccountToken: {path: token, expirationSeconds: 3600}
    - configMap:
        name: openshift-service-ca.crt
        items: [{key: service-ca.crt, path: service-ca.crt}]
extraVolumeMounts:
- {name: prometheus-auth, mountPath: /var/run/secrets/paindash, readOnly: true}
```

### OpenShift

The `restricted-v2` SCC assigns the user and the fsGroup from the namespace's ranges and rejects the
chart's fixed 10001: set `podSecurityContext.runAsUser`, `runAsGroup` and `fsGroup` to `null`.
paindash runs under any UID.

### PostgreSQL

PostgreSQL 15 or later, not bundled. paindash creates and migrates its own schema in a database it
owns:

```sql
CREATE ROLE paindash LOGIN PASSWORD '...';
-- Managed PostgreSQL (RDS, Cloud SQL...) without superuser: GRANT paindash TO CURRENT_USER;
CREATE DATABASE paindash OWNER paindash;
```

The pool holds up to `database.maxConns` connections (default 4).

Give the URL `sslmode=verify-full`, and `sslrootcert` for a private CA (a file of `extraVolumes`). With
less, `sslmode=require` included, whoever answers in the place of the database is taken for it:
paindash says so in its log when it starts, and starts.

#### Without a password: IAM authentication on AWS

On Amazon RDS and Aurora, paindash can sign in with the IAM role of its pod instead of a password. For each
new connection it signs a token, good for 15 minutes, with the credentials of the pod (IRSA, EKS Pod
Identity, or the role of the node): there is no database password to store, to rotate, or to leak.

1. **The database.** Turn on IAM database authentication on the instance or the cluster, then:

   ```sql
   CREATE USER paindash;
   GRANT rds_iam TO paindash;                -- from now on, no password signs that user in
   GRANT paindash TO CURRENT_USER;
   CREATE DATABASE paindash OWNER paindash;
   ```

2. **The role of the pod** may connect as that user, and only as that one:

   ```json
   {
     "Effect": "Allow",
     "Action": "rds-db:connect",
     "Resource": "arn:aws:rds-db:eu-west-3:123456789012:dbuser:db-ABCDEFGHIJKL01234/paindash"
   }
   ```

   `db-…` is the resource ID of the instance, not its name: `cluster-…` for Aurora, `prx-…` through RDS
   Proxy.

3. **The certificates of RDS**, which are not in the public bundles:

   ```sh
   curl -fsSO https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
   kubectl -n paindash create configmap rds-ca --from-file=global-bundle.pem
   ```

4. **The values:**

   ```yaml
   database:
     auth: aws-iam
     # No password. The host is the endpoint that RDS gives, not a DNS alias of it.
     url: "postgres://paindash@mydb.abcdefgh.eu-west-3.rds.amazonaws.com:5432/paindash?sslmode=verify-full&sslrootcert=/etc/paindash/rds/global-bundle.pem"
   serviceAccount:
     annotations:
       eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/paindash   # IRSA
   extraVolumes:
   - name: rds-ca
     configMap: {name: rds-ca}
   extraVolumeMounts:
   - {name: rds-ca, mountPath: /etc/paindash/rds, readOnly: true}
   ```

- **TLS is not optional.** A token opens the database to whoever reads it: paindash refuses to start
  without TLS, and warns when the certificate (`sslmode=require`) or its name (`verify-ca`) is not
  verified. Only `verify-full` sends the token to that host and to no other.
- **The region** is read from the endpoint, and from `AWS_REGION` for any other host.
- **Egress:** the credentials come from AWS STS (port 443) with IRSA, and from the agent on the node
  with EKS Pod Identity. With the NetworkPolicy of the chart, the latter needs
  `networkPolicy.extraEgress`: `169.254.170.23/32`, port 80. The role of the node works too, where pods
  reach the instance metadata (`169.254.169.254`, port 80), but every pod of that node has it: prefer
  the other two.
- **A narrow role:** `rds-db:connect` on that user, and nothing else. The pulls from ECR are for
  another role, the one of [the pod of the scanners](#scanners-in-a-pod-of-their-own), which cannot
  reach this one with IRSA or EKS Pod Identity. The role of the node is the one of that pod too,
  unless the NetworkPolicy of the chart (`networkPolicy.enabled`) keeps it from the instance
  metadata. With `scanner.pod.enabled=false`, syft and grype run beside paindash, as the same user:
  one that an image takes over can reach the role, and paindash says so at startup.
- **Taking the access back:** without `rds-db:connect`, no new connection opens. The ones that are open
  stay: paindash keeps a connection for about an hour.

Tested against a simulation of RDS, not on RDS itself yet:
[open an issue](https://github.com/n0cl0ud/paindash/issues) if yours refuses the token. Cloud SQL and Azure
Database have their own tokens, which paindash does not make yet.

### Registry credentials

syft pulls every running image by digest. Public images need nothing. For private ones, create a
`kubernetes.io/dockerconfigjson` Secret with read-only credentials in the paindash namespace and
set `registry.pullSecret`:

```sh
kubectl -n paindash create secret docker-registry regcred \
  --docker-server=ghcr.io --docker-username=USER --docker-password="$READ_ONLY_TOKEN"
```

For Amazon ECR, list the registries in `registry.ecrRegistries` and give the pod of the scanner an
IAM role allowed to pull (`ecr:GetAuthorizationToken`, `ecr:BatchGetImage`,
`ecr:GetDownloadUrlForLayer`), e.g. IRSA through
`scanner.pod.serviceAccount.annotations.eks\.amazonaws\.com/role-arn`: a role of its own, not the
one that opens the database. That role is for the ECR credential helper: syft only gets the login that
it makes.

#### Registries on a private network

A registry says where to get a token and the layers, and syft follows. So that an image cannot send it
to what only your network reaches, it connects to public addresses and, of the private ones, to:

- the registry of the image, on its port;
- the storage of Amazon ECR and Azure Container Registry behind their private endpoints;
- the hosts of `registry.privateHosts`.

A registry of yours that gets its tokens or keeps its layers on another private host needs the last
one, or the scan fails and names that host:

```yaml
registry:
  privateHosts:
  - gitlab.example.com                 # the tokens of a GitLab registry on another host or port
  - "s3.example.com:9000"              # the layers, in an S3 store of yours
```

Name few hosts there: any registry can then send syft to them, with a GET.

The link of the pod (`169.254.0.0/16`) and the instance metadata are never reached. With `HTTPS_PROXY`, syft
goes through your proxy (`http://` or `https://`, not SOCKS), after the same checks on the names that the pod
can resolve. The proxy resolves them again: have it refuse your private and link-local ranges too.

### Scanners in a pod of their own

syft and grype read images that anyone can publish. The chart runs them in a second pod,
`<name>-scanner`, which paindash asks over HTTP: one that an image takes over holds what pulls the
images, and nothing of paindash. It is one pod, whatever the number of clusters and of workloads:
it pulls their images from the registries, and nothing runs beside your workloads.

Nothing to set for public images. What pulls the private ones is a setting of that pod:

```yaml
registry:
  pullSecret: regcred                  # mounted in the scanner, not in paindash
scanner:
  pod:
    serviceAccount:
      annotations:                     # with ECR: a role that only pulls, not the one of the database
        eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/paindash-ecr
    extraEnv:                          # a proxy, a CA, SYFT_* and GRYPE_* settings
    - {name: HTTPS_PROXY, value: "http://proxy.example.com:3128"}
```

- **In that pod:** the pull secret, the ECR registries and their role (`scanner.pod.serviceAccount`),
  the mirror of the grype DB, and its volume (`persistence`). Without `persistence.enabled`, the
  scanner downloads the DB each time it starts, and a restart leaves nothing of what an image could
  have written there. `registry.allow` and `scanner.upstreamPackages` go to both pods.
- **With paindash:** the database and its IAM role (`serviceAccount`), the OIDC secret, the session
  keys, and everything of `extraEnv`, `envFrom` and `extraVolumes`, which the scanner does not get. It
  has its own `scanner.pod.extraEnv`, `scanner.pod.extraVolumes`, `scanner.pod.extraVolumeMounts` and
  `scanner.pod.resources`: the 4Gi are for the scans, and `resources` can be lowered for paindash.
- **The token** is what paindash and its scanner know each other by. It never crosses the network:
  both derive from it the certificate of the TLS between them, on port 8443, and what paindash says
  next. Nothing to issue nor to renew. The chart makes one at the first install and keeps it. Both pods
  read it again when it changes, within a minute or two, and the scans wait meanwhile: that is how to
  rotate it. A chart rendered without the cluster, as by `helm template` or Argo CD, would make another
  token each time: give it one, `scanner.pod.token` or a Secret of yours:

  ```sh
  kubectl -n paindash create secret generic paindash-scanner --from-literal=token="$(openssl rand -hex 32)"
  ```

  ```yaml
  scanner:
    pod:
      existingSecret: paindash-scanner   # key "token"
  ```
- **The network:** a NetworkPolicy lets only the pod of paindash reach port 8443 of the scanner, with
  or without `networkPolicy.enabled`, for a network plugin that enforces them. With or without one,
  that port scans for who holds the token and for nobody else, and who listens between the two pods
  learns nothing to say again. Whoever reads the Secret of the token is one who holds it: rights on
  the namespace, the node of one of the two pods. A token of your own is random (`openssl rand -hex
  32`): the certificate, shown to whoever reaches the port, lets a guess be checked.
- **One scanner:** one replica, `Recreate`, like paindash. It loads the vulnerability DB when it
  starts, and is ready once it has it. While it is away, or not ready, the scans wait: nothing fails,
  `paindash_scans_on_hold` is 1, and the alert `PaindashScansOnHold` fires after 15 minutes. Nothing
  that ends TLS stands in front of it, a proxy or an ingress: paindash trusts the scanner itself
  ([why](../docs/configuration.md#a-scanner-in-its-own-process)).
- **A demo** (`demo.enabled`) scans nothing, and has no such pod.

To keep syft and grype beside paindash, in one pod: `scanner.pod.enabled=false`. They then run as
the same user as paindash, in its container: what pulls the images is a setting of paindash
(`serviceAccount`, `extraEnv`), and one that an image takes over reads what paindash holds.

### Exposure data

Ingresses and LoadBalancer Services need nothing beyond the default kube-state-metrics series:
EndpointSlices (a default resource since v2.18.0) or Endpoints (the default before) lead from each
Service to its pods. The routes of the Gateway API and Traefik IngressRoutes need a custom resource
state config: with both, one `resources` list holds the entries of the two.

<details>
<summary><b>Gateway API:</b> the kube-state-metrics configuration</summary>

With the `prometheus-community/kube-state-metrics` chart (under `kube-state-metrics:` in
kube-prometheus-stack):

```yaml
rbac:
  extraRules:
  - apiGroups: [gateway.networking.k8s.io]
    resources: [gateways, listenersets, httproutes, grpcroutes, tlsroutes, tcproutes, udproutes]
    verbs: [list, watch]
customResourceState:
  enabled: true
  config:
    spec:
      resources:
      # kube_gatewayapi_gateway_info{namespace,gateway,gatewayclass}
      # kube_gatewayapi_gateway_address{namespace,gateway,value}
      - groupVersionKind: {group: gateway.networking.k8s.io, version: v1, kind: Gateway}
        metricNamePrefix: kube_gatewayapi_gateway
        labelsFromPath:
          namespace: [metadata, namespace]
          gateway: [metadata, name]
        metrics:
        - name: info
          help: Class of a Gateway.
          each:
            type: Info
            info:
              labelsFromPath:
                gatewayclass: [spec, gatewayClassName]
        - name: address
          help: Addresses that a Gateway was given.
          each:
            type: Info
            info:
              path: [status, addresses]
              labelsFromPath:
                value: [value]
      # kube_gatewayapi_listenerset_info{namespace,listenerset,parent_name,parent_namespace}
      - groupVersionKind: {group: gateway.networking.k8s.io, version: v1, kind: ListenerSet}
        metricNamePrefix: kube_gatewayapi_listenerset
        labelsFromPath:
          namespace: [metadata, namespace]
          listenerset: [metadata, name]
        metrics:
        - name: info
          help: Gateway of a ListenerSet.
          each:
            type: Info
            info:
              labelsFromPath:
                parent_name: [spec, parentRef, name]
                parent_namespace: [spec, parentRef, namespace]
      # kube_gatewayapi_httproute_parent{namespace,route,parent_name,parent_namespace,parent_kind,parent_section,parent_port}
      # kube_gatewayapi_httproute_rule_<n>{namespace,route,service,service_namespace,service_kind,service_port}
      - groupVersionKind: {group: gateway.networking.k8s.io, version: v1, kind: HTTPRoute}
        metricNamePrefix: kube_gatewayapi_httproute
        labelsFromPath: &routeLabels
          namespace: [metadata, namespace]
          route: [metadata, name]
        metrics: &routeMetrics
        - name: parent
          help: Gateways a route is attached to.
          each:
            type: Info
            info:
              path: [spec, parentRefs]
              labelsFromPath:
                parent_name: [name]
                parent_namespace: [namespace]
                parent_kind: [kind]
                parent_section: [sectionName]
                parent_port: [port]
        - name: rule_0
          help: Backends of the first rule of a route.
          each:
            type: Info
            info:
              path: [spec, rules, "0", backendRefs]
              labelsFromPath: &backend
                service: [name]
                service_namespace: [namespace]
                service_kind: [kind]
                service_port: [port]
        # One by rule, since two of them can have the same backends. A route has 16 at most.
        - {name: rule_1, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "1", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_2, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "2", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_3, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "3", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_4, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "4", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_5, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "5", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_6, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "6", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_7, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "7", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_8, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "8", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_9, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "9", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_10, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "10", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_11, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "11", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_12, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "12", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_13, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "13", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_14, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "14", backendRefs], labelsFromPath: *backend}}}
        - {name: rule_15, help: Backends of another rule, each: {type: Info, info: {path: [spec, rules, "15", backendRefs], labelsFromPath: *backend}}}
      # The other routes have the same series: kube_gatewayapi_grpcroute_parent...
      - groupVersionKind: {group: gateway.networking.k8s.io, version: v1, kind: GRPCRoute}
        metricNamePrefix: kube_gatewayapi_grpcroute
        labelsFromPath: *routeLabels
        metrics: *routeMetrics
      - groupVersionKind: {group: gateway.networking.k8s.io, version: v1, kind: TLSRoute}
        metricNamePrefix: kube_gatewayapi_tlsroute
        labelsFromPath: *routeLabels
        metrics: *routeMetrics
      - groupVersionKind: {group: gateway.networking.k8s.io, version: v1, kind: TCPRoute}
        metricNamePrefix: kube_gatewayapi_tcproute
        labelsFromPath: *routeLabels
        metrics: *routeMetrics
      - groupVersionKind: {group: gateway.networking.k8s.io, version: v1, kind: UDPRoute}
        metricNamePrefix: kube_gatewayapi_udproute
        labelsFromPath: *routeLabels
        metrics: *routeMetrics
```

Remove the kinds that the cluster does not have. Before Gateway API 1.5, `TLSRoute` is `v1alpha2` and
there is no `ListenerSet`; before 1.6, `TCPRoute` and `UDPRoute` are `v1alpha2`. A rule that lists the same
Service and port twice still gives a duplicate, that Prometheus drops: the exposure is right all the same.

</details>

<details>
<summary><b>Traefik IngressRoutes:</b> the kube-state-metrics configuration</summary>

With the `prometheus-community/kube-state-metrics` chart (under `kube-state-metrics:` in
kube-prometheus-stack):

```yaml
rbac:
  extraRules:
  - apiGroups: [traefik.io]
    resources: [ingressroutes, ingressroutetcps, ingressrouteudps]
    verbs: [list, watch]
customResourceState:
  enabled: true
  config:
    spec:
      resources:
      # kube_traefik_ingressroute_entrypoint{namespace,ingressroute,entrypoint}
      # kube_traefik_ingressroute_service{namespace,ingressroute,match,service,service_namespace,service_kind}
      - groupVersionKind: {group: traefik.io, version: v1alpha1, kind: IngressRoute}
        metricNamePrefix: kube_traefik_ingressroute
        labelsFromPath:
          namespace: [metadata, namespace]
          ingressroute: [metadata, name]
        metrics:
        - name: entrypoint
          help: Entrypoints an IngressRoute is attached to.
          each:
            type: Info
            info:
              path: [spec, entryPoints]
              labelsFromPath:
                entrypoint: []
        - name: service
          help: First Service of each route of an IngressRoute.
          each:
            type: Info
            info:
              path: [spec, routes]
              labelsFromPath:
                match: [match]
                service: [services, "0", name]
                service_namespace: [services, "0", namespace]
                service_kind: [services, "0", kind]
      # kube_traefik_ingressroutetcp_entrypoint / _service
      - groupVersionKind: {group: traefik.io, version: v1alpha1, kind: IngressRouteTCP}
        metricNamePrefix: kube_traefik_ingressroutetcp
        labelsFromPath:
          namespace: [metadata, namespace]
          ingressroute: [metadata, name]
        metrics:
        - name: entrypoint
          help: Entrypoints an IngressRouteTCP is attached to.
          each:
            type: Info
            info:
              path: [spec, entryPoints]
              labelsFromPath:
                entrypoint: []
        - name: service
          help: First Service of each route of an IngressRouteTCP.
          each:
            type: Info
            info:
              path: [spec, routes]
              labelsFromPath:
                match: [match]
                service: [services, "0", name]
                service_namespace: [services, "0", namespace]
      # kube_traefik_ingressrouteudp_entrypoint / _service
      - groupVersionKind: {group: traefik.io, version: v1alpha1, kind: IngressRouteUDP}
        metricNamePrefix: kube_traefik_ingressrouteudp
        labelsFromPath:
          namespace: [metadata, namespace]
          ingressroute: [metadata, name]
        metrics:
        - name: entrypoint
          help: Entrypoints an IngressRouteUDP is attached to.
          each:
            type: Info
            info:
              path: [spec, entryPoints]
              labelsFromPath:
                entrypoint: []
        - name: service
          help: First Service of each route of an IngressRouteUDP.
          each:
            type: Info
            info:
              path: [spec, routes]
              labelsFromPath:
                service: [services, "0", name]
                service_namespace: [services, "0", namespace]
```

Only the first Service of each route is exported; a missing `service_kind` means `Service`. `match` tells two
routes to the same Service apart: without it, as before paindash 0.11.0, Prometheus drops the second and can
fire `PrometheusDuplicateTimestamps`. It is the rule as it is written: whoever reads Prometheus reads it, and
one longer than a `label_value_length_limit` of yours fails the scrape.
Traefik before v2.10 uses the `traefik.containo.us` group.

</details>

A standalone kube-state-metrics takes the same `spec` in the file given to
`--custom-resource-state-config-file` (with `kind: CustomResourceStateMetrics`); its ClusterRole
needs the same rules, plus list and watch on `customresourcedefinitions` (`apiextensions.k8s.io`).

### Network egress

If egress is restricted, allow, for paindash: the Prometheus API, PostgreSQL, the Pomerium JWKS or
the OpenID Connect provider and, unless `enrichment.enabled=false`, `www.cisa.gov` (KEV) and
`api.first.org` (EPSS). With `database.auth=aws-iam`, also AWS STS (`sts.<region>.amazonaws.com`).
And for its [scanner](#scanners-in-a-pod-of-their-own): the registries of the scanned images (and
their blob storage), and the grype DB (`grype.anchore.io`, or `scanner.grypeDbUrl`).

### Network policy

The chart can create a NetworkPolicy, for a network plugin that enforces them. It says who reaches
the UI and who reaches the metrics, and limits what the pod connects to:

```yaml
networkPolicy:
  enabled: true
  httpFrom:                          # the UI and API, port 8080: the Ingress controller, Pomerium...
  - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress-nginx}}
  metricsFrom:                       # /metrics, port 9090; nobody when empty
  - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
  egressPorts: [443, 5432, 9090]     # HTTPS, PostgreSQL, Prometheus; DNS is always allowed
```

`egressPorts` are TCP ports on any address. Behind a Service, give the port of its pods rather than
the Service's (`10902` for a Thanos Query, for example). `extraEgress` adds full rules.

The registries and the grype DB are for the [pod of the scanner](#scanners-in-a-pod-of-their-own) to
reach: `scannerEgressPorts` (`[443]`) are the TCP ports of that pod, in the cluster or outside, and
never on the link-local addresses (`169.254.0.0/16`, `fe80::/10`), where the instance metadata are
over IPv4. `scannerExtraEgress` adds full rules, e.g. for a registry on another port, or for ECR
pulls: `169.254.170.23/32`, port 80, with EKS Pod Identity, and `169.254.169.254/32`, port 80, with
the IAM role of the node. `egressPorts` and `extraEgress` are
for paindash: port 443 is for what is left to it, such as CISA, FIRST and the identity provider.

## Install with Helm

With a coding agent, [this prompt](install-prompt.md) goes through the steps below with you.

**Check first** what paindash will see, with a one-off pod that prints the inventory read from
your Prometheus (or why it cannot):

```sh
kubectl run paindash-snapshot --restart=Never --image=ghcr.io/n0cl0ud/paindash:0.10.0@sha256:3a881431c54e41cbfc0ca4da187f24fa3c5e8b2b6505a2baaf3361a69a49b6bd \
  --env=PAINDASH_PROMETHEUS_URL=http://prometheus-operated.monitoring.svc:9090 -- snapshot
kubectl wait pod/paindash-snapshot --timeout=2m \
  --for=jsonpath='{.status.containerStatuses[0].state.terminated}'
kubectl logs paindash-snapshot; kubectl delete pod paindash-snapshot
```

Add `--env=PAINDASH_ENVS=prod,staging,dev` when your environments are not prod, test and dev, and
`--env=PAINDASH_DEFAULT_ENV=prod` when the series carry no `env` label (a single Prometheus). A
shorter `kubectl run --rm -i` loses the table when the pod ends before kubectl attaches to it.

Then install the chart published with each release:

```sh
kubectl create namespace paindash
kubectl -n paindash create secret generic paindash-db --from-literal=url="$DATABASE_URL"
helm install paindash oci://ghcr.io/n0cl0ud/charts/paindash --version 0.10.0 \
  -n paindash -f values.yaml
```

That chart pulls the image of its version by digest, from `image.repository`: a mirror has the same
digest when the image was copied whole, as it is. `image.tag`, even set to that version, pulls by tag. From a clone of the repository
(`helm install paindash deploy/helm/paindash`), the image is pulled by tag, the chart's
`appVersion`: add `--set image.digest=sha256:...` with the digest given in the
[release notes](https://github.com/n0cl0ud/paindash/releases). To check that both come from this
repository's CI, see [SECURITY.md](../SECURITY.md#verifying-a-release).

Example `values.yaml`, several clusters behind Thanos, users signed in by Pomerium:

```yaml
prometheus:
  url: http://thanos-query.monitoring.svc:9090
envs: [prod, staging, dev]           # switch order; the first is scanned first
promotion: [dev, staging, prod]      # order fixes travel through the envs
database:
  existingSecret: paindash-db        # key "url": postgres://paindash:...@host:5432/paindash?sslmode=verify-full
auth:
  pomerium:
    jwksUrl: https://authenticate.example.com/.well-known/pomerium/jwks.json
    audience: paindash.example.com
registry:
  pullSecret: regcred
exposure:
  publicEntrypoints: [web, websecure]
  ingressClasses: {nginx: internet, nginx-internal: internal}
fixPrompt:
  githubOwners: [acme]               # ghcr.io/acme/... is built from these owners' repositories
  gitopsRepo: acme/gitops            # where third-party images are bumped
serviceMonitor:
  enabled: true
prometheusRule:                      # alerts: docs/guide.md, "Prometheus metrics"
  enabled: true
```

One Prometheus, no env or cluster labels:

```yaml
prometheus:
  url: http://prometheus-operated.monitoring.svc:9090
  defaultEnv: prod
  defaultCluster: main
envs: [prod]
```

Every value is documented in [`values.yaml`](helm/paindash/values.yaml), and every variable in
[Configuration](../docs/configuration.md); empty values leave the binary's defaults. Rendering
fails, with a message saying what is missing, without a database (`database.url`,
`database.existingSecret`, or `PG*` variables through `extraEnv` or `envFrom`), without
`prometheus.url`, or with an incomplete `auth` (the default mode, `pomerium`, needs
`auth.pomerium.jwksUrl` and `auth.pomerium.audience`).

> [!NOTE]
> **Demo on a cluster.** `demo.enabled=true` simulates clusters and a scanner with fake CVEs
> (`CVE-2099-*`); it needs no Prometheus but still needs PostgreSQL. It does not change
> authentication: set `auth.mode=disabled` too to try it through `kubectl port-forward`.

## Install with kubectl

[`kubernetes/paindash.yaml`](kubernetes/paindash.yaml) holds the Namespace, the cache
PersistentVolumeClaim, the Deployment of paindash with its two Services (UI, metrics), and the one of
its scanner with its Service and its NetworkPolicy, each with its ServiceAccount. Replace the
placeholders (`PROMETHEUS_URL`, `POMERIUM_JWKS_URL`, `POMERIUM_AUDIENCE`) and review the lines marked
`EDIT`, then:

```sh
kubectl apply -f deploy/kubernetes/paindash.yaml
kubectl -n paindash create secret generic paindash-db --from-literal=url="$DATABASE_URL"
kubectl -n paindash create secret generic paindash-scanner --from-literal=token="$(openssl rand -hex 32)"
```

When upgrading from manifests that had one Deployment, create the `paindash-scanner` Secret first:
the pod of paindash waits for it.

Each [release](https://github.com/n0cl0ud/paindash/releases) also carries this file with its image
pinned by digest (`paindash-<version>.yaml`).

The pods start once the two Secrets exist. Other settings are `PAINDASH_*` environment
variables: see [Configuration](../docs/configuration.md).

## Authentication

| Mode | Who signs users in | Needs | For |
|---|---|---|---|
| [`pomerium`](#pomerium) (default) | Pomerium, in front of paindash | the Pomerium JWKS and the route host | teams already behind Pomerium |
| [`oidc`](#openid-connect) | your identity provider: Keycloak, Entra ID, Okta, Google, Authentik, Dex... | a client, `auth.publicUrl` | most teams |
| [`local`](#local-accounts) | paindash, against a file of bcrypt hashes | a Secret, `auth.publicUrl` | a few users without an identity provider |
| [`disabled`](#behind-another-authenticating-proxy) | nobody: anyone who reaches the port | a proxy that is the only way in | local tests, or another proxy |

In every mode, groups decide who gets in (`auth.allowedGroups`, empty: any authenticated user) and
who may record and revoke exceptions (`auth.editorGroups`, empty: everyone allowed in). The others
read everything, marked "Read-only".

For more than these two kinds of users, give an [access policy](#who-reads-what) instead: teams that
read their namespaces, a direction that reads the numbers, auditors that change nothing.

### Pomerium

Pomerium enforces the access policy; paindash verifies the signed `X-Pomerium-Jwt-Assertion`
header on every request, so a request that bypasses Pomerium (port-forward, another pod) is
rejected. Exceptions are recorded under the user's email.

Pomerium route:

```yaml
- from: https://paindash.example.com
  to: http://paindash.paindash.svc.cluster.local:8080
  pass_identity_headers: true
  timeout: 0s                     # /api/stream (Server-Sent Events) stays open
  policy:
    allow:
      or:
      - claim/groups: GROUP_ID
```

paindash values:

```yaml
auth:
  mode: pomerium
  pomerium:
    jwksUrl: https://authenticate.example.com/.well-known/pomerium/jwks.json
    audience: paindash.example.com   # the route host
    issuer: paindash.example.com     # the iss claim: the route host too; empty skips the check, with a warning
  allowedGroups: []                  # optional app-side check on the "groups" claim
```

The issuer is the host of the route since Pomerium 0.21.3, `https://paindash.example.com/` if the route sets
`jwt_issuer_format: uri`, and was the authenticate host before. With another one, everybody gets
"invalid Pomerium identity", and the log of paindash says which one it expected and which one came.

<a id="scripts-behind-pomerium"></a>
**Scripts and agents** have no browser to sign in with: they send an
[API token](../docs/api.md#authentication), that paindash checks itself. Give `/api/v1/`, the only
paths that tokens open, a route of its own:

```yaml
- from: https://paindash.example.com
  prefix: /api/v1/
  to: http://paindash.paindash.svc.cluster.local:8080
  allow_public_unauthenticated_access: true
```

paindash answers 401 there to anything without a valid token. Without this route, tokens are of no use.

### OpenID Connect

paindash signs users in with your identity provider, authorization code flow with PKCE, then keeps
them in a session of its own. Register a client with the redirect URI `<publicUrl>/auth/callback`,
and give its secret in a Secret (none for a public client):

```sh
kubectl -n paindash create secret generic paindash-oidc \
  --from-literal=client-secret="$CLIENT_SECRET"
```

```yaml
auth:
  mode: oidc
  publicUrl: https://paindash.example.com
  oidc:
    issuer: https://keycloak.example.com/realms/main
    clientId: paindash
    existingSecret: paindash-oidc
    scopes: [openid, email, profile]   # add groups where the provider needs it (Dex)
    groupsClaim: groups                # a dotted path reaches into objects: realm_access.roles
  allowedGroups: [paindash]
  editorGroups: [paindash-admin]
```

A user is named by the `email` claim when the provider says that it is verified (`email_verified`),
else by `preferred_username`, else by `sub`: that name signs the exceptions. Entra ID never sends
`email_verified`: set `auth.oidc.trustEmail=true` to name its users by their email. Groups are read
at sign-in, in the ID token, else at the userinfo endpoint of the provider, which paindash also asks for
the name when the ID token only has `sub`. The provider is discovered at the first sign-in, so
paindash starts while it is unreachable. Signing out of paindash does not sign out of the provider:
signing in again can be immediate.

Any OpenID Connect provider works that has a discovery document and signs its ID tokens with a public
key (RS, PS, ES or EdDSA algorithms; not HS256). What differs is where the groups are, and what they
look like: write them in the policy as the provider sends them.

| Provider | Issuer | Groups |
|---|---|---|
| Keycloak | `https://<host>/realms/<realm>` | a "Group Membership" mapper on the client, named `groups`; with "Full group path", they start with a slash: `/paindash`. Roles: `groupsClaim: realm_access.roles`, once their mapper adds them to the ID token |
| Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | the groups claim of the app registration: object IDs, not names. See below for app roles |
| Okta | `https://<org>.okta.com`, or an authorization server of yours | a `groups` claim in the ID token, with a filter, and `groups` in `scopes` |
| Auth0 | `https://<tenant>.<region>.auth0.com/` | an Action adds a claim named by a URL of yours: `groupsClaim: https://example.com/groups` |
| Google | `https://accounts.google.com` | none. `groupsClaim: hd` makes the Workspace domain the only group: `allowedGroups: [example.com]`. Without it, any Google account that the client accepts gets in |
| AWS Cognito | `https://cognito-idp.<region>.amazonaws.com/<pool-id>` | `groupsClaim: "cognito:groups"` |
| GitLab | `https://gitlab.com`, or yours | the paths of the groups, at the userinfo endpoint |
| Authelia | `https://<host>` | `groups` in `scopes`, at the userinfo endpoint |
| Zitadel | `https://<host>` | `groupsClaim: "urn:zitadel:iam:org:project:roles"`: the names of the roles |
| Dex | the `issuer` of its configuration | `groups` in `scopes` |

paindash is tried with Keycloak, Authelia and Dex; the other rows come from the documentation of the
providers. Nobody gets in, or not as they should: the log of paindash has the groups it read, and the
claims it got when there were none ([Operations](../docs/operations.md#sign-in-is-refused-access-denied)).

**Entra ID, above 200 groups:** the token of somebody in more groups than that has none: they have
no more rights than somebody without a group, and when that keeps them out, the page says why. Have the application send only the groups assigned to it, or define
app roles, assign them to groups, and set `groupsClaim: roles`.

**A provider with a certificate of a private CA:** mount the CA, and add it to those of the image.

```yaml
extraVolumes: [{name: sso-ca, configMap: {name: sso-ca}}]        # the CA in PEM, under a key such as ca.crt
extraVolumeMounts: [{name: sso-ca, mountPath: /etc/paindash/ca, readOnly: true}]
extraEnv: [{name: SSL_CERT_DIR, value: /etc/paindash/ca}]
```

<a id="saml-and-ldap"></a>
**SAML, LDAP, Active Directory, GitHub:** paindash speaks OpenID Connect only. Put a provider that
speaks both in between: Keycloak ("Identity providers" for SAML and GitHub, "User federation" for LDAP),
or Dex for LDAP and GitHub. Not Dex for SAML: its authors
[warn against that connector](https://dexidp.io/docs/connectors/saml/).

### Local accounts

For a few users without an identity provider: a Secret holding one account per line,
`name:bcrypt-hash[:group,...]` (the format of `htpasswd -nBC 12`). Hash each password (12
characters at least) with the image:

```sh
docker run --rm -it ghcr.io/n0cl0ud/paindash:0.10.0@sha256:3a881431c54e41cbfc0ca4da187f24fa3c5e8b2b6505a2baaf3361a69a49b6bd hash-password
cat > users <<'EOF'
alice@example.com:$2a$12$...:sec
bob@example.com:$2a$12$...
EOF
kubectl -n paindash create secret generic paindash-users --from-file=users
```

```yaml
auth:
  mode: local
  publicUrl: https://paindash.example.com
  local:
    existingSecret: paindash-users
  editorGroups: [sec]                # Alice records exceptions, Bob reads
```

paindash reads the file again when the Secret changes: an account added, removed or given a new
password applies within a couple of minutes, without a restart, and the last two sign that account
out. A file with a malformed line is ignored: the previous accounts stay and a warning is logged
(at startup, paindash refuses to start instead), so check the logs after each change.

- **Lock an account** and keep its line: put `*` in front of its hash. It is signed out, and its
  sign-ins fail as with a wrong password until the `*` is removed.
- **A `*` alone**, in place of the hash, means no password: it is reserved for passkey-only
  accounts (see the [roadmap](../ROADMAP.md)) and locks the account until then.
- Putting a line back as it was revives its sessions that have not expired; a new password ends
  them for good.
- **Rate limits:** after 5 wrong passwords in 15 minutes from one address, an account is refused to
  that address until the first one is 15 minutes old; after 20 from all addresses, to everyone
  but the browsers that already signed in to it, which have a limit of their own. No
  number of failures locks every account: above 10 attempts a minute from one address, or 30 from
  several, each one only waits longer (3 seconds at most). Attempts also queue for their check, 64 at
  most and 16 per address; the next ones get a 429.
- **Behind a reverse proxy** (an Ingress), list its addresses in `auth.trustedProxies`, e.g. the
  pods' range `[10.42.0.0/16]`, so that the limits see the client named by `X-Forwarded-For`.
  Without it, everyone shares the proxy's address (a warning says so at the first sign-in), and
  anyone can lock an account with 5 wrong passwords.

### Who reads what

In every mode but `disabled`, `auth.access.bindings` replaces `auth.allowedGroups` and
`auth.editorGroups` (set these or those). Each binding gives a role to groups, on what it names:

```yaml
auth:
  access:
    bindings:
    - {name: security, groups: [sec], role: editor}                       # everything, exceptions included
    - {name: payments, groups: [team-pay], role: editor, namespaces: [pay, "pay-*"]}
    - {name: payments on call, groups: [pay-oncall], role: fixer, envs: [prod], namespaces: [pay, "pay-*"]}
    - {name: auditors, groups: [audit], role: reader}                     # reads everything, changes nothing
    - {name: direction, groups: [cto], role: summary}                     # the numbers only
    - {name: tokens, authenticated: true, grant: ["tokens:create"]}       # anyone who signed in makes API tokens
```

Roles go from `summary` (the numbers) to `reader`, `fixer` (reserves fix tasks) and `editor` (records
exceptions). `envs`, `clusters`, `namespaces` and `workloads` (`namespace/name`) take names, with `*`
for any run of characters; what a binding leaves out, it does not limit. Somebody without a role
does not get in, and what somebody does not read does not exist for them. The rules, and what the
policy does not cover (`/metrics`, the database): [Access policy](../docs/configuration.md#access-policy).

The chart writes the bindings to a ConfigMap, mounted in the pod, where paindash reads them again
when they change: no restart. `auth.access.existingConfigMap` (and `key`, `access.json` by default)
mounts one of yours instead, with `{"version": 1, "bindings": [...]}`. Check it where it is reviewed:

```sh
docker run --rm -v "$PWD:/policy:ro" ghcr.io/n0cl0ud/paindash access check /policy/access.json
```

An init container checks the policy first, with the image that is about to run. A pod that stays in `Init`
has a policy that is not valid, or an image older than 0.9.0, which knows nothing of policies and would let
everybody in: `kubectl -n paindash logs deploy/paindash -c access-policy`.

Moving from the two lists: the allowed groups become a binding with the role `fixer` and one with the
grant `tokens:create` (`authenticated: true` in place of `groups` when the list was empty), the editor
groups a binding with the role `editor`. Empty the two lists (`auth.editorGroups: []`): with
`--reuse-values`, a `null` does not remove what the release has.

### Sessions

Sessions of `oidc` and `local` are an encrypted cookie, HttpOnly and SameSite=Lax (Secure, with
the `__Host-` prefix, over HTTPS). `auth.publicUrl` must be the URL browsers use: the sign-in form
only accepts posts from that origin.

**When someone loses access:**

| | Takes effect |
|---|---|
| Signs out | at once, for every copy of that session |
| Removed or locked in the accounts file, or given a new password (`local`) | within 10 seconds of the file reaching the pod (a Secret takes about a minute) |
| Removed from the identity provider, or from a group (`oidc`) | when the session expires: `auth.sessionTtl`, 1 hour by default |
| A binding of the access policy changes (`auth.access`) | at the next request, once the file reached the pod: no session to end. A group that the policy newly names: at the next sign-in (`oidc`) |
| Everyone, now | replace the session key (below) |

**API tokens** outlive sessions. Those of a `local` account end with it. In `oidc` and `pomerium` modes
they have the groups that were last read for their owner, and sleep seven days after that
(`auth.tokenGroupsMaxAge`), until the owner signs in again. Revoke the ones of someone who leaves
without waiting: `paindash token revoke <user>` ([API tokens](../docs/api.md#authentication)).

**The session key.** Whoever has it can make a session for any user and group. By default paindash
makes one and keeps it in its database, so reading the database, or a backup of it, is enough. To keep
it out of there, give it in a Secret:

```sh
kubectl -n paindash create secret generic paindash-session \
  --from-literal=session-keys="$(openssl rand -base64 32)"
```

```yaml
auth:
  sessionKey: {existingSecret: paindash-session}
```

The key in the database is then deleted, and everyone signs in again once. To **rotate** it, put a new
key on the first line of `session-keys` and keep the previous one below: nobody is signed out, and no
restart is needed. Remove the previous one after `auth.sessionTtl`. To **sign everyone out**, for
instance after a leak, leave only a new key.

> [!IMPORTANT]
> Use https. Over plain http, passwords and cookies travel unencrypted, and paindash warns at
> startup unless the host is a loopback one (`localhost`, `*.localhost` or a loopback IP, for a
> local test).

### Behind another authenticating proxy

Set `auth.mode=disabled` and put paindash behind the proxy (oauth2-proxy, an Ingress with external
authentication...).

> [!WARNING]
> Then **anyone who reaches port 8080 can read everything and record exceptions**, attributed to
> "anonymous": only the proxy may reach it. Restrict it with a [NetworkPolicy](#network-policy),
> and never expose the Service directly.

> [!CAUTION]
> Port 9090 (`/metrics`, `/healthz`, `/readyz`) is never authenticated, in any mode, and its metrics
> name every workload with its critical, high and KEV counts. It has its own Service
> (`paindash-metrics`), always `ClusterIP`: keep it off every route, and close it to the other pods of
> the cluster with a [NetworkPolicy](#network-policy).

## Exposure classification

Each workload is marked internet-facing, internal or not exposed, from the Services that route to
its pods; the widest exposure wins.

- **Traefik IngressRoutes:** routes on an entrypoint of `exposure.publicEntrypoints` (default `web`,
  `websecure`) are internet-facing; entrypoints ending in `-internal` or `-int` are internal. Any
  other entrypoint counts as internet-facing and is logged once (`unclassified Traefik
  entrypoint`): list your public ones.
- **Ingresses:** by class, from `exposure.ingressClasses` (`class: internet|internal`). Unlisted
  classes are internal when they are named `internal`, `int` or `private`, alone or after a dash
  (`nginx-internal`), internet-facing otherwise; so are Ingresses without a class.
- **Gateway API:** a route has the widest exposure of its Gateways, and gives it to the Services of its
  backends. The addresses of a Gateway decide, as those of LoadBalancer Services below. When it has none,
  or the private IP of a Service, a pod or a node, which something can stand in front of, its class does:
  from `exposure.gatewayClasses` (`class: internet|internal`), else by its name, as for an Ingress; those
  counted as internet-facing are logged once. A class listed as `internet` always wins; one listed as
  `internal` does not hide a public address, nor a hostname, which whoever writes a Gateway can ask for:
  list it in `exposure.loadBalancers` if it is internal. `kube_service_info` and `kube_pod_info`, default
  series, tell which private IPs are the cluster's.
- **LoadBalancer Services:** by address, from `exposure.loadBalancers` (an IP, a CIDR or a hostname
  pattern: `internet|internal`). The others are internal when the load balancer has a private IP
  (RFC 1918, or `fc00::/7`) or the hostname of an internal AWS Classic or Application Load Balancer
  (`internal-….elb.amazonaws.com`), internet-facing otherwise. A hostname that does not tell is logged
  once (`unclassified load balancer`).

EndpointSlices name the pods behind a Service, host network ones included. Endpoints only give
IPs, which host network pods share with their node: with Endpoints alone, those pods are not
attributed. When none of the routing series exist, or a cluster has routes but neither EndpointSlice
nor Endpoints series (the log names it), paindash reports exposure as unavailable rather than
marking workloads unexposed.

Known limits:

- **Overstated:** an internal AWS Network Load Balancer (the AWS Load Balancer Controller's
  default) has no marker in its hostname and counts as internet-facing, until it is listed in
  `exposure.loadBalancers`.
- **Understated:** a load balancer with a private IP that a NAT or a port forwarding exposes to the internet
  (MetalLB on premises, for one) counts as internal: list its addresses as `internet`. An Ingress with only a
  `defaultBackend` (no rules) has no `kube_ingress_path` series and exposes nothing; OpenShift Routes, Istio's
  own gateways and NodePorts are not read. Of the Gateway API, neither are the targets of `requestMirror`, the
  backends that are a `ServiceImport`, nor the routes attached to a Service (a mesh).

## Upgrades

```sh
helm upgrade paindash oci://ghcr.io/n0cl0ud/charts/paindash --version 0.10.0 \
  -n paindash -f values.yaml
```

Without the file at hand, `--reset-then-reuse-values` (Helm 3.14 or later) takes the values you gave the
release, and the defaults of the new chart. Not `--reuse-values` from one version to another: it keeps
the defaults of the chart of before, and up to 0.9.0 the digest of its image is one of them, which this
chart refuses. If your values pin `image.digest` or `image.tag`, remove them, or change them with the version.

> [!WARNING]
> The schema is migrated at startup, each migration in a transaction, and there are no down
> migrations: back up the database before upgrading, and restore it to roll back across a schema
> change.

When something looks wrong afterwards: [Operating paindash](../docs/operations.md).

One replica, `Recreate` strategy: the old pod stops before the new one starts, so the UI is
unavailable for a few seconds. The grype DB on the PersistentVolumeClaim is kept. A [scanner in a pod
of its own](#scanners-in-a-pod-of-their-own) is upgraded with paindash, by the same chart, and the
image with the chart: a scanner of 0.7.1 or before, which listened in clear, or one with other matching
rules, is refused until both are the same, and the scans wait meanwhile.

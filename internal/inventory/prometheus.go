// Package inventory lists the containers running in the clusters.
//
// The default source reads kube-state-metrics series through a Prometheus-
// compatible API (Prometheus, Thanos, Mimir...): it needs no access to the
// clusters, and image_id carries the digest actually pulled by the kubelet,
// which is what we want to scan (tags are mutable).
package inventory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/scan"
)

type Source interface {
	Name() string
	Snapshot(ctx context.Context) ([]model.Container, error)
}

// Prometheus reads kube-state-metrics series. Several clusters and envs are
// told apart by series labels (EnvLabel, ClusterLabel), as a Thanos or Mimir
// in front of per-cluster Prometheus servers adds them; a single Prometheus
// without such labels uses DefaultEnv and DefaultCluster.
type Prometheus struct {
	URL            string
	Envs           []string // env label values to keep; empty keeps all
	EnvLabel       string   // default "env"
	ClusterLabel   string   // default "cluster"
	DefaultEnv     string   // env of series without EnvLabel; set, no env filter applies
	DefaultCluster string   // cluster of series without ClusterLabel (default "default")
	// PublicEntrypoints are the Traefik entrypoints reachable from the
	// internet (default "web" and "websecure"). Entrypoints named *-internal
	// or *-int are internal; any other one is treated as internet-facing (and
	// logged) rather than silently understated.
	PublicEntrypoints []string
	// IngressClasses maps Ingress classes to an exposure ("internet" or
	// "internal"). Unlisted classes are internal when they are named so
	// ("internal", "*-internal"...), internet-facing otherwise.
	IngressClasses map[string]string
	// GatewayClasses maps the classes of the Gateway API likewise. The Gateways
	// of an unlisted one are what their addresses say, as load balancers.
	GatewayClasses map[string]string
	// LoadBalancers maps addresses of LoadBalancer Services and Gateways (an IP, a CIDR or a
	// hostname pattern such as "*.corp.example") to an exposure. The others are
	// internal when their IP is private, or their hostname one that a provider
	// keeps for internal load balancers, internet-facing otherwise.
	LoadBalancers map[string]string
	// Registries, when set, are the only ones to scan images from (hosts, with
	// wildcards, and maybe the start of a path): the containers of the others
	// are left out. Whoever can write metrics chooses where syft connects.
	Registries []string
	// BearerTokenFile holds a token sent as "Authorization: Bearer", read at
	// each query so that rotated tokens (projected ServiceAccount tokens) are
	// picked up.
	BearerTokenFile string
	// Headers are sent with each query, e.g. X-Scope-OrgID to a multi-tenant
	// Mimir.
	Headers map[string]string
	Client  *http.Client // from NewClient, which trusts a private CA
	Log     *slog.Logger

	exposureAvailable bool
	cronJobs          map[model.WorkloadRef]bool
	cronPods          map[model.WorkloadRef]map[string]bool // containers of the pods they have
	warned            map[string]bool                       // warnings already logged
	skipped           atomic.Pointer[map[string]int]
}

// maxAnswer is far above the series of a very large inventory (300 bytes each).
const maxAnswer = 512 << 20

// BetweenRuns reports whether c, absent from the last snapshot, belongs to a
// CronJob that still exists: its pods only live while a job runs, and as long
// as it keeps finished jobs. The containers that a running pod has not started
// yet have no digest: they count too, unlike the ones that it does not have.
func (t *Prometheus) BetweenRuns(c model.Container) bool {
	if !t.cronJobs[c.WorkloadRef] {
		return false
	}
	names, running := t.cronPods[c.WorkloadRef]
	return !running || names[c.Container]
}

// ExposureAvailable reports whether the last snapshot found routing metrics
// (Ingress, IngressRoute, Gateway API or LoadBalancer) and, in every cluster with routes,
// the EndpointSlice or Endpoints series that lead to the pods: whether "none"
// can be trusted.
func (t *Prometheus) ExposureAvailable() bool { return t.exposureAvailable }

func (t *Prometheus) Name() string { return "prometheus" }

func (t *Prometheus) Snapshot(ctx context.Context) ([]model.Container, error) {
	sel := ""
	if len(t.Envs) > 0 && t.DefaultEnv == "" {
		quoted := make([]string, len(t.Envs))
		for i, e := range t.Envs {
			quoted[i] = regexp.QuoteMeta(e)
		}
		sel = fmt.Sprintf(`{%s=~%q}`, t.envLabel(), strings.Join(quoted, "|"))
	}
	// Init containers run images too (often small tools such as busybox that
	// never show up as regular containers): they are part of the inventory.
	var series [6][]map[string]string
	for i, metric := range []string{"kube_pod_container_info", "kube_pod_init_container_info", "kube_pod_owner", "kube_replicaset_owner", "kube_job_owner", "kube_cronjob_info"} {
		res, err := t.query(ctx, metric+sel)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", metric, err)
		}
		series[i] = res
	}
	exposure, err := t.exposure(ctx, sel)
	if err != nil {
		return nil, err
	}
	res := resolve(append(series[0], series[1]...), series[2], series[3], series[4], t.envLabel(), t.clusterLabel())
	cs := res.containers[:0]
	for _, c := range res.containers {
		if scan.Allowed(t.Registries, c.Ref) {
			cs = append(cs, c)
			continue
		}
		res.skipped[SkippedRegistry] += len(c.pods)
		repo, _, _ := strings.Cut(c.Ref, "@")
		t.warnOnce("registry/"+repo, "image left out: its registry is not in PAINDASH_REGISTRY_ALLOW, or is local to the pod", "image", repo)
	}
	if n := res.skipped[SkippedInvalid]; n > 0 {
		t.warnOnce("invalid", "containers left out: their image is not an OCI reference", "containers", n)
	}
	t.skipped.Store(&res.skipped)
	t.cronPods = res.cronPods
	t.cronJobs = map[model.WorkloadRef]bool{}
	for _, s := range series[5] {
		t.cronJobs[model.WorkloadRef{Cluster: s[t.clusterLabel()], Namespace: s["namespace"], Kind: "CronJob", Name: s["cronjob"]}] = true
	}
	for i := range cs {
		e := model.ExposureNone
		for _, pod := range cs[i].pods { // replicas could differ during a rollout
			e = model.WiderExposure(e, exposure[pod])
		}
		cs[i].Exposure = e
	}
	return stripPodKeys(cs), nil
}

// exposure maps each pod to its exposure: Ingresses (by class), Traefik
// IngressRoute entrypoints, Gateways and LoadBalancer Services give a level per Service,
// EndpointSlices name the pods behind each Service, and Endpoints (the default
// of kube-state-metrics before v2.18.0) give their IPs, mapped back to pods
// with kube_pod_info.
func (t *Prometheus) exposure(ctx context.Context, sel string) (map[objKey]string, error) {
	cl := t.clusterLabel()
	queries := []string{"kube_service_status_load_balancer_ingress", "kube_endpoint_address", "kube_pod_info", "kube_ingress_info", "kube_ingress_path", "kube_endpointslice_endpoints"}
	var entrypoints, routes []map[string]string
	for _, kind := range []string{"ingressroute", "ingressroutetcp", "ingressrouteudp"} {
		queries = append(queries, "kube_traefik_"+kind+"_entrypoint", "kube_traefik_"+kind+"_service")
	}
	series := map[string][]map[string]string{}
	for _, metric := range queries {
		res, err := t.query(ctx, metric+sel)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", metric, err)
		}
		// HTTP and TCP routes can share a name: key them by kind too.
		kind := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(metric, "kube_traefik_"), "_entrypoint"), "_service")
		for _, m := range res {
			m["ingressroute"] = kind + "/" + m["ingressroute"]
		}
		switch {
		case strings.HasSuffix(metric, "_entrypoint"):
			entrypoints = append(entrypoints, res...)
		case strings.HasSuffix(metric, "_service") && strings.HasPrefix(metric, "kube_traefik_"):
			routes = append(routes, res...)
		default:
			series[metric] = res
		}
	}
	lbs, endpoints, pods := series[queries[0]], series[queries[1]], series[queries[2]]
	ingresses, paths, sliceEndpoints := series[queries[3]], series[queries[4]], series[queries[5]]
	// "none" is only trusted where routes can be followed to pods: a cluster
	// with routes but neither EndpointSlice nor Endpoints series (resources
	// left out of kube-state-metrics) would show every workload unexposed.
	svcLevel, gatewayRoutes, err := t.gatewayRoutes(ctx, sel, pods) // (cluster, namespace, service)
	if err != nil {
		return nil, err
	}
	routed, joined := clusters(cl, entrypoints, paths, lbs, gatewayRoutes), clusters(cl, endpoints, sliceEndpoints)
	t.exposureAvailable = len(routed) > 0
	for c := range routed {
		if !joined[c] {
			t.exposureAvailable = false
			t.warnOnce("cluster/"+c, "exposure unavailable: routes but no kube_endpointslice_endpoints or kube_endpoint_address series: enable the endpointslices resource of kube-state-metrics", "cluster", c)
		}
	}

	routeLevel := map[objKey]string{} // (cluster, namespace, kind/ingressroute)
	for _, e := range entrypoints {
		k := objKey{e[cl], e["namespace"], e["ingressroute"]}
		routeLevel[k] = model.WiderExposure(routeLevel[k], t.entrypointExposure(e["entrypoint"]))
	}
	if svcLevel == nil {
		svcLevel = map[objKey]string{}
	}
	for _, r := range routes {
		if kind := r["service_kind"]; kind != "" && kind != "Service" {
			continue // TraefikService and the like
		}
		lvl, ok := routeLevel[objKey{r[cl], r["namespace"], r["ingressroute"]}]
		if !ok {
			continue
		}
		ns := r["service_namespace"]
		if ns == "" {
			ns = r["namespace"]
		}
		k := objKey{r[cl], ns, r["service"]}
		svcLevel[k] = model.WiderExposure(svcLevel[k], lvl)
	}
	ingressLevel := map[objKey]string{} // (cluster, namespace, ingress)
	for _, i := range ingresses {
		ingressLevel[objKey{i[cl], i["namespace"], i["ingress"]}] = t.ingressClassExposure(i["ingressclass"])
	}
	for _, p := range paths {
		if p["service_name"] == "" {
			continue // resource backend
		}
		lvl, ok := ingressLevel[objKey{p[cl], p["namespace"], p["ingress"]}]
		if !ok {
			lvl = t.ingressClassExposure("")
		}
		k := objKey{p[cl], p["namespace"], p["service_name"]}
		svcLevel[k] = model.WiderExposure(svcLevel[k], lvl)
	}
	for _, lb := range lbs {
		k := objKey{lb[cl], lb["namespace"], lb["service"]}
		svcLevel[k] = model.WiderExposure(svcLevel[k], t.loadBalancerExposure(lb["ip"], lb["hostname"]))
	}
	out := map[objKey]string{}
	// An EndpointSlice names its pods, host network ones included. Its
	// hostname, serving and terminating labels are wrong before
	// kube-state-metrics v2.20.0: unused.
	byBase := map[objKey]string{} // (cluster, namespace, slice name base); long names can share a base, the widest wins
	for k, lvl := range svcLevel {
		b := objKey{k.cluster, k.namespace, sliceBase(k.name)}
		byBase[b] = model.WiderExposure(byBase[b], lvl)
	}
	for _, e := range sliceEndpoints {
		m := sliceNameRe.FindStringSubmatch(e["endpointslice"])
		if e["targetref_kind"] != "Pod" || m == nil {
			continue
		}
		// Before v2.11.0 the slice series have no namespace label (a scrape
		// can then add kube-state-metrics' own): the pod's is the Service's.
		ns := cmpOr(e["targetref_namespace"], e["namespace"])
		if lvl, ok := byBase[objKey{e[cl], ns, m[1]}]; ok {
			pod := objKey{e[cl], ns, e["targetref_name"]}
			out[pod] = model.WiderExposure(out[pod], lvl)
		}
	}
	// Endpoints only give IPs: host network pods share their node's and
	// cannot be told apart.
	podByIP := map[[2]string]objKey{}
	for _, p := range pods {
		if p["pod_ip"] == "" || p["host_network"] == "true" {
			continue
		}
		podByIP[[2]string{p[cl], p["pod_ip"]}] = objKey{p[cl], p["namespace"], p["pod"]}
	}
	for _, e := range endpoints {
		lvl, ok := svcLevel[objKey{e[cl], e["namespace"], e["endpoint"]}]
		if !ok {
			continue
		}
		if pod, ok := podByIP[[2]string{e[cl], e["ip"]}]; ok {
			out[pod] = model.WiderExposure(out[pod], lvl)
		}
	}
	return out, nil
}

// ingressClassExposure classifies an Ingress class.
func (t *Prometheus) ingressClassExposure(class string) string {
	if lvl, ok := t.IngressClasses[class]; ok {
		return lvl
	}
	if internalClassRe.MatchString(class) {
		return model.ExposureInternal
	}
	if strings.Contains(class, "internal") || strings.Contains(class, "private") {
		t.warnOnce("class/"+class, "unclassified Ingress class, treated as internet-facing: set PAINDASH_INGRESS_CLASSES", "class", class)
	}
	return model.ExposureInternet
}

var (
	// By convention, like the Traefik entrypoints. A name that only contains
	// the word ("internal-tools") says what it serves, not who can reach it.
	internalClassRe = regexp.MustCompile(`^(.+-)?(internal|int|private)$`)
	// AWS puts "internal-" in front of the name of internal Classic and
	// Application Load Balancers, and refuses names that start with it.
	awsInternalRe = regexp.MustCompile(`^internal-[^.]+(\.[a-z0-9-]+)?\.elb(\.[a-z0-9-]+)?\.amazonaws\.(com|com\.cn|eu)$`)
	// <name>.<region>.elb.amazonaws.com without it: an internet-facing one. The
	// hostnames of Network Load Balancers (<name>.elb.<region>...) do not say.
	awsPublicRe = regexp.MustCompile(`^[^.]+\.[a-z0-9-]+\.elb\.amazonaws\.(com|com\.cn|eu)$`)
)

// loadBalancerExposure classifies an address of a LoadBalancer Service or of a
// Gateway. A hostname often does not say, and is then taken for internet-facing.
func (t *Prometheus) loadBalancerExposure(ip, hostname string) (lvl string) {
	addr, err := netip.ParseAddr(ip)
	hostname = strings.ToLower(hostname)
	for pattern, l := range t.LoadBalancers {
		if matchAddress(pattern, addr, hostname) {
			lvl = model.WiderExposure(cmpOr(lvl, model.ExposureNone), l)
		}
	}
	switch {
	case lvl != "":
		return lvl
	case err == nil && addr.Unmap().IsPrivate(), err != nil && awsInternalRe.MatchString(hostname):
		return model.ExposureInternal
	case err != nil && hostname != "" && !awsPublicRe.MatchString(hostname):
		t.warnOnce("lb/"+hostname, "unclassified load balancer, treated as internet-facing: set PAINDASH_LOAD_BALANCERS if it is internal", "hostname", hostname)
	}
	return model.ExposureInternet
}

// matchAddress tells whether a pattern (IP, CIDR or hostname with wildcards)
// covers a load balancer.
func matchAddress(pattern string, addr netip.Addr, hostname string) bool {
	if p, err := netip.ParsePrefix(pattern); err == nil {
		return p.Contains(addr.Unmap())
	}
	if a, err := netip.ParseAddr(pattern); err == nil {
		return a == addr.Unmap()
	}
	ok, _ := path.Match(strings.ToLower(pattern), hostname)
	return ok && hostname != ""
}

// ParseLevels reads exposures given as "name=internet,other=internal".
func ParseLevels(list []string) (map[string]string, error) {
	levels := map[string]string{}
	for _, kv := range list {
		name, lvl, _ := strings.Cut(kv, "=")
		if name == "" || lvl != model.ExposureInternet && lvl != model.ExposureInternal {
			return nil, fmt.Errorf("%q: want name=internet or name=internal", kv)
		}
		if _, err := path.Match(name, ""); err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		levels[name] = lvl
	}
	return levels, nil
}

func (t *Prometheus) envLabel() string {
	if t.EnvLabel == "" {
		return "env"
	}
	return t.EnvLabel
}

func (t *Prometheus) clusterLabel() string {
	if t.ClusterLabel == "" {
		return "cluster"
	}
	return t.ClusterLabel
}

func (t *Prometheus) query(ctx context.Context, q string) ([]map[string]string, error) {
	// partial_response=false (Thanos): if a store is down we skip this sync
	// instead of believing a whole cluster stopped running. Prometheus ignores it.
	u := strings.TrimRight(t.URL, "/") + "/api/v1/query?" + url.Values{
		"query":            {q},
		"dedup":            {"true"},
		"partial_response": {"false"},
	}.Encode()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	for name, value := range t.Headers {
		req.Header.Set(name, value)
	}
	if t.BearerTokenFile != "" {
		token, err := os.ReadFile(t.BearerTokenFile)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	client := t.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && !strings.Contains(resp.Header.Get("Content-Type"), "json") {
		// Not Prometheus answering: an authenticating proxy's 401 or 403
		// says why in its body.
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("HTTP %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var body struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode (HTTP %d): %w", resp.StatusCode, err)
	}
	if body.Status != "success" {
		return nil, fmt.Errorf("prometheus: %s", body.Error)
	}
	out := make([]map[string]string, len(body.Data.Result))
	for i, r := range body.Data.Result {
		m := r.Metric
		if m[t.envLabel()] == "" && t.DefaultEnv != "" {
			m[t.envLabel()] = t.DefaultEnv
		}
		if m[t.clusterLabel()] == "" {
			m[t.clusterLabel()] = cmpOr(t.DefaultCluster, "default")
		}
		out[i] = m
	}
	return out, nil
}

// NewClient returns a client for the Prometheus API that trusts the PEM
// certificates of caFile on top of the system ones.
func NewClient(caFile string) (*http.Client, error) {
	client := &http.Client{Timeout: time.Minute}
	if caFile == "" {
		return client, nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no PEM certificate", caFile)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots}
	client.Transport = tr
	return client, nil
}

// entrypointExposure classifies a Traefik entrypoint.
func (t *Prometheus) entrypointExposure(ep string) string {
	public := t.PublicEntrypoints
	if len(public) == 0 {
		public = []string{"web", "websecure"}
	}
	switch {
	case slices.Contains(public, ep):
		return model.ExposureInternet
	case strings.HasSuffix(ep, "-internal") || strings.HasSuffix(ep, "-int"):
		return model.ExposureInternal
	}
	t.warnOnce("entrypoint/"+ep, "unclassified Traefik entrypoint, treated as internet-facing: set PAINDASH_PUBLIC_ENTRYPOINTS", "entrypoint", ep)
	return model.ExposureInternet
}

// warnOnce logs a warning the first time key is seen.
func (t *Prometheus) warnOnce(key, msg string, args ...any) {
	if t.warned == nil {
		t.warned = map[string]bool{}
	}
	if !t.warned[key] && t.Log != nil && len(t.warned) < 200 { // the keys come from the metrics
		t.warned[key] = true
		t.Log.Warn(msg, args...)
	}
}

// clusters lists the clusters that have series.
func clusters(clusterLabel string, series ...[]map[string]string) map[string]bool {
	m := map[string]bool{}
	for _, s := range series {
		for _, x := range s {
			m[x[clusterLabel]] = true
		}
	}
	return m
}

// sliceBase is the generateName prefix of a Service's EndpointSlices, as the
// apiserver cuts it to keep room for 5 random characters in 63.
func sliceBase(service string) string {
	b := service + "-"
	return b[:min(len(b), 58)]
}

type objKey struct{ cluster, namespace, name string }

type owner struct{ kind, name string }

func ownerMap(series []map[string]string, clusterLabel, nameLabel string) map[objKey]owner {
	m := map[objKey]owner{}
	for _, s := range series {
		kind := s["owner_kind"]
		if kind == "" || kind == "<none>" {
			continue
		}
		k := objKey{s[clusterLabel], s["namespace"], s[nameLabel]}
		// Prefer the controller owner when an object has several.
		if _, seen := m[k]; seen && s["owner_is_controller"] != "true" {
			continue
		}
		m[k] = owner{kind, s["owner_name"]}
	}
	return m
}

// Controller-made names, to find the owner of a ReplicaSet or Job that is not
// exported: deleted before its pods, or not scraped yet when they start.
var (
	// <deployment>-<pod-template-hash>, in the "safe" alphabet of
	// k8s.io/apimachinery's rand.SafeEncodeString.
	rsNameRe = regexp.MustCompile(`^(.+)-[bcdfghjklmnpqrstvwxz2456789]{6,10}$`)
	// <cronjob>-<scheduled time in minutes>.
	jobNameRe = regexp.MustCompile(`^(.+)-[0-9]{8,}$`)
	// sliceBase(<service>) and 5 random characters of the same alphabet.
	sliceNameRe = regexp.MustCompile(`^(.+)[bcdfghjklmnpqrstvwxz2456789]{5}$`)
)

// exported lists the objects that have a series, owned or not.
func exported(series []map[string]string, clusterLabel, nameLabel string) map[objKey]bool {
	m := map[objKey]bool{}
	for _, s := range series {
		m[objKey{s[clusterLabel], s["namespace"], s[nameLabel]}] = true
	}
	return m
}

// resolution is what the series of kube-state-metrics say.
type resolution struct {
	containers []resolved
	cronPods   map[model.WorkloadRef]map[string]bool // containers of the CronJobs that have pods, started or not
	skipped    map[string]int
}

// resolve turns kube-state-metrics series into containers attributed to their
// top-level workload: Pod -> ReplicaSet -> Deployment, Pod -> Job -> CronJob.
func resolve(containers, podOwners, rsOwners, jobOwners []map[string]string, envLabel, clusterLabel string) resolution {
	pods := ownerMap(podOwners, clusterLabel, "pod")
	rss := ownerMap(rsOwners, clusterLabel, "replicaset")
	jobs := ownerMap(jobOwners, clusterLabel, "job_name")
	rsSeen := exported(rsOwners, clusterLabel, "replicaset")
	jobSeen := exported(jobOwners, clusterLabel, "job_name")

	seen := map[string]int{}
	var out []resolved
	cronPods, skipped := map[model.WorkloadRef]map[string]bool{}, map[string]int{SkippedNoDigest: 0, SkippedInvalid: 0, SkippedRegistry: 0}
	for _, s := range containers {
		digest, ref, why := parseImageID(s["image_id"], s["image_spec"])
		c := model.Container{
			Env:       s[envLabel],
			Container: s["container"],
			Image:     s["image_spec"],
			Ref:       ref,
			Digest:    digest,
		}
		c.Cluster, c.Namespace = s[clusterLabel], s["namespace"]
		c.Kind, c.Name = "Pod", s["pod"]
		pk := objKey{c.Cluster, c.Namespace, s["pod"]}
		if c.Image == "" {
			c.Image = ref
		}
		if o, ok := pods[objKey{c.Cluster, c.Namespace, c.Name}]; ok {
			c.Kind, c.Name = o.kind, o.name
			switch o.kind {
			case "ReplicaSet":
				k := objKey{c.Cluster, c.Namespace, o.name}
				if p, ok := rss[k]; ok {
					c.Kind, c.Name = p.kind, p.name
				} else if m := rsNameRe.FindStringSubmatch(o.name); m != nil && !rsSeen[k] {
					c.Kind, c.Name = "Deployment", m[1]
				}
			case "Job":
				k := objKey{c.Cluster, c.Namespace, o.name}
				if p, ok := jobs[k]; ok {
					c.Kind, c.Name = p.kind, p.name
				} else if m := jobNameRe.FindStringSubmatch(o.name); m != nil && !jobSeen[k] {
					c.Kind, c.Name = "CronJob", m[1]
				}
			}
		}
		if c.Kind == "CronJob" {
			if cronPods[c.WorkloadRef] == nil {
				cronPods[c.WorkloadRef] = map[string]bool{}
			}
			cronPods[c.WorkloadRef][c.Container] = true
		}
		if why != "" {
			skipped[why]++
		}
		if digest == "" {
			continue // container not started yet, or left out
		}
		if i, ok := seen[c.Key()]; ok {
			out[i].pods = append(out[i].pods, pk)
		} else {
			seen[c.Key()] = len(out)
			out = append(out, resolved{Container: c, pods: []objKey{pk}})
		}
	}
	return resolution{out, cronPods, skipped}
}

// resolved is a container with the pods running it, to attach exposure.
type resolved struct {
	model.Container
	pods []objKey
}

func stripPodKeys(rs []resolved) []model.Container {
	out := make([]model.Container, len(rs))
	for i, r := range rs {
		out[i] = r.Container
	}
	return out
}

// Tag returns a short human label for an image reference: its tag, or a
// shortened digest.
func Tag(image string) string {
	if i := strings.LastIndex(image, "@sha256:"); i >= 0 {
		d := image[i+len("@sha256:"):]
		if len(d) > 12 {
			d = d[:12]
		}
		repo := image[:i]
		if t := tagOf(repo); t != "" {
			return t
		}
		return "sha256:" + d
	}
	if t := tagOf(image); t != "" {
		return t
	}
	return image
}

func tagOf(ref string) string {
	slash := strings.LastIndex(ref, "/")
	if colon := strings.LastIndex(ref, ":"); colon > slash {
		return ref[colon+1:]
	}
	return ""
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/n0cl0ud/paindash/internal/model"
)

// routes is what leads to what in the clusters. A Service has its name as key,
// anything else its kind too ("HTTPProxy/shop"): a route can lead to Services,
// and to other routes.
type routes struct {
	level map[objKey]string
	leads map[objKey][]objKey
}

func newRoutes() *routes {
	return &routes{level: map[objKey]string{}, leads: map[objKey][]objKey{}}
}

// enter tells that k is reached from there.
func (r *routes) enter(k objKey, lvl string) {
	r.level[k] = model.WiderExposure(r.level[k], lvl)
}

// lead tells that who reaches from also reaches what it names, an object of its
// namespace unless told otherwise.
func (r *routes) lead(from objKey, namespace, kind, name string) {
	if to, ok := target(from.cluster, cmpOr(namespace, from.namespace), kind, name); ok {
		r.leads[from] = append(r.leads[from], to)
	}
}

// spread gives each object the widest level of those that lead to it.
func (r *routes) spread() {
	queue := make([]objKey, 0, len(r.level))
	for k := range r.level {
		queue = append(queue, k)
	}
	for len(queue) > 0 { // ends, cycles included: a level only widens
		k := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, to := range r.leads[k] {
			if lvl := model.WiderExposure(r.level[to], r.level[k]); lvl != r.level[to] {
				r.level[to] = lvl
				queue = append(queue, to)
			}
		}
	}
}

// target is the key of what a route names.
func target(cluster, namespace, kind, name string) (objKey, bool) {
	switch kind {
	// A ServiceImport has the name of the Services that it stands for. A
	// Hostname is the one of a Service, for Istio.
	case "", "Service", "ServiceImport", "Hostname":
		ns, svc, ok := serviceName(name, namespace)
		return objKey{cluster, ns, svc}, ok
	}
	if ns, n, ok := strings.Cut(name, "/"); ok {
		namespace, name = ns, n
	}
	return objKey{cluster, namespace, kind + "/" + name}, name != ""
}

// serviceName reads the ways to name a Service: "shop", "ns/shop", "shop.ns",
// "shop.ns.svc.cluster.local", as a host with a port or as a URL.
func serviceName(name, namespace string) (ns, service string, ok bool) {
	host := strings.ToLower(name)
	if _, rest, isURL := strings.Cut(host, "://"); isURL {
		host, _, _ = strings.Cut(rest, "/")
	} else if ns, rest, isPath := strings.Cut(host, "/"); isPath {
		namespace, host = ns, rest
	}
	host, _, _ = strings.Cut(host, ":")
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	switch {
	case labels[0] == "", len(labels) > 2 && labels[2] != "svc":
		return "", "", false // outside of the cluster
	case len(labels) > 1:
		return labels[1], labels[0], true
	}
	return namespace, labels[0], true
}

// Any other router than those that paindash knows by name is read from series
// with these names, that the custom resource configuration of kube-state-metrics
// can write for any resource: see deploy/kube-state-metrics.yaml.
const routeMetrics = "paindash_route_"

// knativeIngress is the group of the resource that Knative gives to its gateways.
const knativeIngress = "networking.internal.knative.dev"

// customRoutes adds the routes of the paindash_route_* series: "entry" says that
// one is reached from outside, "address" where, "to" what it leads to. It
// returns the entries, and those that something else in the cluster made.
func (t *Prometheus) customRoutes(ctx context.Context, sel string, r *routes, inside insideAddresses) (entries []map[string]string, owned map[objKey]string, err error) {
	series, err := t.query(ctx, named(routeMetrics, sel))
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", routeMetrics, err)
	}
	cl := t.clusterLabel()
	addresses := map[objKey][]string{}
	for _, s := range series {
		metric := metricName(s, routeMetrics)
		kind := cmpOr(s["kind"], s["customresource_kind"])
		k := objKey{s[cl], s["namespace"], kind + "/" + s["route"]}
		switch {
		case metric == "entry":
			s["kind"] = kind
			entries = append(entries, s)
		case strings.HasPrefix(metric, "address"):
			for _, a := range []string{s["ip"], s["hostname"]} {
				if a != "" {
					addresses[k] = append(addresses[k], a)
				}
			}
		case strings.HasPrefix(metric, "to"), strings.HasPrefix(metric, "more"):
			if strings.HasPrefix(metric, "more") {
				t.warnOnce("more/"+k.namespace+"/"+k.name, "a route has more rules than kube-state-metrics exports: what only the others lead to counts as not exposed", "namespace", k.namespace, "route", k.name)
			}
			r.lead(k, s["to_namespace"], s["to_kind"], s["to"])
			if s["customresource_group"] == knativeIngress && s["to"] != "" {
				// The Service of a revision can lead to the activator of Knative,
				// that asks the pods through this one.
				r.lead(k, s["to_namespace"], "", s["to"]+"-private")
			}
		}
	}
	owned = map[objKey]string{}
	for _, e := range entries {
		k := objKey{e[cl], e["namespace"], e["kind"] + "/" + e["route"]}
		class := cmpOr(e["class"], cmpOr(e["class_annotation"], e["kind"]))
		if gw := e["gateway"]; gw == "mesh" {
			continue // the sidecars of Istio: from inside of the cluster
		} else if gw != "" {
			class = gw
			if !strings.Contains(gw, "/") {
				class = e["namespace"] + "/" + gw
			}
		}
		lvl := t.entryExposure(t.IngressClasses, "PAINDASH_INGRESS_CLASSES", class, k.cluster, addresses[k], r, inside)
		made := false
		for label, v := range e {
			made = made || strings.HasPrefix(label, "owner") && v != ""
		}
		if made {
			owned[k] = model.WiderExposure(owned[k], lvl)
		} else {
			r.enter(k, lvl)
		}
	}
	return entries, owned, nil
}

// openShiftRoutes adds the Routes of OpenShift, from the series that its own
// monitoring has. The name of the router tells who reaches them, as the class of
// an Ingress.
func (t *Prometheus) openShiftRoutes(ctx context.Context, sel string, r *routes) ([]map[string]string, error) {
	infos, err := t.query(ctx, "openshift_route_info"+sel)
	if err != nil || len(infos) == 0 {
		return nil, err
	}
	statuses, err := t.query(ctx, "openshift_route_status"+sel)
	if err != nil {
		return nil, err
	}
	cl := t.clusterLabel()
	routers := map[objKey][]string{}
	for _, s := range statuses {
		k := objKey{s[cl], s["namespace"], "openshift/" + s["route"]}
		routers[k] = append(routers[k], s["router_name"])
	}
	for _, i := range infos {
		k := objKey{i[cl], i["namespace"], "openshift/" + i["route"]}
		if len(routers[k]) == 0 {
			r.enter(k, t.ingressClassExposure(""))
		}
		for _, router := range routers[k] {
			r.enter(k, t.ingressClassExposure(router))
		}
		r.lead(k, "", i["to_kind"], i["to_name"])
	}
	return infos, nil
}

// openServices adds the Services that are reached without a route: on an
// address of a load balancer, on external IPs, or on a port of the nodes.
func (t *Prometheus) openServices(ctx context.Context, sel string, r *routes, pods []map[string]string) (open []map[string]string, err error) {
	cl := t.clusterLabel()
	for _, q := range []struct{ metric, ip, hostname string }{
		{"kube_service_status_load_balancer_ingress", "ip", "hostname"},
		{"kube_service_spec_external_ip", "external_ip", ""},
	} {
		services, err := t.query(ctx, q.metric+sel)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", q.metric, err)
		}
		for _, s := range services {
			r.enter(objKey{s[cl], s["namespace"], s["service"]}, t.loadBalancerExposure(s[q.ip], s[q.hostname]))
		}
		open = append(open, services...)
	}
	if t.NodePorts == model.ExposureNone {
		return open, nil
	}
	services, err := t.query(ctx, with(`type="NodePort"`, "kube_service_spec_type", sel))
	if err != nil {
		return nil, fmt.Errorf("kube_service_spec_type: %w", err)
	}
	if len(services) == 0 {
		return open, nil
	}
	nodes := map[string]string{} // the widest level of the nodes of each cluster
	if t.NodePorts == "" {
		addresses, err := t.query(ctx, "kube_node_status_addresses"+sel)
		if err != nil {
			return nil, fmt.Errorf("kube_node_status_addresses: %w", err)
		}
		add := func(cluster, ip string) {
			if _, err := netip.ParseAddr(ip); err == nil {
				nodes[cluster] = model.WiderExposure(nodes[cluster], t.loadBalancerExposure(ip, ""))
			}
		}
		for _, a := range addresses {
			add(a[cl], a["address"])
		}
		for _, p := range pods {
			add(p[cl], p["host_ip"])
		}
	}
	for _, s := range services {
		r.enter(objKey{s[cl], s["namespace"], s["service"]}, cmpOr(t.NodePorts, cmpOr(nodes[s[cl]], model.ExposureInternet)))
	}
	return append(open, services...), nil
}

// insideAddresses has, as (cluster, IP), the addresses of the Services, the pods
// and the nodes: a Gateway without a load balancer has one of them.
type insideAddresses map[[2]string]bool

// has tells whether an address is one of the cluster, or could be: when the
// cluster has no series of its Services.
func (in insideAddresses) has(cluster string, addr netip.Addr) bool {
	return !in[[2]string{cluster, ""}] || in[[2]string{cluster, addr.Unmap().String()}]
}

func (t *Prometheus) insideAddresses(ctx context.Context, sel string, pods []map[string]string) (insideAddresses, error) {
	services, err := t.query(ctx, "kube_service_info"+sel)
	if err != nil {
		return nil, fmt.Errorf("kube_service_info: %w", err)
	}
	cl := t.clusterLabel()
	inside := insideAddresses{}
	add := func(cluster, ip string) {
		if addr, err := netip.ParseAddr(ip); err == nil {
			inside[[2]string{cluster, addr.Unmap().String()}] = true
		}
	}
	for _, s := range services {
		inside[[2]string{s[cl], ""}] = true
		add(s[cl], s["cluster_ip"])
	}
	for _, p := range pods {
		add(p[cl], p["pod_ip"])
		add(p[cl], p["host_ip"])
	}
	return inside, nil
}

// entryExposure classifies a Gateway, or a route that has none: internet-facing
// when its class is listed so, else by the addresses that it was given, as the
// ones of a LoadBalancer Service. Whoever writes a Gateway can ask for a public
// one, whatever its class: that one only decides, listed or named as the one of
// an Ingress, when there is no address, or one of the cluster.
func (t *Prometheus) entryExposure(classes map[string]string, setting, class, cluster string, addresses []string, r *routes, inside insideAddresses) string {
	listed := classes[class]
	if listed == model.ExposureInternet {
		return listed
	}
	lvl, unsure := model.ExposureNone, len(addresses) == 0
	for _, a := range addresses {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			// The name of a Service: who reaches it is known when it has a load
			// balancer.
			ns, svc, ok := serviceName(a, "")
			if ok && strings.Contains(strings.ToLower(a)+".", "."+ns+".svc.") && !t.listedAddress(netip.Addr{}, a) {
				if l := r.level[objKey{cluster, ns, svc}]; model.ExposureRank(l) > model.ExposureRank(model.ExposureNone) {
					lvl = model.WiderExposure(lvl, l)
				} else {
					unsure = true
				}
				continue
			}
			lvl = model.WiderExposure(lvl, t.loadBalancerExposure("", a))
			continue
		}
		l := t.loadBalancerExposure(a, "")
		if l == model.ExposureInternal && !t.listedAddress(addr, "") && inside.has(cluster, addr) {
			// Not a load balancer's when it is one of the cluster: what stands
			// in front of it is not known.
			unsure = true
			continue
		}
		lvl = model.WiderExposure(lvl, l)
	}
	if !unsure {
		return lvl
	}
	if listed == model.ExposureInternal || internalClassRe.MatchString(class[strings.LastIndex(class, "/")+1:]) {
		return model.WiderExposure(lvl, model.ExposureInternal)
	}
	t.warnOnce("class/"+setting+"/"+class, "routes whose addresses do not tell who reaches them, treated as internet-facing: set "+setting+" if they are internal", "class", class)
	return model.ExposureInternet
}

// listedAddress tells whether PAINDASH_LOAD_BALANCERS covers an address.
func (t *Prometheus) listedAddress(addr netip.Addr, hostname string) bool {
	for pattern := range t.LoadBalancers {
		if matchAddress(pattern, addr, strings.ToLower(hostname)) {
			return true
		}
	}
	return false
}

// named selects the series whose names start with a prefix.
func named(prefix, sel string) string { return with(fmt.Sprintf(`__name__=~%q`, prefix+".+"), "", sel) }

// metricName is what tells a series from the others with its prefix.
// kube-state-metrics wants "_info" at the end of the names.
func metricName(s map[string]string, prefix string) string {
	return strings.TrimSuffix(strings.TrimPrefix(s["__name__"], prefix), "_info")
}

// with adds a matcher to a selector.
func with(matcher, metric, sel string) string {
	matchers := slices.DeleteFunc([]string{matcher, strings.Trim(sel, "{}")}, func(s string) bool { return s == "" })
	return metric + "{" + strings.Join(matchers, ",") + "}"
}

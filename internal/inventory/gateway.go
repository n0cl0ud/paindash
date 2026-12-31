package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/n0cl0ud/paindash/internal/model"
)

// The Gateway API has no series of its own in kube-state-metrics: these come
// from the custom resource configuration of deploy/README.md. One query for
// all, by the start of their names.
const gatewayMetrics = "kube_gatewayapi_"

// gatewayRoutes gives each Service that a route of the Gateway API leads to the
// exposure of the Gateways of that route. routed lists what attaches the routes
// to them: the clusters where there are some.
func (t *Prometheus) gatewayRoutes(ctx context.Context, sel string, pods []map[string]string) (levels map[objKey]string, routed []map[string]string, err error) {
	named := fmt.Sprintf(`{__name__=~%q`, gatewayMetrics+".+")
	if sel == "" {
		named += "}"
	} else {
		named += "," + sel[1:]
	}
	series, err := t.query(ctx, named)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", gatewayMetrics, err)
	}
	cl := t.clusterLabel()
	classes, addresses := map[objKey]string{}, map[objKey][]string{} // of the Gateways
	sets := map[objKey]objKey{}                                      // the Gateway of each ListenerSet
	var backends []map[string]string
	private := false
	for _, s := range series {
		name := strings.TrimPrefix(s["__name__"], gatewayMetrics)
		kind, metric, _ := strings.Cut(name, "_")
		switch gw := (objKey{s[cl], s["namespace"], s["gateway"]}); {
		case name == "gateway_info":
			classes[gw] = s["gatewayclass"]
		case name == "gateway_address":
			addresses[gw] = append(addresses[gw], s["value"])
			addr, err := netip.ParseAddr(s["value"])
			private = private || err == nil && addr.Unmap().IsPrivate()
		case name == "listenerset_info":
			sets[objKey{s[cl], s["namespace"], s["listenerset"]}] = objKey{s[cl], cmpOr(s["parent_namespace"], s["namespace"]), s["parent_name"]}
		case metric == "parent" && s["parent_kind"] != "Service": // that is the route of a mesh, inside of the cluster
			s["route"] = kind + "/" + s["route"] // two kinds can share a name
			routed = append(routed, s)
		// One name by rule, as two can have the same backends. A mirror gets a
		// copy of the requests: whoever reaches the route sends it what they want.
		case strings.HasPrefix(metric, "rule_"), strings.HasPrefix(metric, "mirror_"):
			s["route"] = kind + "/" + s["route"]
			backends = append(backends, s)
			if s["mirror"] != "" { // of that backend only
				backends = append(backends, map[string]string{cl: s[cl], "namespace": s["namespace"], "route": s["route"],
					"service": s["mirror"], "service_namespace": s["mirror_namespace"], "service_kind": s["mirror_kind"]})
			}
		}
	}
	if len(routed) == 0 {
		return nil, nil, nil
	}
	var inside map[[2]string]bool
	if private {
		if inside, err = t.addressesInside(ctx, sel, pods); err != nil {
			return nil, nil, err
		}
	}

	routes := map[objKey]string{} // (cluster, namespace, kind/route)
	for _, p := range routed {
		gw := objKey{p[cl], cmpOr(p["parent_namespace"], p["namespace"]), p["parent_name"]}
		kind := p["parent_kind"]
		if set, ok := sets[gw]; ok && kind == "ListenerSet" {
			gw, kind = set, "Gateway"
		}
		lvl := model.ExposureInternet
		if kind == "" || kind == "Gateway" {
			lvl = t.gatewayExposure(gw.cluster, classes[gw], addresses[gw], inside)
		} else {
			t.warnOnce("parent/"+kind, "routes whose Gateway is not known, treated as internet-facing", "parent", kind)
		}
		k := objKey{p[cl], p["namespace"], p["route"]}
		routes[k] = model.WiderExposure(routes[k], lvl)
	}
	levels = map[objKey]string{}
	for _, b := range backends {
		if kind := b["service_kind"]; kind != "" && kind != "Service" {
			continue // the backend of an extension
		}
		if lvl, ok := routes[objKey{b[cl], b["namespace"], b["route"]}]; ok {
			k := objKey{b[cl], cmpOr(b["service_namespace"], b["namespace"]), b["service"]}
			levels[k] = model.WiderExposure(levels[k], lvl)
		}
	}
	return levels, routed, nil
}

// gatewayExposure classifies a Gateway: internet-facing when its class is listed
// so, else by the addresses that it was given, as the ones of a LoadBalancer
// Service. Whoever writes a Gateway can ask for a public one, whatever its class:
// that one only decides, listed or named as the one of an Ingress, when there is
// no address, or one of the cluster.
func (t *Prometheus) gatewayExposure(cluster, class string, addresses []string, inside map[[2]string]bool) string {
	listed := t.GatewayClasses[class]
	if listed == model.ExposureInternet {
		return listed
	}
	lvl, unsure := model.ExposureNone, len(addresses) == 0
	for _, a := range addresses {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			lvl = model.WiderExposure(lvl, t.loadBalancerExposure("", a))
			continue
		}
		l := t.loadBalancerExposure(a, "")
		if l == model.ExposureInternal && !t.listedAddress(addr) && (!inside[[2]string{cluster, ""}] || inside[[2]string{cluster, addr.Unmap().String()}]) {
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
	if listed == model.ExposureInternal || internalClassRe.MatchString(class) {
		return model.WiderExposure(lvl, model.ExposureInternal)
	}
	t.warnOnce("gatewayclass/"+class, "Gateways whose addresses do not tell who reaches them, treated as internet-facing: set PAINDASH_GATEWAY_CLASSES if they are internal", "class", class)
	return model.ExposureInternet
}

// listedAddress tells whether PAINDASH_LOAD_BALANCERS covers an address.
func (t *Prometheus) listedAddress(addr netip.Addr) bool {
	for pattern := range t.LoadBalancers {
		if matchAddress(pattern, addr, "") {
			return true
		}
	}
	return false
}

// addressesInside lists, as (cluster, IP), the addresses of the Services, the
// pods and the nodes: a Gateway without a load balancer has one of them.
// (cluster, "") tells that the ones of a cluster are known.
func (t *Prometheus) addressesInside(ctx context.Context, sel string, pods []map[string]string) (map[[2]string]bool, error) {
	services, err := t.query(ctx, "kube_service_info"+sel)
	if err != nil {
		return nil, fmt.Errorf("kube_service_info: %w", err)
	}
	cl := t.clusterLabel()
	inside := map[[2]string]bool{}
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

package inventory

import (
	"context"
	"fmt"
	"strings"

	"github.com/n0cl0ud/paindash/internal/model"
)

// The Gateway API has no series of its own in kube-state-metrics: these come
// from the custom resource configuration of deploy/kube-state-metrics.yaml. One query for
// all, by the start of their names.
const gatewayMetrics = "kube_gatewayapi_"

// The IngressRoutes of Traefik come from the same configuration.
const traefikMetrics = "kube_traefik_"

// gatewayRoutes adds the routes of the Gateway API, with the exposure of their
// Gateways. It returns what attaches them to these.
func (t *Prometheus) gatewayRoutes(ctx context.Context, sel string, r *routes, inside insideAddresses, made makers) (routed []map[string]string, err error) {
	series, err := t.query(ctx, named(gatewayMetrics, sel))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", gatewayMetrics, err)
	}
	cl := t.clusterLabel()
	classes, addresses := map[objKey]string{}, map[objKey][]string{} // of the Gateways
	sets := map[objKey]objKey{}                                      // the Gateway of each ListenerSet
	for _, s := range series {
		name := metricName(s, gatewayMetrics)
		kind, metric, _ := strings.Cut(name, "_")
		route := objKey{s[cl], s["namespace"], kind + "/" + s["route"]} // two kinds can share a name
		switch gw := (objKey{s[cl], s["namespace"], s["gateway"]}); {
		case name == "gateway":
			classes[gw] = s["gatewayclass"]
		case name == "gateway_address":
			addresses[gw] = append(addresses[gw], s["value"])
		case name == "listenerset":
			sets[objKey{s[cl], s["namespace"], s["listenerset"]}] = objKey{s[cl], cmpOr(s["parent_namespace"], s["namespace"]), s["parent_name"]}
		case metric == "parent" && s["parent_kind"] != "Service": // that is the route of a mesh, inside of the cluster
			s["route"] = route.name
			routed = append(routed, s)
		// One name by rule, as two can have the same backends. A mirror gets a
		// copy of the requests: whoever reaches the route sends it what they want.
		case strings.HasPrefix(metric, "rule_"), strings.HasPrefix(metric, "mirror_"):
			r.lead(route, s["service_namespace"], s["service_kind"], s["service"])
			r.lead(route, s["mirror_namespace"], s["mirror_kind"], s["mirror"]) // of that backend only
		}
	}
	for _, p := range routed {
		gw := objKey{p[cl], cmpOr(p["parent_namespace"], p["namespace"]), p["parent_name"]}
		kind := p["parent_kind"]
		if set, ok := sets[gw]; ok && kind == "ListenerSet" {
			gw, kind = set, "Gateway"
		}
		lvl := model.ExposureInternet
		if kind == "" || kind == "Gateway" {
			lvl = t.entryExposure(t.GatewayClasses, "PAINDASH_GATEWAY_CLASSES", classes[gw], gw.cluster, addresses[gw], r, inside)
		} else {
			t.warnOnce("parent/"+kind, "routes whose Gateway is not known, treated as internet-facing", "parent", kind)
		}
		route := objKey{p[cl], p["namespace"], p["route"]}
		r.enter(route, lvl)
		made.add("gateway/"+gw.name, r.leads[route]...)
	}
	return routed, nil
}

// traefikRoutes adds the IngressRoutes of Traefik, with the exposure of their
// entrypoints. It returns what attaches them to these.
func (t *Prometheus) traefikRoutes(ctx context.Context, sel string, r *routes) (routed []map[string]string, err error) {
	series, err := t.query(ctx, named(traefikMetrics, sel))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", traefikMetrics, err)
	}
	cl := t.clusterLabel()
	var entries []objKey
	for _, s := range series {
		kind, metric, _ := strings.Cut(metricName(s, traefikMetrics), "_")
		k := objKey{s[cl], s["namespace"], kind + "/" + s["ingressroute"]} // HTTP and TCP routes can share a name
		switch {
		case metric == "entry":
			entries = append(entries, k)
			routed = append(routed, s)
		case metric == "entrypoint":
			r.enter(k, t.entrypointExposure(s["entrypoint"]))
			routed = append(routed, s)
		case strings.HasPrefix(metric, "service"), strings.HasPrefix(metric, "route_"):
			if metric == "route_more" {
				t.warnMore(k)
			}
			r.lead(k, s["service_namespace"], s["service_kind"], s["service"])
		}
	}
	for _, k := range entries {
		if r.level[k] == "" { // on the default entrypoints, that only the settings of Traefik tell
			t.warnOnce("entrypoints/"+k.namespace+"/"+k.name, "an IngressRoute without entryPoints is on the default ones of Traefik, treated as internet-facing", "namespace", k.namespace, "route", k.name)
			r.enter(k, model.ExposureInternet)
		}
	}
	return routed, nil
}

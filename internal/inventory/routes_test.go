package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/n0cl0ud/paindash/internal/model"
)

func TestServiceName(t *testing.T) {
	for name, want := range map[string]string{
		"shop": "app/shop", "Shop": "app/shop", "shop:8080": "app/shop",
		"web/shop": "web/shop", "shop.web": "web/shop", "shop.web:8080": "web/shop",
		"shop.web.svc": "web/shop", "shop.web.svc.cluster.local": "web/shop", "shop.web.svc.corp.example.": "web/shop",
		"http://shop": "app/shop", "https://shop.web:8443/path": "web/shop",
		"api.example.com": "", "127.0.0.1:8500": "", "": "", "https://": "", ".": "",
	} {
		got := ""
		if ns, service, ok := serviceName(name, "app"); ok {
			got = ns + "/" + service
		}
		if got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}

// resourceConfig is the part of the configuration of kube-state-metrics that
// deploy/kube-state-metrics.yaml uses.
type resourceConfig struct {
	GroupVersionKind struct{ Group, Version, Kind string } `yaml:"groupVersionKind"`
	MetricNamePrefix string                                `yaml:"metricNamePrefix"`
	LabelsFromPath   map[string][]string                   `yaml:"labelsFromPath"`
	Metrics          []struct {
		Name         string
		CommonLabels map[string]string `yaml:"commonLabels"`
		Each         struct {
			Info struct {
				Path           []string
				LabelsFromPath map[string][]string `yaml:"labelsFromPath"`
				LabelFromKey   string              `yaml:"labelFromKey"`
			}
		}
	}
}

func readConfiguration(t *testing.T) (resources []resourceConfig, rules []struct {
	APIGroups []string `yaml:"apiGroups"`
	Verbs     []string
}) {
	t.Helper()
	b, err := os.ReadFile("../../deploy/kube-state-metrics.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var values struct {
		RBAC struct {
			ExtraRules []struct {
				APIGroups []string `yaml:"apiGroups"`
				Verbs     []string
			} `yaml:"extraRules"`
		}
		CustomResourceState struct {
			Config struct {
				Spec struct{ Resources []resourceConfig }
			}
		} `yaml:"customResourceState"`
	}
	if err := yaml.Unmarshal(b, &values); err != nil {
		t.Fatal(err)
	}
	return values.CustomResourceState.Config.Spec.Resources, values.RBAC.ExtraRules
}

// at follows a path as kube-state-metrics does (compilePath): the key of an
// object, the index of a list, or its first element with [key=value].
func at(v any, path []string) any {
	for _, part := range path {
		switch x := v.(type) {
		case map[string]any:
			v = x[part]
		case []any:
			v = nil
			if key, want, ok := strings.Cut(strings.Trim(part, "[]"), "="); ok {
				if i := slices.IndexFunc(x, func(e any) bool { m, _ := e.(map[string]any); return m[key] == want }); i >= 0 {
					v = x[i]
				}
			} else if i, err := strconv.Atoi(part); err == nil && i < len(x) {
				v = x[i]
			}
		default:
			return nil
		}
	}
	return v
}

// export gives the series of an object, as kube-state-metrics does.
func export(resources []resourceConfig, object map[string]any, add func(metric string, labels map[string]string)) (known bool) {
	for _, r := range resources {
		if object["apiVersion"] != r.GroupVersionKind.Group+"/"+r.GroupVersionKind.Version || object["kind"] != r.GroupVersionKind.Kind {
			continue
		}
		known = true
		for _, m := range r.Metrics {
			series := func(v any, field string) {
				labels := map[string]string{}
				if key := m.Each.Info.LabelFromKey; key != "" && field != "" {
					labels[key] = field
				}
				for label, path := range m.Each.Info.LabelsFromPath {
					if value := at(v, path); value != nil {
						labels[label] = fmt.Sprint(value)
					}
				}
				if len(labels) == 0 {
					return
				}
				for label, path := range r.LabelsFromPath {
					if value := at(object, path); value != nil {
						labels[label] = fmt.Sprint(value)
					}
				}
				for label, value := range m.CommonLabels {
					labels[label] = value
				}
				labels["customresource_group"], labels["customresource_kind"] = r.GroupVersionKind.Group, r.GroupVersionKind.Kind
				add(r.MetricNamePrefix+"_"+m.Name, labels)
			}
			switch v := at(object, m.Each.Info.Path).(type) {
			case []any:
				for _, e := range v {
					series(e, "")
				}
			case map[string]any: // the object, and what each of its fields has under the same paths
				series(v, "")
				for field, e := range v {
					series(e, field)
				}
			case nil:
			default:
				series(v, "")
			}
		}
	}
	return known
}

// Each router leads to its Services: the objects of testdata/routers.yaml, as
// the configuration that is given for kube-state-metrics exports them.
func TestRouters(t *testing.T) {
	resources, _ := readConfiguration(t)
	b, err := os.ReadFile("testdata/routers.yaml")
	if err != nil {
		t.Fatal(err)
	}
	g := gatewayCluster{}
	seen := map[string]bool{}
	for dec := yaml.NewDecoder(strings.NewReader(string(b))); ; {
		var object map[string]any
		if err := dec.Decode(&object); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		object["metadata"].(map[string]any)["uid"] = "6f1c" // from the API server
		if object["apiVersion"] == "networking.k8s.io/v1" { // from the default series
			name := fmt.Sprint(at(object, []string{"metadata", "name"}))
			g.add("kube_ingress_info", lbl("namespace", "app", "ingress", name, "ingressclass", fmt.Sprint(at(object, []string{"spec", "ingressClassName"}))))
			for _, p := range at(object, []string{"spec", "rules", "0", "http", "paths"}).([]any) {
				g.add("kube_ingress_path", lbl("namespace", "app", "ingress", name, "service_name", fmt.Sprint(at(p, []string{"backend", "service", "name"}))))
			}
			continue
		}
		count := map[string]int{}
		if export(resources, object, func(metric string, labels map[string]string) {
			key, _ := json.Marshal(labels)
			if count[metric+string(key)]++; count[metric+string(key)] == 2 {
				t.Errorf("%v %v: two series %s %s", object["kind"], at(object, []string{"metadata", "name"}), metric, key)
			}
			g.add(metric, lblOf(labels))
		}) {
			seen[fmt.Sprint(object["kind"])] = true
		}
	}
	for _, r := range resources { // no kind is given without a try
		if k := r.GroupVersionKind; !seen[k.Kind] && k.Group != "gateway.networking.k8s.io" && k.Kind != "IngressRouteUDP" {
			t.Errorf("no %s in testdata/routers.yaml", k.Kind)
		}
	}
	// From the default series: the Services of the gateways of Knative, and those that have a known address.
	g.add("kube_service_status_load_balancer_ingress", lbl("namespace", "far", "service", "edge", "ip", "203.0.113.9"))
	g.add("kube_service_status_load_balancer_ingress", lbl("namespace", "far", "service", "edge-private", "ip", "10.20.0.9"))
	g.add("kube_service_info", lbl("namespace", "app", "service", "any", "cluster_ip", "10.43.0.1"))
	g.add("kube_service_info", lbl("namespace", "app", "service", "ip-backend-internal", "cluster_ip", "10.43.0.11"))
	g.add("kube_service_info", lbl("namespace", "app", "service", "ip-mapping-internet", "cluster_ip", "10.43.0.12"))
	g.add("kube_service_status_load_balancer_ingress", lbl("namespace", "app", "service", "aws-service-internal", "ip", "10.20.0.10"))

	want := map[string]string{}
	for _, m := range regexp.MustCompile(`[a-z0-9-]+-(internet|internal|none)\b`).FindAllStringSubmatch(string(b), -1) {
		name, ns := m[0], "app"
		if slices.Contains([]string{"alb-internal", "nginx-internal", "db-internal"}, name) {
			continue // classes and an entrypoint
		}
		if strings.HasPrefix(name, "far-") {
			ns = "far"
		}
		if want[ns+"/"+name+"-1"] != "" {
			continue
		}
		want[ns+"/"+name+"-1"] = m[1]
		service := name
		if strings.HasPrefix(name, "knative-") {
			service += "-private"
		}
		g.add("kube_pod_container_info", podContainer(ns, name+"-1", name))
		g.add("kube_endpointslice_endpoints", sliceEndpoint(ns, sliceBase(service)+"8z99r", name+"-1", "10.42.0.9"))
	}
	if len(want) < 45 {
		t.Fatalf("%d Services in testdata/routers.yaml", len(want))
	}
	srv := fakePrometheus(t, g)
	defer srv.Close()
	got := exposures(t, &Prometheus{URL: srv.URL, IngressClasses: map[string]string{"app/office": model.ExposureInternal}})
	for app, want := range want {
		if got[app] != want {
			t.Errorf("%s: exposure %q, want %q", app, got[app], want)
		}
	}
}

func lblOf(labels map[string]string) map[string]string {
	m := lbl()
	for k, v := range labels {
		m[k] = v
	}
	return m
}

// The numbers of the rules have no gap, what is exported is allowed, and the
// ConfigMap is one that kubectl apply takes.
func TestExposureConfiguration(t *testing.T) {
	resources, rules := readConfiguration(t)
	allowed := map[string]bool{}
	for _, r := range rules {
		for _, g := range r.APIGroups {
			allowed[g] = slices.Equal(r.Verbs, []string{"list", "watch"})
		}
	}
	onePath := regexp.MustCompile(`^more_path_(\d+)_info$`)
	numbered := regexp.MustCompile(`^(.+?)_(\d+)(_\d+)?_info$`)
	for _, r := range resources {
		k := r.GroupVersionKind
		if !allowed[k.Group] {
			t.Errorf("%s: list and watch are not allowed on %s", k.Kind, k.Group)
		}
		last := map[string]int{}
		for _, m := range r.Metrics { // else kube-state-metrics logs a line for each, but this one has its name since 0.1
			if name := r.MetricNamePrefix + "_" + m.Name; m.Name != "entrypoint" && (!strings.HasSuffix(name, "_info") || strings.HasSuffix(name, "_info_info")) {
				t.Errorf("%s: %s does not end with _info, once", k.Kind, name)
			}
		}
		for _, m := range r.Metrics {
			n := numbered.FindStringSubmatch(m.Name)
			if n == nil {
				continue
			}
			i, _ := strconv.Atoi(n[2])
			if !slices.Contains(m.Each.Info.Path, n[2]) || i != last[n[1]] && i != last[n[1]]+1 {
				t.Errorf("%s: %s has the path %v, after number %d", k.Kind, m.Name, m.Each.Info.Path, last[n[1]])
			}
			last[n[1]] = i
		}
		if k.Group == "gateway.networking.k8s.io" && strings.HasSuffix(k.Kind, "Route") && last["rule"] != 15 { // the most that the API takes
			t.Errorf("%s: rules up to %d, want 15", k.Kind, last["rule"])
		}
		for _, m := range r.Metrics { // what tells of one too many is right after the last one
			if p := onePath.FindStringSubmatch(m.Name); p != nil {
				if path := m.Each.Info.Path; !slices.Equal(path, []string{"spec", "rules", p[1], "http", "paths", "2"}) {
					t.Errorf("%s: %s has the path %v", k.Kind, m.Name, path)
				}
				continue
			}
			if what, ok := strings.CutPrefix(strings.TrimSuffix(m.Name, "_info"), "more_"); ok && !slices.Contains(m.Each.Info.Path, strconv.Itoa(last["to_"+what]+1)) {
				t.Errorf("%s: %s has the path %v, after number %d", k.Kind, m.Name, m.Each.Info.Path, last["to_"+what])
			}
			if m.Name == "route_more_info" && !slices.Contains(m.Each.Info.Path, strconv.Itoa(last["route"]+1)) {
				t.Errorf("%s: %s has the path %v, after number %d", k.Kind, m.Name, m.Each.Info.Path, last["route"])
			}
		}
	}
	b, err := os.ReadFile("../../deploy/kube-state-metrics.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(b, &values); err != nil {
		t.Fatal(err)
	}
	var applied strings.Builder
	enc := yaml.NewEncoder(&applied)
	enc.SetIndent(2)
	enc.CompactSeqIndent() // as helm writes it
	if err := enc.Encode(at(values, []string{"customResourceState", "config"})); err != nil {
		t.Fatal(err)
	}
	quoted, _ := json.Marshal(applied.String()) // in the annotation last-applied-configuration
	if len(quoted) > 262144-16384 {
		t.Errorf("the configuration takes %d bytes in an annotation, of 262144", len(quoted))
	}
}

// What is read without any configuration: the Routes of OpenShift, external
// IPs, and the ports of the nodes.
func TestDefaultSeries(t *testing.T) {
	g := gatewayCluster{}
	g.app("route")
	g.app("route-internal")
	g.app("route-pending")
	for _, name := range []string{"route", "route-internal", "route-pending"} {
		g.add("openshift_route_info", lbl("namespace", "app", "route", name, "to_kind", "Service", "to_name", name))
	}
	g.add("openshift_route_status", lbl("namespace", "app", "route", "route", "type", "Admitted", "status", "True", "router_name", "internal"))
	g.add("openshift_route_status", lbl("namespace", "app", "route", "route", "type", "Admitted", "status", "True", "router_name", "default"))
	g.add("openshift_route_status", lbl("namespace", "app", "route", "route-internal", "type", "Admitted", "status", "True", "router_name", "internal"))
	g.app("external-ip")
	g.add("kube_service_spec_external_ip", lbl("namespace", "app", "service", "external-ip", "external_ip", "203.0.113.4"))
	g.app("external-ip-private")
	g.add("kube_service_spec_external_ip", lbl("namespace", "app", "service", "external-ip-private", "external_ip", "10.20.0.4"))
	g.app("node-port")
	g.add("kube_service_spec_type", lbl("namespace", "app", "service", "node-port", "type", "NodePort"))
	g.app("pending")
	g.add("kube_service_spec_type", lbl("namespace", "app", "service", "pending", "type", "LoadBalancer"))
	g.app("balanced")
	g.add("kube_service_spec_type", lbl("namespace", "app", "service", "balanced", "type", "LoadBalancer"))
	g.add("kube_service_status_load_balancer_ingress", lbl("namespace", "app", "service", "balanced", "ip", "10.20.0.5"))
	g.app("alias")
	g.app("aliased")
	g.add("kube_service_info", lbl("namespace", "app", "service", "alias", "cluster_ip", "", "external_name", "aliased.app.svc.cluster.local"))
	g.add("kube_ingress_info", lbl("namespace", "app", "ingress", "alias", "ingressclass", "internal"))
	g.add("kube_ingress_path", lbl("namespace", "app", "ingress", "alias", "service_name", "alias"))
	g.app("cluster-ip")
	g.add("kube_service_spec_type", lbl("namespace", "app", "service", "cluster-ip", "type", "ClusterIP"))
	private := []map[string]string{lbl("node", "a", "type", "InternalIP", "address", "10.0.0.1"), lbl("node", "a", "type", "Hostname", "address", "a")}
	public := append(slices.Clone(private), lbl("node", "b", "type", "ExternalIP", "address", "203.0.113.5"))
	for _, tc := range []struct {
		name, setting string
		nodes         []map[string]string
		want          string
		balanced      string // a load balancer with a private address
	}{
		{"private nodes", "", private, model.ExposureInternal, model.ExposureInternal},
		{"a public node", "", public, model.ExposureInternet, model.ExposureInternal},
		{"nothing known of the nodes", "", nil, model.ExposureInternet, model.ExposureInternal},
		{"behind a firewall", model.ExposureInternal, public, model.ExposureInternal, model.ExposureInternal},
		{"behind a load balancer", model.ExposureInternet, private, model.ExposureInternet, model.ExposureInternet},
		{"left out", model.ExposureNone, public, model.ExposureNone, model.ExposureInternal},
	} {
		g["kube_node_status_addresses"] = tc.nodes
		// The address of a node in its cluster does not tell that it has no other.
		g["kube_pod_info"] = []map[string]string{lbl("namespace", "app", "pod", "x", "host_ip", "10.0.0.1")}
		srv := fakePrometheus(t, g)
		got := exposures(t, &Prometheus{URL: srv.URL, NodePorts: tc.setting})
		srv.Close()
		for app, want := range map[string]string{
			"route": model.ExposureInternet, "route-internal": model.ExposureInternal, "route-pending": model.ExposureInternet,
			"external-ip": model.ExposureInternet, "external-ip-private": model.ExposureInternal,
			"node-port": tc.want, "pending": tc.want, "balanced": tc.balanced, "cluster-ip": model.ExposureNone,
			"aliased": model.ExposureInternal,
		} {
			if got["app/"+app+"-1"] != want {
				t.Errorf("%s, %s: exposure %q, want %q", tc.name, app, got["app/"+app+"-1"], want)
			}
		}
	}
}

// NodePort Services alone do not tell that the routes of the cluster are read,
// unless someone said what they are for.
func TestNodePortsAlone(t *testing.T) {
	g := gatewayCluster{}
	g.app("node-port")
	g.add("kube_service_spec_type", lbl("namespace", "app", "service", "node-port", "type", "NodePort"))
	srv := fakePrometheus(t, g)
	defer srv.Close()
	for setting, want := range map[string]bool{"": false, model.ExposureInternal: true, model.ExposureNone: false} {
		p := &Prometheus{URL: srv.URL, NodePorts: setting}
		if exposures(t, p); p.ExposureAvailable() != want {
			t.Errorf("%q: exposure available %v, want %v", setting, p.ExposureAvailable(), want)
		}
	}
}

// What a route names outside of the format of its router: an IP, or a name that
// only looks like the one of a Service.
func TestAddresses(t *testing.T) {
	for name, want := range map[string]string{
		"10.43.0.1": "10.43.0.1", "10.43.0.1:80": "10.43.0.1", "http://10.43.0.1:80/x": "10.43.0.1", "http://[fd00::1]:80": "fd00::1",
		"[fd00::1]": "fd00::1", "fd00::1": "fd00::1", "shop": "", "": "", "None": "", "shop:80": "",
	} {
		if got := hostIP(name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	r, from := newRoutes(), objKey{"c", "app", "Mapping/shop"}
	r.byIP[[2]string{"c", "fd00::1"}] = objKey{"c", "web", "shop"}
	for _, name := range []string{"fd00::1", "[fd00::1]:80", "http://[fd00::1]:80", "10.43.0.1:80"} { // the last one is nobody's
		r.lead(from, "", "", name)
	}
	r.byIP[[2]string{"c", "10.0.0.1"}] = objKey{"c", "web", "other"}
	r.lead(from, "", "HTTPProxy", "10.0.0.1") // a name that Kubernetes takes
	if want := append(slices.Repeat([]objKey{{"c", "web", "shop"}}, 3), objKey{"c", "app", "HTTPProxy/10.0.0.1"}); !slices.Equal(r.leads[from], want) {
		t.Errorf("leads to %v, want %v", r.leads[from], want)
	}
	for name, want := range map[string]bool{
		"edge.far.svc": true, "edge.far.svc.cluster.local": true, "Edge.far.svc.cluster.local.": true,
		"edge.far.svc.example.com": false, "edge.far.svc.cluster.local.example.com": false, "edge.far": false, "x.edge.far.svc": false,
	} {
		if got := insideHostRe.MatchString(name); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

// The last rule that the configuration exports for each router is read. One more
// is told, whatever it does: others can follow.
func TestTooManyRules(t *testing.T) {
	resources, _ := readConfiguration(t)
	const istio, knative = "networking.istio.io/v1", "networking.internal.knative.dev/v1alpha1"
	for name, tc := range map[string]struct {
		version, kind, spec string // RULES in it
		rule                string
		most                int
	}{
		"IngressRoute":    {"traefik.io/v1alpha1", "IngressRoute", "{entryPoints: [web], routes: RULES}", "{services: [{name: shop}]}", 32},
		"IngressRouteTCP": {"traefik.io/v1alpha1", "IngressRouteTCP", "{routes: RULES}", "{services: [{name: shop}]}", 8},
		"IngressRouteUDP": {"traefik.io/v1alpha1", "IngressRouteUDP", "{routes: RULES}", "{services: [{name: shop}]}", 8},
		"Istio, route":    {istio, "VirtualService", "{gateways: [a/b], http: RULES}", "{route: [{destination: {host: shop}}]}", 32},
		"Istio, mirror":   {istio, "VirtualService", "{gateways: [a/b], http: RULES}", "{mirror: {host: shop}}", 32},
		"Istio, mirrors":  {istio, "VirtualService", "{gateways: [a/b], http: RULES}", "{mirrors: [{destination: {host: shop}}]}", 32},
		"Istio, TLS":      {istio, "VirtualService", "{gateways: [a/b], tls: RULES}", "{route: [{destination: {host: shop}}]}", 8},
		"Istio, TCP":      {istio, "VirtualService", "{gateways: [a/b], tcp: RULES}", "{route: [{destination: {host: shop}}]}", 8},
		"Contour":         {"projectcontour.io/v1", "HTTPProxy", "{virtualhost: {fqdn: a}, routes: RULES}", "{services: [{name: shop}]}", 32},
		"HAProxy":         {"ingress.v3.haproxy.org/v3", "TCP", "RULES", "{services: [{name: shop}]}", 8},
		"APISIX":          {"apisix.apache.org/v2", "ApisixRoute", "{http: RULES}", "{backends: [{serviceName: shop}]}", 32},
		"Knative, rule":   {knative, "Ingress", "{rules: RULES}", "{visibility: ExternalIP, http: {paths: [{splits: [{serviceName: shop}]}]}}", 12},
		"Knative, path":   {knative, "Ingress", "{rules: [{visibility: ExternalIP, http: {paths: RULES}}]}", "{splits: [{serviceName: shop}]}", 2},
	} {
		for n := tc.most; n <= tc.most+2; n++ {
			rules := "[" + strings.Repeat("{name: other}, ", n-1) + tc.rule + "]"
			var object map[string]any
			if err := yaml.Unmarshal([]byte("metadata: {name: many, namespace: app, uid: 6f1c}\nspec: "+strings.Replace(tc.spec, "RULES", rules, 1)), &object); err != nil {
				t.Fatal(name, err)
			}
			object["apiVersion"], object["kind"] = tc.version, tc.kind
			g := gatewayCluster{}
			g.app("shop")
			export(resources, object, func(metric string, labels map[string]string) { g.add(metric, lblOf(labels)) })
			srv := fakePrometheus(t, g)
			var log strings.Builder
			got := exposures(t, &Prometheus{URL: srv.URL, Log: slog.New(slog.NewTextHandler(&log, nil))})["app/shop-1"]
			srv.Close()
			if n == tc.most && got != model.ExposureInternet {
				t.Errorf("%s: exposure %q behind rule %d", name, got, n)
			}
			if told := strings.Contains(log.String(), "a route has more rules"); told != (n > tc.most) {
				t.Errorf("%s: told that there are more: %v, with %d rules", name, told, n)
			}
		}
	}
}

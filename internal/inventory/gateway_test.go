package inventory

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/model"
)

// gatewayCluster has one app per route: the Service, the route and the pod of
// an app have its name, in the namespace "app".
type gatewayCluster map[string][]map[string]string

func (g gatewayCluster) add(metric string, s map[string]string) { g[metric] = append(g[metric], s) }

// gateway adds a Gateway of the namespace "infra" with its addresses.
func (g gatewayCluster) gateway(name, class string, addresses ...string) {
	g.add("kube_gatewayapi_gateway_info", lbl("namespace", "infra", "gateway", name, "gatewayclass", class))
	for _, a := range addresses {
		g.add("kube_gatewayapi_gateway_address", lbl("namespace", "infra", "gateway", name, "value", a))
	}
}

// app adds a Service with its pod, and nothing that leads to it.
func (g gatewayCluster) app(name string) {
	g.add("kube_pod_container_info", podContainer("app", name+"-1", name))
	g.add("kube_endpointslice_endpoints", sliceEndpoint("app", name+"-8z99r", name+"-1", "10.42.0.9"))
}

// route adds an app behind a Gateway.
func (g gatewayCluster) route(kind, name, gateway string) {
	g.app(name)
	g.add("kube_gatewayapi_"+kind+"_parent", lbl("namespace", "app", "route", name, "parent_name", gateway, "parent_namespace", "infra", "parent_kind", "Gateway"))
	g.add("kube_gatewayapi_"+kind+"_rule_0", lbl("namespace", "app", "route", name, "service", name, "service_kind", "Service"))
}

func TestGatewayAPI(t *testing.T) {
	g := gatewayCluster{}
	// What the addresses of a Gateway say, and the name of its class when they
	// do not tell.
	want := map[string]string{}
	for _, tc := range []struct {
		name, class string
		addresses   []string
		want        string
	}{
		{"public", "edge", []string{"203.0.113.10"}, model.ExposureInternet},
		{"private", "edge", []string{"10.20.0.5"}, model.ExposureInternal},
		{"both", "edge", []string{"10.20.0.5", "203.0.113.10"}, model.ExposureInternet},
		{"both-reversed", "edge", []string{"203.0.113.10", "10.20.0.5"}, model.ExposureInternet},
		{"nat", "edge", []string{"10.9.9.9"}, model.ExposureInternet},
		{"aws-internal", "edge", []string{"internal-a1-1.eu-west-1.elb.amazonaws.com"}, model.ExposureInternal},
		{"public-despite-name", "edge-internal", []string{"203.0.113.10"}, model.ExposureInternet},
		{"hostname", "edge", []string{"lb.example.com"}, model.ExposureInternet},
		{"hostname-internal", "edge-internal", []string{"lb.example.com"}, model.ExposureInternet},
		{"hostname-listed", "edge", []string{"gw.corp.example.com"}, model.ExposureInternal},
		{"half-told", "edge-internal", []string{"10.43.0.7", "203.0.113.10"}, model.ExposureInternet},
		{"half-told-private", "edge", []string{"lb.example.com", "10.20.0.5"}, model.ExposureInternet},
		// Without a load balancer, the address is one of the cluster.
		{"cluster-ip", "edge", []string{"10.43.0.7"}, model.ExposureInternet},
		{"cluster-ip-internal", "edge-internal", []string{"10.43.0.7"}, model.ExposureInternal},
		{"node", "edge", []string{"10.0.0.1"}, model.ExposureInternet},
		{"pod", "edge", []string{"10.42.0.3"}, model.ExposureInternet},
		{"node-listed", "edge", []string{"10.0.0.2"}, model.ExposureInternal},
		{"no-address", "edge", nil, model.ExposureInternet},
		{"no-address-internal", "private", nil, model.ExposureInternal},
		// A listed class does not hide a public address, that a team can ask for.
		{"listed-internal", "office", []string{"lb.example.com"}, model.ExposureInternet},
		{"listed-internal-ip", "office", []string{"10.43.0.7"}, model.ExposureInternal},
		{"listed-internal-private", "office", []string{"10.20.0.5"}, model.ExposureInternal},
		{"listed-internal-none", "office", nil, model.ExposureInternal},
		{"listed-internal-public", "office", []string{"203.0.113.10"}, model.ExposureInternet},
		{"listed-internal-half", "office", []string{"10.43.0.7", "203.0.113.10"}, model.ExposureInternet},
		{"listed-internal-ours", "office", []string{"203.0.113.99"}, model.ExposureInternal},
		{"listed-internet", "dmz-internal", []string{"10.20.0.5"}, model.ExposureInternet},
	} {
		g.gateway(tc.name, tc.class, tc.addresses...)
		g.route("httproute", tc.name, tc.name)
		want["app/"+tc.name+"-1"] = tc.want
	}
	for _, kind := range []string{"grpcroute", "tlsroute", "tcproute", "udproute"} {
		g.route(kind, kind, "private")
		want["app/"+kind+"-1"] = model.ExposureInternal
	}
	g.add("kube_service_info", lbl("namespace", "infra", "service", "edge", "cluster_ip", "10.43.0.7"))
	g.add("kube_service_info", lbl("namespace", "infra", "service", "headless", "cluster_ip", "None"))
	g.add("kube_pod_info", lbl("namespace", "infra", "pod", "edge-1", "pod_ip", "10.42.0.3", "host_ip", "10.0.0.1"))
	g.add("kube_pod_info", lbl("namespace", "infra", "pod", "edge-2", "pod_ip", "10.42.0.4", "host_ip", "10.0.0.2"))

	parent := func(kind, route, gateway, gatewayKind string) {
		g.add("kube_gatewayapi_"+kind+"_parent", lbl("namespace", "app", "route", route, "parent_name", gateway, "parent_namespace", "infra", "parent_kind", gatewayKind))
	}
	backend := func(metric, route string, kv ...string) {
		s := lbl("namespace", "app", "route", route)
		for i := 0; i < len(kv); i += 2 {
			s[kv[i]] = kv[i+1]
		}
		g.add("kube_gatewayapi_"+metric, s)
	}
	// Two Gateways: the widest. A Service of a second backend, one of another
	// namespace, and what is not a Service.
	g.route("httproute", "two-parents", "private")
	parent("httproute", "two-parents", "public", "Gateway")
	want["app/two-parents-1"] = model.ExposureInternet
	g.route("httproute", "parents-reversed", "public")
	parent("httproute", "parents-reversed", "private", "Gateway")
	want["app/parents-reversed-1"] = model.ExposureInternet
	g.app("canary")
	backend("httproute_rule_0", "private", "service", "canary")
	want["app/canary-1"] = model.ExposureInternal
	g.add("kube_pod_container_info", podContainer("other", "far-1", "far"))
	g.add("kube_endpointslice_endpoints", sliceEndpoint("other", "far-8z99r", "far-1", "10.42.0.8"))
	backend("httproute_rule_15", "private", "service", "far", "service_namespace", "other")
	want["other/far-1"] = model.ExposureInternal
	g.app("bucket")
	backend("httproute_rule_1", "public", "service", "bucket", "service_kind", "Backend")
	want["app/bucket-1"] = model.ExposureNone
	// Who gets a copy of the requests: of a rule, or of a backend, even one that
	// is no Service.
	for _, name := range []string{"rule-mirror", "backend-mirror", "bucket-mirror", "private-mirror"} {
		g.app(name)
		want["app/"+name+"-1"] = model.ExposureInternet
	}
	backend("httproute_mirror_3", "public", "service", "rule-mirror", "service_kind", "Service")
	backend("grpcroute_mirror_0", "grpcroute", "service", "private-mirror")
	want["app/private-mirror-1"] = model.ExposureInternal
	backend("httproute_rule_2", "public", "service", "public", "mirror", "backend-mirror", "mirror_namespace", "app", "mirror_kind", "Service")
	backend("httproute_rule_1", "public", "service", "bucket", "service_kind", "Backend", "mirror", "bucket-mirror")
	g.add("kube_pod_container_info", podContainer("other", "copy-1", "copy"))
	g.add("kube_endpointslice_endpoints", sliceEndpoint("other", "copy-8z99r", "copy-1", "10.42.0.9"))
	backend("httproute_rule_3", "private", "service", "private", "mirror", "copy", "mirror_namespace", "other")
	want["other/copy-1"] = model.ExposureInternal
	// Routes of two kinds with the same name are two routes.
	g.app("twin-tcp")
	parent("httproute", "twin", "public", "Gateway")
	parent("tcproute", "twin", "private", "Gateway")
	backend("tcproute_rule_0", "twin", "service", "twin-tcp")
	want["app/twin-tcp-1"] = model.ExposureInternal
	// The namespace and the kind of a parent have defaults.
	g.app("defaults")
	g.add("kube_gatewayapi_gateway_info", lbl("namespace", "app", "gateway", "own", "gatewayclass", "edge-internal"))
	g.add("kube_gatewayapi_httproute_parent", lbl("namespace", "app", "route", "defaults", "parent_name", "own"))
	backend("httproute_rule_0", "defaults", "service", "defaults")
	want["app/defaults-1"] = model.ExposureInternal
	// The ListenerSet of a Gateway, one that is not known, and a mesh.
	g.add("kube_gatewayapi_listenerset_info", lbl("namespace", "infra", "listenerset", "team", "parent_name", "private"))
	for name, p := range map[string][2]string{"by-set": {"team", "ListenerSet"}, "by-lost-set": {"lost", "ListenerSet"}, "mesh": {"mesh", "Service"}, "lost-gateway": {"lost", "Gateway"}} {
		g.app(name)
		parent("httproute", name, p[0], p[1])
		backend("httproute_rule_0", name, "service", name)
	}
	want["app/by-set-1"], want["app/by-lost-set-1"] = model.ExposureInternal, model.ExposureInternet
	want["app/mesh-1"], want["app/lost-gateway-1"] = model.ExposureNone, model.ExposureInternet

	srv := fakePrometheus(t, g)
	defer srv.Close()
	var logs strings.Builder
	p := &Prometheus{
		URL: srv.URL, Envs: []string{"prod"}, Log: slog.New(slog.NewTextHandler(&logs, nil)),
		GatewayClasses: map[string]string{"office": model.ExposureInternal, "dmz-internal": model.ExposureInternet},
		LoadBalancers:  map[string]string{"10.9.9.9": model.ExposureInternet, "10.0.0.2": model.ExposureInternal, "203.0.113.99": model.ExposureInternal, "*.corp.example.com": model.ExposureInternal},
	}
	exposures(t, p)
	got := exposures(t, p)
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: exposure %q, want %q", k, got[k], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d workloads, want %d", len(got), len(want))
	}
	if !p.ExposureAvailable() {
		t.Error("exposure unavailable, with routes that lead to pods")
	}
	for _, once := range []string{"class=edge\n", `class=""` + "\n", "parent=ListenerSet\n", "hostname=lb.example.com\n"} {
		if n := strings.Count(logs.String(), once); n != 1 {
			t.Errorf("%q told %d times", once, n)
		}
	}
	if n := strings.Count(logs.String(), "\n"); n != 4 {
		t.Errorf("%d lines logged: %s", n, logs.String())
	}
}

// A private address is only a load balancer's when it is not one of the
// cluster: without the series of its Services, that is not known.
func TestGatewayAddressUnknown(t *testing.T) {
	g := gatewayCluster{}
	g.gateway("private", "edge", "10.20.0.5")
	g.route("httproute", "front", "private")
	srv := fakePrometheus(t, g)
	defer srv.Close()
	if got := exposures(t, &Prometheus{URL: srv.URL}); got["app/front-1"] != model.ExposureInternet {
		t.Errorf("exposure %q without kube_service_info, want internet", got["app/front-1"])
	}
	g.add("kube_service_info", lbl("cluster", "prod-2", "namespace", "infra", "service", "edge", "cluster_ip", "10.43.0.7"))
	if got := exposures(t, &Prometheus{URL: srv.URL}); got["app/front-1"] != model.ExposureInternet {
		t.Errorf("exposure %q with the Services of another cluster, want internet", got["app/front-1"])
	}
	g.add("kube_service_info", lbl("namespace", "infra", "service", "edge", "cluster_ip", "10.43.0.7"))
	if got := exposures(t, &Prometheus{URL: srv.URL}); got["app/front-1"] != model.ExposureInternal {
		t.Errorf("exposure %q behind a private load balancer, want internal", got["app/front-1"])
	}
}

// The routes of a mesh alone do not tell that the ones of the Gateways are read.
func TestGatewayMeshOnly(t *testing.T) {
	g := gatewayCluster{}
	g.app("mesh")
	g.add("kube_gatewayapi_httproute_parent", lbl("namespace", "app", "route", "mesh", "parent_name", "mesh", "parent_kind", "Service"))
	g.add("kube_gatewayapi_httproute_rule_0", lbl("namespace", "app", "route", "mesh", "service", "mesh"))
	srv := fakePrometheus(t, g)
	defer srv.Close()
	p := &Prometheus{URL: srv.URL}
	if exposures(t, p); p.ExposureAvailable() {
		t.Error("exposure available with the routes of a mesh only")
	}
}

// The routes are asked for in the envs that are kept, like the rest.
func TestGatewayEnvs(t *testing.T) {
	for _, tc := range []struct {
		envs []string
		want string
	}{
		{nil, `{__name__=~"kube_gatewayapi_.+"}`},
		{[]string{"prod", "test"}, `{__name__=~"kube_gatewayapi_.+",env=~"prod|test"}`},
	} {
		var got string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if q := r.URL.Query().Get("query"); strings.Contains(q, "gatewayapi") {
				got = q
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"result":[]}}`))
		}))
		if exposures(t, &Prometheus{URL: srv.URL, Envs: tc.envs}); got != tc.want {
			t.Errorf("envs %v: query %s, want %s", tc.envs, got, tc.want)
		}
		srv.Close()
	}
}

// An inventory whose routes could not be read is not one without routes.
func TestGatewayQueriesFail(t *testing.T) {
	g := gatewayCluster{}
	g.gateway("private", "edge", "10.20.0.5")
	g.route("httproute", "front", "private")
	backing := fakePrometheus(t, g)
	defer backing.Close()
	for _, refused := range []string{"{__name__=~", "kube_service_info"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Query().Get("query"), refused) {
				http.Error(w, "down", http.StatusBadGateway)
				return
			}
			http.Redirect(w, r, backing.URL+r.URL.String(), http.StatusTemporaryRedirect)
		}))
		if _, err := (&Prometheus{URL: srv.URL}).Snapshot(t.Context()); err == nil || !strings.Contains(err.Error(), "down") {
			t.Errorf("%s: %v, want the error of the query", refused, err)
		}
		srv.Close()
	}
}

// The configuration that is given for kube-state-metrics exports what is read
// here, for as many rules as a route can have.
func TestExposureConfiguration(t *testing.T) {
	b, err := os.ReadFile("../../deploy/kube-state-metrics.yaml")
	if err != nil {
		t.Fatal(err)
	}
	config := string(b)
	for _, kind := range []string{"gatewayapi_gateway", "gatewayapi_listenerset", "gatewayapi_httproute", "gatewayapi_grpcroute", "gatewayapi_tlsroute", "gatewayapi_tcproute", "gatewayapi_udproute",
		"traefik_ingressroute", "traefik_ingressroutetcp", "traefik_ingressrouteudp"} {
		if !strings.Contains(config, "metricNamePrefix: kube_"+kind+"\n") {
			t.Errorf("no series kube_%s_*", kind)
		}
	}
	for n := range 16 {
		for name, field := range map[string]string{"rule": "backendRefs", "mirror": "filters"} {
			_, metric, ok := strings.Cut(config, fmt.Sprintf("name: %s_%d", name, n))
			if path := fmt.Sprintf("path: [spec, rules, %q, %s]", strconv.Itoa(n), field); !ok || strings.Index(metric, "path: ") != strings.Index(metric, path) {
				t.Errorf("%s_%d is not %s", name, n, path)
			}
		}
	}
}

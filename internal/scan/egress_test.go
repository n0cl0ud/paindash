package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakePull stands for syft: it gets each URL as a registry client would, and
// prints what it was answered.
func fakePull(urls string) int {
	for u := range strings.FieldsSeq(urls) {
		resp, err := http.Get(u) //nolint:gosec // a test
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "GET %s: unexpected status code %s: %s\n", resp.Request.URL, resp.Status, b)
			return 1
		}
		fmt.Printf("%s", b)
	}
	return 0
}

func TestReachOf(t *testing.T) {
	for want, list := range map[reach]string{
		public:  "140.82.121.34 1.1.1.1 2606:50c0:8000::154 ::ffff:1.1.1.1 64:ff9b::101:101 172.32.0.1 100.128.0.1",
		private: "10.1.2.3 172.16.0.1 192.168.1.1 fd12::1 ::ffff:10.0.0.1 64:ff9b::a00:1 100.64.0.1 198.18.0.1 192.0.0.8 240.0.0.1 2002:a00:1::1 64:ff9b:1::1",
		never: "127.0.0.1 127.9.9.9 ::1 0.0.0.0 0.1.2.3 :: 169.254.169.254 169.254.170.23 fe80::1 fe80::1%eth0 ::ffff:169.254.169.254 64:ff9b::a9fe:a9fe " +
			"fd00:ec2::254 fd20:ce::254 168.63.129.16 100.100.100.200 192.0.0.192 224.0.0.1 ff02::1",
	} {
		for a := range strings.FieldsSeq(list) {
			if got := reachOf(netip.MustParseAddr(a)); got != want {
				t.Errorf("%s: %d, want %d", a, got, want)
			}
		}
	}
	if reachOf(netip.Addr{}) != never {
		t.Error("no address")
	}
}

// names is a DNS: what each name resolves to.
type names map[string]string

func (n names) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for a := range strings.FieldsSeq(n[host]) {
		out = append(out, netip.MustParseAddr(a))
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func direct(*http.Request) (*url.URL, error) { return nil, nil }

func egressTo(t *testing.T, registry string, private []string, dns names) *egress {
	t.Helper()
	e, err := newEgress(t.Context(), registry, private)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.close)
	e.lookup, e.proxy = dns.lookup, direct
	return e
}

func TestRoute(t *testing.T) {
	dns := names{
		"ghcr.io": "140.82.121.34", "reg.corp.example": "10.0.0.5", "auth.corp.example": "10.0.0.6", "vault.svc": "10.0.0.7",
		"localtest.example": "127.0.0.1", "metadata.example": "169.254.169.254", "mixed.example": "10.0.0.7 1.1.1.1", "half.example": "127.0.0.1 10.0.0.7",
		"123456789012.dkr.ecr.eu-west-3.amazonaws.com":                    "10.0.0.8",
		"prod-eu-west-3-starport-layer-bucket.s3.eu-west-3.amazonaws.com": "10.0.0.9",
		"acme.azurecr.io": "10.0.0.10", "acme.westeurope.data.azurecr.io": "10.0.0.11", "evil.westeurope.data.azurecr.io": "10.0.0.12",
		"prod-eu-west-3-starport-layer-bucket.s3.dualstack.eu-west-3.amazonaws.com": "10.0.0.13", "10.evil.example": "10.0.0.14",
	}
	const ecr = "123456789012.dkr.ecr.eu-west-3.amazonaws.com"
	const bucket = "prod-eu-west-3-starport-layer-bucket.s3.eu-west-3.amazonaws.com"
	for _, tc := range []struct {
		registry string
		private  string
		to       string
		want     string // the addresses, or a part of the error
	}{
		{"ghcr.io", "", "ghcr.io:443", "140.82.121.34"},
		{"evil.example:5000", "", "GHCR.io.:443", "140.82.121.34"},
		{"evil.example:5000", "", "vault.svc:8200", "private address"},
		{"evil.example:5000", "", "10.0.0.7:8200", "private address"},
		{"evil.example:5000", "", "mixed.example:443", "1.1.1.1"},
		{"evil.example:5000", "", "metadata.example:80", "never reached"},
		{"evil.example:5000", "*.example", "metadata.example:80", "never reached"},
		{"metadata.example", "", "metadata.example:80", "never reached"},
		{"localtest.example", "localtest.example", "localtest.example:443", "never reached"},
		{"half.example", "", "half.example:443", "10.0.0.7"},
		{"evil.example:5000", "", "gone.example:443", "no such host"},
		// The registry of the image is where the cluster pulls from: its port only.
		{"reg.corp.example", "", "reg.corp.example:443", "10.0.0.5"},
		{"reg.corp.example", "", "reg.corp.example:80", "10.0.0.5"},
		{"reg.corp.example", "", "reg.corp.example:9090", "private address"},
		{"Reg.corp.example:5000", "", "reg.corp.example:5000", "10.0.0.5"},
		{"reg.corp.example:5000", "", "reg.corp.example:443", "private address"},
		{"10.0.0.5:5000", "", "10.0.0.5:5000", "10.0.0.5"},
		{"10.0.0.5:5000", "", "10.0.0.5:10250", "private address"},
		{"[fd12::1]:5000", "", "[fd12::1]:5000", "fd12::1"},
		{"[fd12::1]", "", "[fd12::1]:443", "fd12::1"},
		// The hosts of the settings.
		{"reg.corp.example", "auth.corp.example", "auth.corp.example:8443", "10.0.0.6"},
		{"reg.corp.example", "auth.corp.example:443", "auth.corp.example:443", "10.0.0.6"},
		{"reg.corp.example", "auth.corp.example:443", "auth.corp.example:8443", "private address"},
		{"reg.corp.example", "*.Corp.example", "auth.corp.example:443", "10.0.0.6"},
		{"reg.corp.example", "*.corp.example", "vault.svc:443", "private address"},
		{"reg.corp.example", "10.0.*", "10.0.0.7:443", "10.0.0.7"},
		{"reg.corp.example", "10.*", "10.evil.example:443", "private address"},
		{"reg.corp.example", "fd12::*", "[fd12::1]:443", "fd12::1"},
		// The clouds, with private endpoints.
		{ecr, "", ecr + ":443", "10.0.0.8"},
		{ecr, "", bucket + ":443", "10.0.0.9"},
		{ecr, "", bucket + ":80", "private address"},
		{"123456789012.dkr-ecr.eu-west-3.on.aws", "", "prod-eu-west-3-starport-layer-bucket.s3.dualstack.eu-west-3.amazonaws.com:443", "10.0.0.13"},
		{"evil.example", "", bucket + ":443", "private address"},
		{"123456789012.dkr.ecr.us-east-1.amazonaws.com", "", bucket + ":443", "private address"},
		{"acme.azurecr.io", "", "acme.westeurope.data.azurecr.io:443", "10.0.0.11"},
		{"acme.westeurope.geo.azurecr.io", "", "acme.westeurope.data.azurecr.io:443", "10.0.0.11"},
		{"acme.azurecr.io", "", "evil.westeurope.data.azurecr.io:443", "private address"},
		{"acme.azurecr.io", "", "vault.svc:443", "private address"},
		{"ghcr.io", "", "ghcr.io:0", "not a host"},
		{"ghcr.io", "", "ghcr.io:http", "not a host"},
	} {
		var private []string
		if tc.private != "" {
			private = []string{tc.private}
		}
		e := egressTo(t, tc.registry, private, dns)
		host, port, err := net.SplitHostPort(tc.to)
		if err != nil {
			t.Fatal(err)
		}
		_, addrs, err := e.route(t.Context(), "https", host, port)
		got := strings.Trim(fmt.Sprint(addrs), "[]")
		if err != nil {
			got = err.Error()
		}
		if got != tc.want && (err == nil || !strings.Contains(got, tc.want)) {
			t.Errorf("%s, %q, to %s: %s, want %s", tc.registry, tc.private, tc.to, got, tc.want)
		}
	}
}

// The name of the registry keeps its addresses for the time of a pull: it may
// not become the one of something else once it has answered.
func TestRegistryRebinding(t *testing.T) {
	e := egressTo(t, "evil.example", nil, nil)
	var asked atomic.Int32
	e.lookup = func(context.Context, string) ([]netip.Addr, error) {
		if asked.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
	}
	for range 3 {
		if _, addrs, err := e.route(t.Context(), "http", "evil.example", "80"); err != nil || fmt.Sprint(addrs) != "[1.1.1.1]" {
			t.Errorf("%v %v", addrs, err)
		}
	}
}

// Behind the proxy of the settings, what is known to be private stays refused,
// and a name that only that proxy knows is for it to judge.
func TestRouteViaProxy(t *testing.T) {
	e := egressTo(t, "ghcr.io", nil, names{"ghcr.io": "140.82.121.34", "vault.svc": "10.0.0.7"})
	corp := &url.URL{Scheme: "http", Host: "proxy.corp.example:3128"}
	e.proxy = func(r *http.Request) (*url.URL, error) { return corp, nil }
	for _, host := range []string{"ghcr.io", "unknown.example"} {
		if via, _, err := e.route(t.Context(), "https", host, "443"); err != nil || via != corp {
			t.Errorf("%s: %v %v", host, via, err)
		}
	}
	for _, host := range []string{"vault.svc", "10.0.0.7", "169.254.169.254"} {
		if _, _, err := e.route(t.Context(), "https", host, "443"); err == nil {
			t.Errorf("%s was sent to the proxy", host)
		}
	}
	corp.Scheme = "socks5"
	if _, _, err := e.route(t.Context(), "https", "ghcr.io", "443"); err == nil || !strings.Contains(err.Error(), "socks5") {
		t.Errorf("socks5: %v", err)
	}
}

func TestValidatePrivateHosts(t *testing.T) {
	if err := ValidatePrivateHosts([]string{"auth.example.com", "*.example.com", "gitlab.example.com:8443", "10.0.0.5", "[fd12::1]:443", "fd12::1"}); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"https://auth.example.com", "auth.example.com/token", "auth.example.com:", "auth.example.com:http", "auth.example.com:0", "a[b", "", ":443", "a b", "*", "*.*", "*:443", "*[a-z]*"} {
		if ValidatePrivateHosts([]string{bad}) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// Why a connection failed is bounded, and quotes nothing of the other end.
func TestExplain(t *testing.T) {
	for failed, want := range map[string]string{
		`net/http: HTTP/1.x transport connection broken: malformed HTTP response "SSH-2.0-INSIDE"`: "syft: net/http: HTTP/1.x transport connection broken: malformed HTTP response",
		"lookup " + strings.Repeat("a", 5000) + ": no such host":                                   "syft: lookup " + strings.Repeat("a", 293) + "…",
		"dial tcp 10.0.0.5:443: connect: connection refused":                                       "syft: dial tcp 10.0.0.5:443: connect: connection refused",
	} {
		e := &egress{failed: errors.New(failed)}
		if got := e.explain(errors.New("syft")).Error(); got != want {
			t.Errorf("%q", got)
		}
	}
}

// through gets a URL as syft does, by way of the proxy.
func through(t *testing.T, e *egress, client *http.Client, u string) (int, string, error) {
	t.Helper()
	p, err := url.Parse(e.addr)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(p)}
	if client != nil {
		tr.TLSClientConfig = client.Transport.(*http.Transport).TLSClientConfig.Clone()
		tr.TLSClientConfig.ServerName = "example.com" // of the certificate of httptest
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 20 * time.Second}).Get(u)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

// The proxy itself, with TLS or not, to a server that its upstream proxy knows:
// on the loopback, nothing else can be reached in a test.
func TestEgressServes(t *testing.T) {
	big := strings.Repeat("layer", 1<<20)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Errorf("sent to the registry: %v", r.Header)
		}
		_, _ = io.WriteString(w, big)
	})
	plain, secure := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer plain.Close()
	defer secure.Close()

	// The upstream proxy: another egress, for which both names are fine.
	var asked atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := parseProxyAuth(r); u != "corp" || p != "pass" {
			http.Error(w, "who?", http.StatusProxyAuthRequired)
			return
		}
		asked.Add(1)
		if r.Method != http.MethodConnect {
			resp, err := http.Get(plain.URL) //nolint:gosec // a test
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(w, resp.Body)
			return
		}
		there, err := net.Dial("tcp", secure.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		here, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(here, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { _, _ = io.Copy(there, here); there.Close() }()
		_, _ = io.Copy(here, there)
		here.Close()
	}))
	defer upstream.Close()
	via, _ := url.Parse(upstream.URL)
	via.User = url.UserPassword("corp", "pass")

	e := egressTo(t, "registry.example", nil, nil)
	e.proxy = func(*http.Request) (*url.URL, error) { return via, nil }
	for _, u := range []string{"http://registry.example/v2/", "https://registry.example/v2/"} {
		if code, body, err := through(t, e, secure.Client(), u); err != nil || code != http.StatusOK || body != big {
			t.Errorf("%s: %d, %d bytes, %v", u, code, len(body), err)
		}
	}
	if asked.Load() != 2 {
		t.Errorf("%d requests to the upstream proxy", asked.Load())
	}
	if err := e.explain(nil); err != nil {
		t.Error(err)
	}
	via.User = nil
	if _, _, err := through(t, e, secure.Client(), "https://registry.example/v2/"); err == nil {
		t.Error("the upstream proxy refused")
	}
	if err := e.explain(errors.New("syft")); err == nil || !strings.Contains(err.Error(), "407") {
		t.Errorf("why: %v", err)
	}

	// Whoever else reaches the port gets nothing.
	other := &egress{addr: strings.Replace(e.addr, "syft:", "syft:x", 1)}
	if code, body, _ := through(t, other, nil, "http://registry.example/v2/"); code != http.StatusProxyAuthRequired || !strings.Contains(body, "not yours") {
		t.Errorf("another password: %d %q", code, body) // the upstream proxy says 407 too
	}
	e.close()
	if _, _, err := through(t, e, nil, "http://registry.example/v2/"); err == nil {
		t.Error("still open after the pull")
	}
}

func parseProxyAuth(r *http.Request) (user, pass string, ok bool) {
	r2 := &http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}
	return r2.BasicAuth()
}

// Direct connections, on the private address of this machine.
func TestEgressDirect(t *testing.T) {
	ip := privateAddr(t)
	l, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skip(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "INSIDE") }))
	srv.Listener.Close()
	srv.Listener = l
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	dns := names{"reg.example": ip, "inside.example": ip}

	e := egressTo(t, "reg.example:"+port, nil, dns)
	if code, body, err := through(t, e, srv.Client(), "https://reg.example:"+port+"/v2/"); err != nil || code != http.StatusOK || body != "INSIDE" {
		t.Errorf("its own registry: %d %q %v", code, body, err)
	}
	if _, body, err := through(t, e, srv.Client(), "https://inside.example:"+port+"/"); err == nil {
		t.Errorf("reached: %q", body)
	}
	if code, body, _ := through(t, e, nil, "http://inside.example:"+port+"/"); code != http.StatusForbidden || strings.Contains(body, "INSIDE") {
		t.Errorf("reached: %d %q", code, body)
	}
	if err := e.explain(errors.New("syft")); err == nil || !strings.Contains(err.Error(), "inside.example:"+port) || !strings.Contains(err.Error(), "registry.privateHosts") {
		t.Errorf("why: %v", err)
	}
}

func privateAddr(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skip(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			return n.IP.String()
		}
	}
	t.Skip("no private address here")
	return ""
}

// The whole of it: a registry sends syft inside, and its error says where, not
// what is there.
func TestSBOMStaysOutside(t *testing.T) {
	ip := privateAddr(t)
	var reached atomic.Bool
	inside, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skip(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Store(true)
		http.Error(w, "INSIDE", http.StatusForbidden)
	})}
	go func() { _ = srv.Serve(inside) }()
	defer srv.Close()
	registry := httptest.NewUnstartedServer(http.RedirectHandler("http://"+inside.Addr().String()+"/admin", http.StatusFound))
	registry.Listener.Close()
	if registry.Listener, err = net.Listen("tcp4", net.JoinHostPort(ip, "0")); err != nil {
		t.Skip(err)
	}
	registry.Start()
	defer registry.Close()

	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "DOCKER_CONFIG"} {
		t.Setenv(name, "")
	}
	t.Setenv("NO_PROXY", "*") // the settings do not let syft around it
	t.Setenv("SYFT_TEST_GET", registry.URL+"/v2/")
	ref := registry.Listener.Addr().String() + "/x@sha256:" + strings.Repeat("0", 64)
	_, err = (&CLI{Syft: os.Args[0]}).SBOM(t.Context(), ref)
	if err == nil || reached.Load() || !strings.Contains(err.Error(), "syft was led to "+inside.Addr().String()) || strings.Contains(err.Error(), "INSIDE") {
		t.Errorf("reached: %v, %v", reached.Load(), err)
	}
	// Once told that it is fine, the answer itself is still not shown.
	_, err = (&CLI{Syft: os.Args[0], PrivateHosts: []string{ip}}).SBOM(t.Context(), ref)
	if err == nil || !reached.Load() || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "INSIDE") {
		t.Errorf("reached: %v, %v", reached.Load(), err)
	}
}

// The ECR helper runs beside syft, with the AWS credentials that syft does not get.
func TestECRLogin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake helper is a shell script")
	}
	bin, cfg := t.TempDir(), t.TempDir()
	script := `#!/bin/sh
read host
case "$host" in
bad*) echo "no credentials for $AWS_ROLE_ARN"; exit 1 ;;
empty*) echo "{}" ;;
*) echo "{\"ServerURL\":\"$host\",\"Username\":\"AWS\",\"Secret\":\"of $AWS_ROLE_ARN$PAINDASH_DATABASE_URL\"}" ;;
esac
`
	write := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o700); err != nil { //nolint:gosec // it runs
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, ecrHelper), script)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_CONFIG", cfg)
	t.Setenv("AWS_ROLE_ARN", "role/pull")
	t.Setenv("PAINDASH_DATABASE_URL", "postgres://")
	const ecr = "123456789012.dkr.ecr.eu-west-3.amazonaws.com"

	if env, err := ecrLogin(t.Context(), ecr); env != nil || err != nil {
		t.Errorf("without a config: %v %v", env, err)
	}
	write(filepath.Join(cfg, "config.json"), `{"auths":{"ghcr.io":{}},"credHelpers":{"`+ecr+`":"ecr-login","bad.example":"ecr-login","empty.example":"ecr-login","gcr.io":"gcloud"}}`)
	env, err := ecrLogin(t.Context(), ecr)
	want := []string{"SYFT_REGISTRY_AUTH_AUTHORITY=" + ecr, "SYFT_REGISTRY_AUTH_USERNAME=AWS", "SYFT_REGISTRY_AUTH_PASSWORD=of role/pull", "SYFT_REGISTRY_AUTH_TOKEN="}
	if err != nil || !slices.Equal(env, want) {
		t.Errorf("%q %v", env, err)
	}
	for _, r := range []string{"ghcr.io", "gcr.io"} {
		if env, err := ecrLogin(t.Context(), r); env != nil || err != nil {
			t.Errorf("%s: %v %v", r, env, err)
		}
	}
	if _, err := ecrLogin(t.Context(), "bad.example"); err == nil || !strings.Contains(err.Error(), "no credentials for role/pull") {
		t.Errorf("a helper that fails: %v", err)
	}
	if _, err := ecrLogin(t.Context(), "empty.example"); err == nil {
		t.Error("a login without a name")
	}
	write(filepath.Join(cfg, "config.json"), `{"credsStore":"ecr-login"}`)
	if !usesECR(ecr) || !usesECR("public.ecr.aws") || usesECR("ghcr.io") {
		t.Error("the helper for every registry")
	}
}

package scan

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// egress is the way out of syft while it pulls one image: an HTTP proxy on the
// loopback, that checks each address when it connects to it. A registry says
// where to get a token and the layers, and whoever names an image chooses the
// registry: without it, syft would follow them to what only this pod reaches.
//
// What has a private address is refused, but the registry of the image itself,
// the hosts of private, and the ones where the registry of a cloud keeps its
// layers. The pod, its link and the metadata of the clouds always are.
//
// Go sends nothing for a literal loopback address through a proxy: these
// requests do not come here. What they are answered is not shown (cmdError).
type egress struct {
	host    string   // the registry of the image, without its port
	ports   []string // where it answers
	private []string // see CLI.PrivateHosts
	proxy   func(*http.Request) (*url.URL, error)
	lookup  func(ctx context.Context, host string) ([]netip.Addr, error)

	auth   string
	addr   string
	server *http.Server
	ctx    context.Context // ends with the pull, and every connection with it
	cancel context.CancelFunc

	mu      sync.Mutex
	pinned  []netip.Addr // of the registry: a name does not change address during a pull
	refused error        // the first one
	failed  error        // the last one that was let through
}

func newEgress(ctx context.Context, registry string, private []string) (*egress, error) {
	e := &egress{private: private, proxy: http.ProxyFromEnvironment, lookup: lookupHost}
	host, port, err := net.SplitHostPort(registry)
	if err != nil {
		host = strings.Trim(registry, "[]")
	}
	if e.host = canonical(host); e.host == "docker.io" {
		e.host = "index.docker.io" // the one that syft asks
	}
	if e.ports = []string{port}; port == "" {
		e.ports = []string{"443", "80"} // the second, in some cases (go-containerregistry, name.Registry.Scheme)
	}
	return e, e.start(ctx)
}

func lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func canonical(host string) string { return strings.TrimSuffix(strings.ToLower(host), ".") }

func (e *egress) start(ctx context.Context) error {
	secret := rand.Text()
	e.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte("syft:"+secret))
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("the proxy of syft: %w", err)
	}
	e.addr = (&url.URL{Scheme: "http", User: url.UserPassword("syft", secret), Host: l.Addr().String()}).String()
	e.ctx, e.cancel = context.WithCancel(ctx)
	e.server = &http.Server{Handler: e, ReadHeaderTimeout: 10 * time.Second, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelDebug)}
	go func() { _ = e.server.Serve(l) }()
	return nil
}

func (e *egress) close() {
	e.cancel()
	_ = e.server.Close()
}

// env makes a child process use the proxy, for every host.
func (e *egress) env() []string {
	var out []string
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
		out = append(out, name+"="+e.addr, strings.ToLower(name)+"="+e.addr)
	}
	return append(out, "NO_PROXY=", "no_proxy=")
}

// explain adds to the error of syft what it was not told: why it was not
// connected.
func (e *egress) explain(err error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case err == nil:
		return nil
	case e.refused != nil:
		return fmt.Errorf("syft was led to %w", e.refused)
	case e.failed != nil:
		return fmt.Errorf("%w: %s", err, truncate(Redact(withoutAnswers(e.failed.Error())), 300))
	}
	return err
}

func (e *egress) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(e.auth)) != 1 {
		http.Error(w, "not yours", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		e.tunnel(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "not a request to a proxy", http.StatusBadRequest)
		return
	}
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	via, addrs, err := e.route(r.Context(), "http", r.URL.Hostname(), port)
	if err != nil {
		e.refuse(w, err)
		return
	}
	t := &http.Transport{DisableKeepAlives: true, DisableCompression: true}
	if via != nil {
		t.Proxy = http.ProxyURL(via)
	} else {
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return dialAny(ctx, addrs, port) }
	}
	(&httputil.ReverseProxy{
		Rewrite:      func(*httputil.ProxyRequest) {}, // as it came: no X-Forwarded-For
		Transport:    t,
		ErrorLog:     e.server.ErrorLog,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) { e.refuse(w, err) },
	}).ServeHTTP(w, r)
}

func (e *egress) tunnel(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "want host:port", http.StatusBadRequest)
		return
	}
	via, addrs, err := e.route(r.Context(), "https", host, port)
	if err != nil {
		e.refuse(w, err)
		return
	}
	var there net.Conn
	if via != nil {
		there, err = connectVia(r.Context(), via, net.JoinHostPort(host, port))
	} else {
		there, err = dialAny(r.Context(), addrs, port)
	}
	if err != nil {
		e.refuse(w, err)
		return
	}
	defer there.Close()
	here, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer here.Close()
	defer context.AfterFunc(e.ctx, func() { here.Close(); there.Close() })()
	if _, err := io.WriteString(here, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	// syft waits for that answer before it says anything: nothing is buffered.
	go func() {
		_, _ = io.Copy(there, here)
		there.Close() // syft has gone: nobody reads the rest
	}()
	_, _ = io.Copy(here, there)
}

// refuse answers syft, and keeps the reason for explain: syft only shows the
// text of the status.
func (e *egress) refuse(w http.ResponseWriter, err error) {
	e.mu.Lock()
	var no *refusal
	if errors.As(err, &no) {
		if e.refused == nil {
			e.refused = err
		}
	} else {
		e.failed = err
	}
	e.mu.Unlock()
	code := http.StatusBadGateway
	if no != nil {
		code = http.StatusForbidden // not one that syft tries again
	}
	http.Error(w, http.StatusText(code), code)
}

// refusal is an address that syft is not connected to.
type refusal struct{ to, why string }

func (r *refusal) Error() string { return r.to + ", " + r.why }

const (
	whyNever   = "an address of the pod, of its link or of the metadata of a cloud: never reached"
	whyPrivate = "which has a private address and is not the registry of the image. " +
		"If its images need it, add that host to PAINDASH_REGISTRY_PRIVATE_HOSTS (registry.privateHosts)"
)

// route tells how to reach a host: through the proxy of the settings, if there
// is one for it, or at one of these addresses.
func (e *egress) route(ctx context.Context, scheme, host, port string) (via *url.URL, addrs []netip.Addr, err error) {
	host = canonical(host)
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 || host == "" {
		return nil, nil, fmt.Errorf("%q: not a host and its port", truncate(host+":"+port, 100))
	}
	to := net.JoinHostPort(host, port)
	if via, err = e.proxy(&http.Request{URL: &url.URL{Scheme: scheme, Host: to}}); err != nil {
		return nil, nil, err
	}
	if via != nil && via.Scheme != "http" && via.Scheme != "https" {
		return nil, nil, fmt.Errorf("a proxy over %q is not supported for the registries: http or https", via.Scheme)
	}
	addrs, err = e.resolve(ctx, host)
	if err != nil {
		if via != nil {
			return via, nil, nil // a name that only the proxy knows: it decides
		}
		return nil, nil, err
	}
	kinds := map[reach][]netip.Addr{}
	for _, a := range addrs {
		k := reachOf(a)
		kinds[k] = append(kinds[k], a)
	}
	switch {
	case len(kinds[public]) > 0:
		return via, kinds[public], nil
	case len(kinds[private]) > 0 && e.mayBePrivate(host, port):
		return via, kinds[private], nil
	case len(kinds[private]) > 0:
		return nil, nil, &refusal{to, whyPrivate}
	}
	return nil, nil, &refusal{to, whyNever}
}

func (e *egress) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	if host != e.host {
		return e.ask(ctx, host)
	}
	e.mu.Lock()
	pinned := e.pinned
	e.mu.Unlock()
	if pinned != nil {
		return pinned, nil
	}
	addrs, err := e.ask(ctx, host)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pinned == nil {
		e.pinned = addrs
	}
	return e.pinned, nil
}

func (e *egress) ask(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	addrs, err := e.lookup(ctx, host)
	if err == nil && len(addrs) == 0 {
		err = fmt.Errorf("lookup %s: no such host", host)
	}
	return addrs, err
}

// Where the registries of the clouds keep the layers, on names that belong to
// them. A private endpoint gives these a private address too.
var (
	ecrHost = regexp.MustCompile(`^[0-9]{12}\.dkr[.-]ecr(?:-fips)?\.([a-z0-9-]+)\.(?:amazonaws\.com(\.cn)?|on\.aws)$`)
	acrHost = regexp.MustCompile(`^([a-z0-9-]+)(?:\.[a-z0-9]+\.geo)?\.azurecr\.(io|cn|us)$`)
	acrData = regexp.MustCompile(`^([a-z0-9-]+)\.[a-z0-9]+\.data\.azurecr\.(io|cn|us)$`)
)

func (e *egress) mayBePrivate(host, port string) bool {
	if host == e.host && slices.Contains(e.ports, port) {
		return true
	}
	if port == "443" {
		if m := ecrHost.FindStringSubmatch(e.host); m != nil && strings.Replace(host, ".s3.dualstack.", ".s3.", 1) == "prod-"+m[1]+"-starport-layer-bucket.s3."+m[1]+".amazonaws.com"+m[2] {
			return true
		}
		if m, d := acrHost.FindStringSubmatch(e.host), acrData.FindStringSubmatch(host); m != nil && slices.Equal(m[1:], d[min(1, len(d)):]) {
			return true
		}
	}
	_, err := netip.ParseAddr(host)
	return slices.ContainsFunc(e.private, func(p string) bool {
		h, wanted := splitPattern(p)
		if err != nil && !strings.ContainsFunc(h, unicode.IsLetter) {
			return false // 10.0.* is about addresses, not about 10.0.example.com
		}
		ok, _ := path.Match(canonical(h), host)
		return ok && (wanted == "" || wanted == port)
	})
}

// splitPattern cuts host, host:port or an IPv6 address, bracketed when it has
// a port.
func splitPattern(p string) (host, port string) {
	if h, port, err := net.SplitHostPort(p); err == nil {
		return h, port
	}
	return strings.Trim(p, "[]"), ""
}

// ValidatePrivateHosts refuses entries that could never match, such as a URL.
func ValidatePrivateHosts(hosts []string) error {
	for _, p := range hosts {
		h, port := splitPattern(p)
		_, err := path.Match(h, "")
		if n, bad := strconv.ParseUint(port, 10, 16); port != "" && (bad != nil || n == 0) || strings.HasSuffix(p, ":") {
			err = errors.New("port")
		}
		if err != nil || h == "" || strings.ContainsAny(h, "/@ ") || strings.Trim(h, "*?.") == "" {
			return fmt.Errorf("%q: want a host, such as auth.example.com, *.example.com or gitlab.example.com:8443", p)
		}
	}
	return nil
}

// reach is who can be at an address.
type reach int

const (
	public  reach = iota
	private       // of the networks around the pod
	never         // the pod, its link, and what a cloud tells its machines
)

var (
	neverNets = prefixes(
		"0.0.0.0/8",
		"168.63.129.16/32",   // Azure
		"100.100.100.200/32", // Alibaba Cloud
		"192.0.0.192/32",     // Oracle Cloud
		"fd00:ec2::/32",      // AWS, over IPv6
		"fd20:ce::254/128",   // Google Cloud, over IPv6
	)
	privateNets = prefixes(
		"100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", // carriers, protocols, benchmarks, reserved
		"64:ff9b:1::/48", "2001::/32", "2002::/16", "fec0::/10", // translated, tunnelled, former local ones
	)
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
)

func prefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range list {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func reachOf(a netip.Addr) reach {
	a = a.Unmap().WithZone("")
	if nat64.Contains(a) { // the IPv4 internet, for a pod with IPv6 only
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	in := func(p netip.Prefix) bool { return p.Contains(a) }
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.IsLoopback(), a.IsLinkLocalUnicast(), a.IsMulticast(), slices.ContainsFunc(neverNets, in):
		return never
	case a.IsPrivate(), slices.ContainsFunc(privateNets, in):
		return private
	}
	return public
}

func dialAny(ctx context.Context, addrs []netip.Addr, port string) (conn net.Conn, err error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	for _, a := range addrs {
		if conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port)); err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// connectVia opens a tunnel to a host through the proxy of the settings.
func connectVia(ctx context.Context, via *url.URL, to string) (net.Conn, error) {
	port := via.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[via.Scheme]
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(via.Hostname(), port))
	if err != nil {
		return nil, fmt.Errorf("the proxy: %w", err)
	}
	if via.Scheme == "https" {
		conn = tls.Client(conn, &tls.Config{ServerName: via.Hostname(), MinVersion: tls.VersionTLS12})
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: to}, Host: to, Header: http.Header{}}
	if u := via.User; u != nil {
		pass, _ := u.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pass)))
	}
	var resp *http.Response
	if err = req.Write(conn); err == nil {
		resp, err = http.ReadResponse(bufio.NewReader(conn), req) // nothing follows before syft speaks
	}
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s for %s", resp.Status, to)
	}
	if !stop() && err == nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("the proxy: %w", err)
	}
	return conn, nil
}

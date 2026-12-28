package api

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
)

// Metrics feed an existing Prometheus stack. They are computed in the
// background (at scrape time they can exceed a 10 s scrape timeout on a large
// inventory): a scrape only reads the last snapshot.
// envLabel is not "env": Thanos and federation overwrite series labels with
// their external labels, env included.
const envLabel = "environment"

var (
	descVulns = prometheus.NewDesc("paindash_vulnerabilities",
		"Distinct (vulnerability, package) pairs affecting running workloads.", []string{envLabel, "severity"}, nil)
	descKEV = prometheus.NewDesc("paindash_kev_vulnerabilities",
		"Distinct vulnerabilities listed in CISA KEV affecting running workloads.", []string{envLabel}, nil)
	descCritFix = prometheus.NewDesc("paindash_critical_fixable_vulnerabilities",
		"Distinct critical vulnerabilities with a fix available.", []string{envLabel}, nil)
	descImages = prometheus.NewDesc("paindash_images",
		"Running images by scan status.", []string{envLabel, "status"}, nil)
	descWorkload = prometheus.NewDesc("paindash_workload_vulnerabilities",
		"Distinct critical/high vulnerabilities per workload.", []string{envLabel, "cluster", "namespace", "kind", "workload", "severity"}, nil)
	descWorkloadKEV = prometheus.NewDesc("paindash_workload_kev_vulnerabilities",
		"Distinct KEV vulnerabilities per workload.", []string{envLabel, "cluster", "namespace", "kind", "workload"}, nil)
	descEOL = prometheus.NewDesc("paindash_workload_eol",
		"1 for each distribution past its end of life that a workload runs.", []string{envLabel, "cluster", "namespace", "kind", "workload", "distro"}, nil)
	descExposure = prometheus.NewDesc("paindash_workload_exposure",
		"1 for the exposure of each workload (internet, internal or none), to join with the others.", []string{envLabel, "cluster", "namespace", "kind", "workload", "exposure"}, nil)
	descDBBuilt = prometheus.NewDesc("paindash_vulndb_built_timestamp_seconds",
		"Build time of the vulnerability database in use.", nil, nil)
	descSync = prometheus.NewDesc("paindash_inventory_last_sync_timestamp_seconds",
		"Last successful inventory sync.", nil, nil)
	descSkipped = prometheus.NewDesc("paindash_inventory_skipped_containers",
		"Running containers left out of the inventory at the last sync: without a manifest digest, not an OCI reference, or of a registry that is not allowed.", []string{"reason"}, nil)
	descOnHold = prometheus.NewDesc("paindash_scans_on_hold",
		"1 while the scans wait for the vulnerability database or for a scanner that is away.", nil, nil)
	descAccessValid = prometheus.NewDesc("paindash_access_file_valid",
		"1 while the file of the access policy is one. 0: it is gone or invalid, and the previous policy stays in force.", nil, nil)
	descException = prometheus.NewDesc("paindash_exception_expiry_timestamp_seconds",
		"When each active exception expires, less the ones that another one outlasts. namespace, workload, container and max_version are empty where it covers all of them.",
		[]string{"vulnerability", "package", "namespace", "workload", "container", "max_version"}, nil)
	descClients = prometheus.NewDesc("paindash_stream_clients",
		"Browsers connected to the live stream.", nil, nil)
	descComputed = prometheus.NewDesc("paindash_metrics_computed_timestamp_seconds",
		"When the vulnerability metrics above were last computed.", nil, nil)
)

type metricsSnapshot struct {
	metrics []prometheus.Metric
	at      time.Time
}

type collector struct {
	s     *Server
	hist  *historian
	facts *factRecorder
	mu    sync.Mutex
	last  metricsSnapshot
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descVulns, descKEV, descCritFix, descImages, descWorkload, descWorkloadKEV, descEOL, descExposure, descDBBuilt, descSync, descSkipped, descOnHold, descAccessValid, descException, descClients, descComputed} {
		ch <- d
	}
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(descClients, prometheus.GaugeValue, float64(c.s.Hub.Clients()))
	c.mu.Lock()
	snap := c.last
	c.mu.Unlock()
	if snap.at.IsZero() {
		return
	}
	ch <- prometheus.MustNewConstMetric(descComputed, prometheus.GaugeValue, float64(snap.at.Unix()))
	for _, m := range snap.metrics {
		ch <- m
	}
}

// refresh computes a new snapshot: findings once per env, reused for the
// summary and the workloads.
func (c *collector) refresh(ctx context.Context) error {
	ds, err := c.s.everything(ctx) // the metrics, and the history they record, are of everything
	if err != nil {
		return err
	}
	var ms []prometheus.Metric
	add := func(d *prometheus.Desc, v float64, labels ...string) {
		ms = append(ms, prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...))
	}
	for _, key := range []struct {
		desc *prometheus.Desc
		key  string
	}{{descDBBuilt, store.StateVulnDBBuilt}} {
		if t := stateTime(ds, key.key); t != nil {
			add(key.desc, float64(t.Unix()))
		}
	}
	if t, err := c.s.Store.StateTime(ctx, store.StateInventorySync); err == nil && !t.IsZero() {
		add(descSync, float64(t.Unix())) // live: no-op syncs do not reload ds
	}
	if c.s.Skipped != nil {
		for reason, n := range c.s.Skipped() {
			add(descSkipped, float64(n), reason)
		}
	}
	if c.s.ScansOnHold != nil {
		onHold := 0.0
		if c.s.ScansOnHold() {
			onHold = 1
		}
		add(descOnHold, onHold)
	}
	if c.s.AccessValid != nil {
		valid := 0.0
		if c.s.AccessValid() {
			valid = 1
		}
		add(descAccessValid, valid)
	}
	now := time.Now()
	for _, e := range lastExceptions(ds.Exceptions, now) {
		add(descException, float64(e.ExpiresAt.Unix()), e.VulnID, e.Package, e.Namespace, e.Workload, e.Container, e.MaxVersion)
	}
	pending := map[string]bool{}
	for _, e := range c.s.envInfos(ds, access.Open()) {
		env := e.Name
		ev := c.s.envView(ds, env, scope{})
		sum := ev.summary
		pending[env] = sum.Images.Pending > 0
		if err := c.hist.observe(ctx, env, sum, now); err != nil {
			c.s.Log.Warn("history", "env", env, "err", err)
		}
		for sev, n := range sum.BySeverity {
			add(descVulns, float64(n), env, string(sev))
		}
		add(descKEV, float64(sum.KEV), env)
		add(descCritFix, float64(sum.CriticalFixable), env)
		for status, n := range map[string]int{"scanned": sum.Images.Scanned, "pending": sum.Images.Pending, "failed": sum.Images.Failed} {
			add(descImages, float64(n), env, status)
		}
		for _, w := range ev.workloads {
			for _, sev := range []model.Severity{model.Critical, model.High} {
				add(descWorkload, float64(w.Counts[sev]), env, w.Cluster, w.Namespace, w.Kind, w.Name, string(sev))
			}
			add(descWorkloadKEV, float64(w.KEV), env, w.Cluster, w.Namespace, w.Kind, w.Name)
			if ds.State[store.StateExposure] == "1" {
				add(descExposure, 1, env, w.Cluster, w.Namespace, w.Kind, w.Name, w.Exposure)
			}
			eol := map[string]bool{}
			for _, ct := range w.Containers {
				if ct.DistroEOL && !eol[ct.Distro] {
					eol[ct.Distro] = true
					add(descEOL, 1, env, w.Cluster, w.Namespace, w.Kind, w.Name, ct.Distro)
				}
			}
		}
	}
	if err := c.facts.record(ctx, ds, pending, now); err != nil {
		c.s.Log.Warn("history facts", "err", err)
	}
	c.mu.Lock()
	c.last = metricsSnapshot{metrics: ms, at: time.Now()}
	c.mu.Unlock()
	return nil
}

func (c *collector) run(ctx context.Context, every time.Duration) {
	for {
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		if err := c.refresh(rctx); err != nil && ctx.Err() == nil {
			c.s.Log.Warn("metrics refresh", "err", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// MetricsHandler serves /metrics, refreshed in the background every 30 s
// until ctx ends (recording the history on the way). It is exposed on the
// internal port only, never through Pomerium.
func (s *Server) MetricsHandler(ctx context.Context) http.Handler {
	every := cmp.Or(s.HistoryEvery, 5*time.Minute)
	c := &collector{s: s, hist: &historian{s: s, every: every}, facts: &factRecorder{s: s, every: every}}
	go c.run(ctx, 30*time.Second)
	reg := prometheus.NewRegistry()
	reg.MustRegister(c, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}

// lastExceptions leaves out the exceptions that expired and those that another
// one outlasts: nothing comes back when they expire. No two of the others have
// the same scope.
func lastExceptions(all []model.Exception, now time.Time) []model.Exception {
	type about struct{ vuln, pkg string }
	by := map[about][]model.Exception{}
	for _, e := range all {
		if e.ExpiresAt.After(now) {
			k := about{e.VulnID, e.Package}
			by[k] = append(by[k], e)
		}
	}
	var out []model.Exception
	for _, es := range by {
		for _, e := range es {
			if !slices.ContainsFunc(es, func(o model.Exception) bool { return o.Outlasts(e) }) {
				out = append(out, e)
			}
		}
	}
	return out
}

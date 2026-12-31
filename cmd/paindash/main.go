// Command paindash serves the CVE dashboard and runs its pipeline.
//
//	paindash                 run the server (configuration from PAINDASH_* env vars)
//	paindash snapshot        print the running containers seen through Prometheus
//	paindash scan REF        scan one image (repo@sha256:...) and print its findings
//	paindash hash-password   print the bcrypt hash of a password, for PAINDASH_USERS_FILE
//	paindash token list      print the API tokens of every user
//	paindash token revoke    revoke one by its id, or all those of a user by their name
//	paindash access check    tell whether a file is an access policy, and what it says
//	paindash access explain  tell what the members of some groups may do with it
package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/api"
	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/dbauth"
	"github.com/n0cl0ud/paindash/internal/demo"
	"github.com/n0cl0ud/paindash/internal/enrich"
	"github.com/n0cl0ud/paindash/internal/inventory"
	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/pipeline"
	"github.com/n0cl0ud/paindash/internal/scan"
	"github.com/n0cl0ud/paindash/internal/store"
	"github.com/n0cl0ud/paindash/internal/view"
	"github.com/n0cl0ud/paindash/web"
)

func main() {
	level := slog.LevelInfo
	if env("PAINDASH_LOG_LEVEL", "") == "debug" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "snapshot":
		err = snapshot(ctx)
	case len(os.Args) > 2 && os.Args[1] == "scan":
		err = scanOne(ctx, os.Args[2])
	case len(os.Args) > 1 && os.Args[1] == "hash-password":
		err = hashPassword()
	case len(os.Args) > 1 && os.Args[1] == "token":
		err = tokenCommand(ctx, os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "access":
		err = accessCommand(os.Stdout, os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "scanner":
		err = serveScanner(ctx, log)
	default:
		err = run(ctx, log)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) error {
	demoMode := boolEnv("PAINDASH_DEMO")
	envs := envNames()

	st, err := openStore(ctx, intEnv("PAINDASH_DB_MAX_CONNS", 4))
	if err != nil {
		return err
	}
	defer st.Close()

	hub := live.NewHub()
	emitter := &pipeline.Emitter{Store: st, Hub: hub, Log: log}

	var source inventory.Source
	var scanner scan.Scanner
	rules := scan.RulesVersion
	syncEvery := duration("PAINDASH_SYNC_INTERVAL", 30*time.Second)
	rematchEvery := duration("PAINDASH_REMATCH_INTERVAL", time.Hour)
	if demoMode {
		log.Warn("DEMO mode: simulated clusters and scanner")
		source = demo.NewSource(duration("PAINDASH_DEMO_CHANGE_EVERY", 15*time.Second))
		scanner = demo.NewScanner(duration("PAINDASH_DEMO_DB_EVERY", 2*time.Minute))
		syncEvery = duration("PAINDASH_SYNC_INTERVAL", 3*time.Second)
		rematchEvery = duration("PAINDASH_REMATCH_INTERVAL", 20*time.Second)
	} else {
		if source, err = prometheusSource(envs); err != nil {
			return err
		}
		if scanner, rules, err = scannerFor(log); err != nil {
			return err
		}
	}

	var enricher *pipeline.Enricher
	if !demoMode && env("PAINDASH_ENRICH", "on") != "off" {
		enricher = &pipeline.Enricher{
			Client: &enrich.Client{}, Store: st, Hub: hub, Emit: emitter, Log: log,
			KEVEvery: duration("PAINDASH_KEV_INTERVAL", time.Hour), EPSSEvery: 24 * time.Hour,
		}
	}
	worker := &pipeline.Worker{
		Scanner: scanner, Rules: rules, Store: st, Hub: hub, Emit: emitter, Enricher: enricher, Log: log,
		Concurrency: intEnv("PAINDASH_SCAN_CONCURRENCY", 2), RematchEvery: rematchEvery,
		PriorityEnv: envs[0], MaxAttempts: 3,
		ProgressEvery: duration("PAINDASH_PROGRESS_INTERVAL", time.Minute),
	}
	syncer := &pipeline.Syncer{
		Source: source, Store: st, Hub: hub, Emit: emitter, Log: log,
		Interval: syncEvery, Grace: 15 * time.Minute, OnNewImages: worker.Wake,
		Retention: duration("PAINDASH_RETENTION", 30*24*time.Hour),
	}

	srv := &api.Server{Store: st, Hub: hub, Envs: envs, Source: source.Name(), Demo: demoMode, Log: log,
		PublicURL: os.Getenv("PAINDASH_PUBLIC_URL"),
		FirstParty: view.FirstParty{
			Owners:     list(os.Getenv("PAINDASH_GITHUB_OWNERS")),
			Registries: list(env("PAINDASH_FIRST_PARTY_REGISTRIES", "ghcr.io")),
			Mirrors:    list(os.Getenv("PAINDASH_PULL_THROUGH_PREFIXES")),
		},
		GitOpsRepo: os.Getenv("PAINDASH_GITOPS_REPO"),
		Promotion:  list(env("PAINDASH_PROMOTION", "dev,test,prod")),
	}
	if p, ok := source.(*inventory.Prometheus); ok {
		srv.Skipped = p.Skipped
	}
	srv.ScansOnHold = worker.OnHold
	if err := srv.FirstParty.Validate(); err != nil {
		return fmt.Errorf("PAINDASH_FIRST_PARTY_REGISTRIES, PAINDASH_PULL_THROUGH_PREFIXES: %w", err)
	}
	if demoMode {
		// The simulated images of the fictitious "acme" org are its own.
		srv.FirstParty.Registries = append(srv.FirstParty.Registries, demo.Registry)
		if len(srv.FirstParty.Owners) == 0 {
			srv.FirstParty.Owners, srv.GitOpsRepo = []string{"acme"}, cmp.Or(srv.GitOpsRepo, "acme/gitops")
		}
		srv.HistoryEvery = 20 * time.Second
		srv.HistoryBackfill = func(env string, first model.HistoryPoint) []model.HistoryPoint {
			return demo.History(env, first, 75)
		}
	}
	if ui, err := fs.Sub(web.Dist, "dist"); err == nil {
		if _, err := fs.Stat(ui, "index.html"); err == nil {
			srv.UI = ui
		}
	}
	policy, accessFile, err := accessPolicy(log)
	if err != nil {
		return err
	}
	srv.Policy = policy.Policy // what the ones who get in read and do
	if accessFile != nil {
		// Looked at for the metrics too: without a request, nothing else would.
		srv.AccessValid = func() bool { accessFile.Policy(); return accessFile.Valid() }
	}
	proxies, err := auth.ParseProxies(list(os.Getenv("PAINDASH_TRUSTED_PROXIES")))
	if err != nil {
		return fmt.Errorf("PAINDASH_TRUSTED_PROXIES: %w", err)
	}
	switch mode := env("PAINDASH_AUTH", "pomerium"); mode {
	case "pomerium":
		jwks, aud := os.Getenv("PAINDASH_POMERIUM_JWKS_URL"), os.Getenv("PAINDASH_POMERIUM_AUDIENCE")
		if jwks == "" || aud == "" {
			return errors.New("PAINDASH_POMERIUM_JWKS_URL and PAINDASH_POMERIUM_AUDIENCE are required (or PAINDASH_AUTH=disabled for local dev)")
		}
		// The links of the prompts: never from the Host of a request.
		srv.PublicURL = cmp.Or(srv.PublicURL, "https://"+aud)
		policy.Principals = auth.NewPrincipals(st, log) // the groups of each assertion, for the API tokens
		p := auth.NewPomerium(ctx, jwks, aud, os.Getenv("PAINDASH_POMERIUM_ISSUER"), policy, log)
		srv.Auth, srv.Tokens = p.Middleware, auth.NewTokens(st, mode, policy, nil, log)
	case "oidc", "local":
		keyFile := os.Getenv("PAINDASH_SESSION_KEY_FILE")
		var key []byte
		if keyFile == "" {
			log.Info("the key of the session cookies is in the database: PAINDASH_SESSION_KEY_FILE keeps it out of it and of its backups")
			key, err = st.Secret(ctx, "session", 32)
		} else {
			err = st.DeleteSecret(ctx, "session") // never to be used again
		}
		if err != nil {
			return fmt.Errorf("session key: %w", err)
		}
		if mode == "oidc" {
			policy.Principals = auth.NewPrincipals(st, log) // the groups of each sign-in, for the API tokens
		}
		sc := auth.SessionConfig{
			Key: key, KeyFile: keyFile, Revocations: st, PublicURL: os.Getenv("PAINDASH_PUBLIC_URL"),
			TTL: duration("PAINDASH_SESSION_TTL", 0), Proxies: proxies, Policy: policy, Log: log,
		}
		var sessions *auth.Sessions
		if mode == "oidc" {
			sessions, err = auth.NewOIDC(ctx, auth.OIDCConfig{
				Issuer:       os.Getenv("PAINDASH_OIDC_ISSUER"),
				ClientID:     os.Getenv("PAINDASH_OIDC_CLIENT_ID"),
				ClientSecret: os.Getenv("PAINDASH_OIDC_CLIENT_SECRET"),
				Scopes:       list(os.Getenv("PAINDASH_OIDC_SCOPES")),
				GroupsClaim:  os.Getenv("PAINDASH_OIDC_GROUPS_CLAIM"),
				TrustEmail:   boolEnv("PAINDASH_OIDC_TRUST_EMAIL"),
			}, sc)
		} else {
			sessions, err = auth.NewLocal(os.Getenv("PAINDASH_USERS_FILE"), sc)
		}
		if err != nil {
			return err
		}
		srv.Auth, srv.SignOut, srv.Tokens = sessions.Middleware, true, auth.NewTokens(st, mode, policy, sessions, log)
	case "disabled":
		log.Warn("authentication DISABLED: anyone reaching the port can read everything and record exceptions (as \"anonymous\"); only for local use or behind an authenticating proxy")
		srv.AuthDisabled = true
	default:
		return fmt.Errorf("PAINDASH_AUTH: unknown mode %q (pomerium, oidc, local or disabled)", mode)
	}

	if srv.Tokens != nil {
		srv.Tokens.Proxies = proxies
		srv.Tokens.GroupsMaxAge = duration("PAINDASH_TOKEN_GROUPS_MAX_AGE", auth.DefaultGroupsMaxAge)
		if err := srv.Tokens.Load(ctx); err != nil {
			return fmt.Errorf("read the API tokens: %w", err)
		}
	}

	go hub.Run(ctx)
	go syncer.Run(ctx)
	go worker.Run(ctx)
	if enricher != nil {
		go enricher.Run(ctx)
	}

	// Public port, behind the authenticating proxy.
	public := api.NewHTTPServer(env("PAINDASH_LISTEN", ":8080"), srv.Handler())
	public.RegisterOnShutdown(srv.CloseStreams)
	// Internal port: probes and Prometheus scraping, never routed by the proxy.
	internal := http.NewServeMux()
	internal.Handle("GET /metrics", srv.MetricsHandler(ctx))
	internal.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	internal.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		// Busy scans can hold every pooled connection for a moment: give the
		// ping time to get one instead of flapping the pod out of the Service.
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := st.Ping(ctx); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	private := api.NewHTTPServer(env("PAINDASH_INTERNAL_LISTEN", ":9090"), internal)
	private.WriteTimeout = api.WriteTimeout

	errc := make(chan error, 2)
	for _, s := range []*http.Server{public, private} {
		go func() {
			log.Info("listening", "addr", s.Addr)
			if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = private.Shutdown(shutdown)
	return public.Shutdown(shutdown)
}

func prometheusSource(envs []string) (*inventory.Prometheus, error) {
	u := os.Getenv("PAINDASH_PROMETHEUS_URL")
	if u == "" {
		return nil, errors.New("set PAINDASH_PROMETHEUS_URL: a Prometheus-compatible API with the kube-state-metrics series (or PAINDASH_DEMO=1)")
	}
	classes, err := inventory.ParseLevels(list(os.Getenv("PAINDASH_INGRESS_CLASSES")))
	if err != nil {
		return nil, fmt.Errorf("PAINDASH_INGRESS_CLASSES: %w", err)
	}
	gateways, err := inventory.ParseLevels(list(os.Getenv("PAINDASH_GATEWAY_CLASSES")))
	if err != nil {
		return nil, fmt.Errorf("PAINDASH_GATEWAY_CLASSES: %w", err)
	}
	balancers, err := inventory.ParseLevels(list(os.Getenv("PAINDASH_LOAD_BALANCERS")))
	if err != nil {
		return nil, fmt.Errorf("PAINDASH_LOAD_BALANCERS: %w", err)
	}
	nodePorts := os.Getenv("PAINDASH_NODE_PORTS")
	if !slices.Contains([]string{"", model.ExposureInternet, model.ExposureInternal, model.ExposureNone}, nodePorts) {
		return nil, fmt.Errorf("PAINDASH_NODE_PORTS: %q: want internet, internal or none", nodePorts)
	}
	registries := list(os.Getenv("PAINDASH_REGISTRY_ALLOW"))
	if err := scan.ValidateRegistries(registries); err != nil {
		return nil, fmt.Errorf("PAINDASH_REGISTRY_ALLOW: %w", err)
	}
	headers := map[string]string{}
	for _, kv := range list(os.Getenv("PAINDASH_PROMETHEUS_HEADERS")) {
		name, value, _ := strings.Cut(kv, "=")
		if name == "" || value == "" {
			return nil, fmt.Errorf("PAINDASH_PROMETHEUS_HEADERS: %q: want Name=value", kv)
		}
		headers[name] = value
	}
	// Read at each query; checked now, as a missing file is a deployment error.
	token := os.Getenv("PAINDASH_PROMETHEUS_BEARER_TOKEN_FILE")
	if token != "" {
		if _, err := os.ReadFile(token); err != nil {
			return nil, fmt.Errorf("PAINDASH_PROMETHEUS_BEARER_TOKEN_FILE: %w", err)
		}
		if pu, err := url.Parse(u); err == nil && pu.User != nil {
			return nil, errors.New("PAINDASH_PROMETHEUS_URL has credentials and PAINDASH_PROMETHEUS_BEARER_TOKEN_FILE is set: keep one")
		}
	}
	client, err := inventory.NewClient(os.Getenv("PAINDASH_PROMETHEUS_CA_FILE"))
	if err != nil {
		return nil, fmt.Errorf("PAINDASH_PROMETHEUS_CA_FILE: %w", err)
	}
	return &inventory.Prometheus{
		URL:               u,
		Envs:              envs,
		EnvLabel:          os.Getenv("PAINDASH_ENV_LABEL"),
		ClusterLabel:      os.Getenv("PAINDASH_CLUSTER_LABEL"),
		DefaultEnv:        os.Getenv("PAINDASH_DEFAULT_ENV"),
		DefaultCluster:    os.Getenv("PAINDASH_DEFAULT_CLUSTER"),
		PublicEntrypoints: list(os.Getenv("PAINDASH_PUBLIC_ENTRYPOINTS")),
		IngressClasses:    classes,
		GatewayClasses:    gateways,
		LoadBalancers:     balancers,
		NodePorts:         nodePorts,
		Registries:        registries,
		BearerTokenFile:   token,
		Headers:           headers,
		Client:            client,
		Log:               slog.Default(),
	}, nil
}

// snapshot prints the inventory as seen through Prometheus, to validate the
// source without a database.
func snapshot(ctx context.Context) error {
	src, err := prometheusSource(envNames())
	if err != nil {
		return err
	}
	cs, err := src.Snapshot(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ENV\tCLUSTER\tNAMESPACE\tKIND\tNAME\tCONTAINER\tIMAGE\tDIGEST\tEXPOSURE")
	for _, c := range cs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%.19s\t%s\n", c.Env, c.Cluster, c.Namespace, c.Kind, c.Name, c.Container, c.Image, c.Digest, c.Exposure)
	}
	return tw.Flush()
}

// databaseAWSIAM is the PAINDASH_DATABASE_AUTH of Amazon RDS and Aurora.
const databaseAWSIAM = "aws-iam"

func openStore(ctx context.Context, conns int) (*store.Store, error) {
	// Either a URL, or the standard PGHOST/PGUSER/PGPASSWORD/... variables.
	dbURL := os.Getenv("PAINDASH_DATABASE_URL")
	if dbURL == "" && os.Getenv("PGHOST") == "" {
		return nil, errors.New("set PAINDASH_DATABASE_URL or the PG* variables (PGHOST, PGUSER, PGPASSWORD, PGDATABASE)")
	}
	opts := store.Options{MaxConns: conns, Warn: slog.Default().Warn}
	switch mode := env("PAINDASH_DATABASE_AUTH", "password"); mode {
	case "password":
	case databaseAWSIAM:
		tokens, err := dbauth.AWSIAM(ctx, slog.Default().Warn)
		if err != nil {
			return nil, fmt.Errorf("PAINDASH_DATABASE_AUTH: %w", err)
		}
		opts.Token = tokens
	default:
		return nil, fmt.Errorf("PAINDASH_DATABASE_AUTH: unknown mode %q (password or aws-iam)", mode)
	}
	st, err := store.OpenWith(ctx, dbURL, opts)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return st, nil
}

// tokenCommand lists and revokes the API tokens of everyone, for those who run
// paindash: "list", or "revoke" with an id or the name of a user.
func tokenCommand(ctx context.Context, args []string) error {
	usage := errors.New("usage: paindash token list | paindash token revoke <id or user>")
	if len(args) == 0 || args[0] == "list" && len(args) != 1 || args[0] == "revoke" && (len(args) != 2 || args[1] == "") || args[0] != "list" && args[0] != "revoke" {
		return usage
	}
	st, err := openStore(ctx, 1)
	if err != nil {
		return err
	}
	defer st.Close()
	if args[0] == "revoke" {
		var n int64
		if id, perr := strconv.ParseInt(args[1], 10, 64); perr == nil {
			var ok bool
			if ok, err = st.RevokeToken(ctx, id, ""); ok {
				n = 1
			}
		} else {
			n, err = st.RevokeTokensOf(ctx, args[1])
		}
		if err == nil && n == 0 {
			err = fmt.Errorf("no token with the id, or of the user, %q", args[1])
		}
		if err == nil {
			fmt.Printf("%d revoked\n", n)
		}
		return err
	}
	tokens, err := st.Tokens(ctx, "")
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tOWNER\tNAME\tROLE\tLIMITED TO\tCREATED\tEXPIRES\tLAST USED")
	for _, t := range tokens {
		used := "never"
		if t.LastUsedAt != nil {
			used = t.LastUsedAt.UTC().Format(time.DateOnly)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, t.Owner, t.Name, t.Role, access.SelectorOf(t.Scope), t.CreatedAt.UTC().Format(time.DateOnly), t.ExpiresAt.UTC().Format(time.DateOnly), used)
	}
	return tw.Flush()
}

// accessPolicy returns who gets in and what they may do: the bindings of
// PAINDASH_ACCESS_FILE, or the two lists of groups, never both. file is nil
// without a policy file.
func accessPolicy(log *slog.Logger) (policy auth.Policy, file *access.File, err error) {
	policy = auth.Policy{Allowed: list(os.Getenv("PAINDASH_ALLOWED_GROUPS")), Editors: list(os.Getenv("PAINDASH_EDITOR_GROUPS"))}
	path := os.Getenv("PAINDASH_ACCESS_FILE")
	switch {
	case path == "":
		return policy, nil, nil
	case len(policy.Allowed)+len(policy.Editors) > 0:
		return policy, nil, errors.New("PAINDASH_ACCESS_FILE replaces PAINDASH_ALLOWED_GROUPS and PAINDASH_EDITOR_GROUPS: remove them, and give their groups a binding in the file")
	case env("PAINDASH_AUTH", "pomerium") == "disabled":
		return policy, nil, errors.New("PAINDASH_ACCESS_FILE needs to know who asks: not with PAINDASH_AUTH=disabled")
	}
	if file, err = access.FromFile(path, log.Info, log.Warn); err != nil {
		return policy, nil, fmt.Errorf("PAINDASH_ACCESS_FILE: %w", err)
	}
	log.Info("access policy", "file", path, "bindings", len(file.Policy().Describe()))
	return auth.Policy{Access: file}, file, nil
}

// accessCommand checks a policy file, or explains what it gives to some
// groups, without a database: for the pipeline of the repository that holds it.
//
//	paindash access check FILE
//	paindash access explain FILE GROUP[,GROUP...] [ENV CLUSTER NAMESPACE/WORKLOAD]
func accessCommand(out io.Writer, args []string) error {
	usage := errors.New("usage: paindash access check FILE | paindash access explain FILE GROUP[,GROUP...] [ENV CLUSTER NAMESPACE/WORKLOAD]")
	if len(args) < 2 {
		return usage
	}
	data, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	p, warnings, err := access.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", args[1], err)
	}
	switch {
	case args[0] == "check" && len(args) == 2:
		for _, line := range p.Describe() {
			fmt.Fprintln(out, line)
		}
		for _, w := range warnings {
			fmt.Fprintln(out, "warning:", w)
		}
		return nil
	case args[0] == "explain" && (len(args) == 3 || len(args) == 6):
		var env, cluster, namespace, workload string
		if len(args) == 6 {
			var found bool
			if env, cluster = args[3], args[4]; true {
				namespace, workload, found = strings.Cut(args[5], "/")
			}
			if !found || namespace == "" || workload == "" {
				return usage
			}
		}
		for _, line := range p.Explain(list(args[2]), env, cluster, namespace, workload) {
			fmt.Fprintln(out, line)
		}
		return nil
	}
	return usage
}

// scannerFor returns the scanner of this paindash and its matching rules:
// another process, or syft and grype in this one's container.
func scannerFor(log *slog.Logger) (scan.Scanner, string, error) {
	u := os.Getenv("PAINDASH_SCANNER_URL")
	if u == "" {
		cli, err := localScanner()
		if err != nil {
			return nil, "", err
		}
		cli.Warn = log.Warn
		if os.Getenv("PAINDASH_DATABASE_AUTH") == databaseAWSIAM {
			log.Warn("syft and grype run in the container that holds the IAM role of the database: a scanner of its own (PAINDASH_SCANNER_URL) keeps that role from the images they read")
		}
		return cli, scan.Rules(cli.Upstream), nil
	}
	switch parsed, err := url.Parse(u); {
	case err != nil || parsed.Host == "" || parsed.Scheme != "http" && parsed.Scheme != "https":
		return nil, "", fmt.Errorf("PAINDASH_SCANNER_URL: %q is not the https URL of a scanner", u)
	case parsed.Scheme == "http":
		// Until 0.7.1 a scanner listened in clear, on port 8081.
		return nil, "", fmt.Errorf("PAINDASH_SCANNER_URL: %q: a scanner listens with TLS, on port 8443 unless its PAINDASH_SCANNER_LISTEN says otherwise: https://%s:8443, with the same token", u, parsed.Hostname())
	}
	token, err := scannerToken()
	if err != nil {
		return nil, "", err
	}
	extra, err := scan.ParseUpstream(os.Getenv("PAINDASH_UPSTREAM_PACKAGES"))
	if err != nil {
		return nil, "", fmt.Errorf("PAINDASH_UPSTREAM_PACKAGES: %w", err)
	}
	for _, name := range []string{"PAINDASH_PULL_SECRET", "PAINDASH_ECR_REGISTRIES", "PAINDASH_REGISTRY_PRIVATE_HOSTS", "PAINDASH_GRYPE_DB_URL"} {
		if os.Getenv(name) != "" {
			log.Warn(name + " is not used here: it is a setting of the scanner")
		}
	}
	rules := scan.Rules(extra)
	return &scan.Remote{URL: u, Token: token, Rules: rules}, rules, nil
}

// scannerToken is what a scanner and its paindash know each other by: a file
// that both have, read at each call, which never crosses. Checked now, as a
// missing file is a deployment error.
func scannerToken() (scan.Token, error) {
	const name = "PAINDASH_SCANNER_TOKEN_FILE"
	file := os.Getenv(name)
	if file == "" {
		return nil, errors.New(name + ": paindash and its scanner need the file of the token they share")
	}
	token := scan.TokenFile(file)
	if _, err := token(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return token, nil
}

// scannerServer is `paindash scanner`: syft and grype for a paindash that has
// neither. What the images contain is parsed here, where there is no database
// to reach and no secret of paindash to read.
func scannerServer(log *slog.Logger) (*http.Server, *scan.Server, error) {
	token, err := scannerToken()
	if err != nil {
		return nil, nil, err
	}
	cli, err := localScanner()
	if err != nil {
		return nil, nil, err
	}
	cli.Warn = log.Warn
	registries := list(os.Getenv("PAINDASH_REGISTRY_ALLOW"))
	if err := scan.ValidateRegistries(registries); err != nil {
		return nil, nil, fmt.Errorf("PAINDASH_REGISTRY_ALLOW: %w", err)
	}
	for _, name := range []string{"PAINDASH_DATABASE_URL", "PGPASSWORD", "PAINDASH_OIDC_CLIENT_SECRET"} {
		if os.Getenv(name) != "" {
			log.Warn(name + " is set in the scanner, which has no use for it: an image that takes a scanner over reads it")
		}
	}
	scanner := &scan.Server{Scanner: cli, Rules: scan.Rules(cli.Upstream), Token: token, Registries: registries, Warn: log.Warn}
	return &http.Server{
		Addr: env("PAINDASH_SCANNER_LISTEN", ":8443"), Handler: scanner.Handler(),
		// With the key of the token, and HTTP/1.1: a connection is a call.
		TLSConfig: scanner.TLS(), TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		// No other timeout: an SBOM takes minutes to make, and seconds to cross.
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
	}, scanner, nil
}

func serveScanner(ctx context.Context, log *slog.Logger) error {
	srv, scanner, err := scannerServer(log)
	if err != nil {
		return err
	}
	// Scans are refused until then: /readyz tells the kubelet.
	go func() {
		scanner.Load(ctx, log.Warn)
		if ctx.Err() == nil {
			log.Info("vulnerability DB ready")
		}
	}()
	errc := make(chan error, 1)
	go func() {
		log.Info("scanner listening", "addr", srv.Addr)
		if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	// The scans in progress stop with their requests: paindash asks again.
	return srv.Close()
}

// localScanner runs syft and grype in the container of this process, with the
// registry credentials and the vulnerability DB mirror of its settings.
func localScanner() (*scan.CLI, error) {
	cli, err := scannerCLI()
	if err != nil {
		return nil, err
	}
	if u := os.Getenv("PAINDASH_GRYPE_DB_URL"); u != "" {
		os.Setenv("GRYPE_DB_UPDATE_URL", u) // a mirror, for air-gapped clusters; inherited by grype
	}
	if pull, ecr := os.Getenv("PAINDASH_PULL_SECRET"), list(os.Getenv("PAINDASH_ECR_REGISTRIES")); pull != "" || len(ecr) > 0 {
		dir, err := scan.PrepareDockerConfig(pull, ecr, filepath.Join(os.TempDir(), "docker"))
		if err != nil {
			return nil, fmt.Errorf("registry auth: %w", err)
		}
		os.Setenv("DOCKER_CONFIG", dir) // inherited by syft
	}
	return cli, nil
}

// scannerCLI runs the syft and grype binaries.
func scannerCLI() (*scan.CLI, error) {
	extra, err := scan.ParseUpstream(os.Getenv("PAINDASH_UPSTREAM_PACKAGES"))
	if err != nil {
		return nil, fmt.Errorf("PAINDASH_UPSTREAM_PACKAGES: %w", err)
	}
	private := list(os.Getenv("PAINDASH_REGISTRY_PRIVATE_HOSTS"))
	if err := scan.ValidatePrivateHosts(private); err != nil {
		return nil, fmt.Errorf("PAINDASH_REGISTRY_PRIVATE_HOSTS: %w", err)
	}
	return &scan.CLI{Syft: os.Getenv("PAINDASH_SYFT"), Grype: os.Getenv("PAINDASH_GRYPE"), Upstream: extra, PrivateHosts: private}, nil
}

// scanOne runs the real scanner pipeline (syft, grype, parsing) on one image
// reference and prints its findings, to debug registry access or a result.
func scanOne(ctx context.Context, ref string) error {
	s, _, err := scannerFor(slog.Default()) // the one of the server
	if err != nil {
		return err
	}
	built, err := s.UpdateDB(ctx)
	if err != nil {
		return err
	}
	sbom, err := s.SBOM(ctx, ref)
	if err != nil {
		return err
	}
	res, err := s.Match(ctx, sbom)
	if err != nil {
		return err
	}
	notLinked := 0
	for _, m := range res.Matches {
		if m.NotLinked {
			notLinked++
		}
	}
	fmt.Printf("%s: %d matches, %d more whose functions are not linked (DB built %s, SBOM %d KB)\n",
		ref, len(res.Matches)-notLinked, notLinked, built.Format(time.RFC3339), len(sbom)/1024)
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "VULN\tSEVERITY\tCVSS\tPACKAGE\tVERSION\tFIXED IN\tLINKED")
	for _, m := range res.Matches {
		cvss := "-"
		if m.Vuln.CVSS != nil {
			cvss = fmt.Sprintf("%.1f", *m.Vuln.CVSS)
		}
		linked := ""
		if m.NotLinked {
			linked = "no"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.Vuln.ID, m.Vuln.Severity, cvss, m.Pkg.Name, m.Pkg.Version, strings.Join(m.FixedIn, ","), linked)
	}
	return tw.Flush()
}

// hashPassword prints the bcrypt hash of a password, for a line of the
// accounts file: typed twice without echo on a terminal, else the first line
// of stdin.
func hashPassword() error {
	var pw string
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Password: ")
		a, err := term.ReadPassword(fd)
		fmt.Fprint(os.Stderr, "\nAgain: ")
		b, err2 := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err = cmp.Or(err, err2); err != nil {
			return err
		}
		if string(a) != string(b) {
			return errors.New("the two passwords differ")
		}
		pw = string(a)
	} else {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		pw = strings.TrimRight(line, "\r\n")
	}
	h, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	fmt.Println(h)
	return nil
}

// envNames lists PAINDASH_ENVS, the envs shown, in switch order.
func envNames() []string {
	if envs := list(os.Getenv("PAINDASH_ENVS")); len(envs) > 0 {
		return envs
	}
	return []string{"prod", "test", "dev"}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func boolEnv(key string) bool {
	v, _ := strconv.ParseBool(os.Getenv(key))
	return v
}

func intEnv(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return def
}

func duration(key string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return def
}

func list(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

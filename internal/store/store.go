// Package store persists the inventory, SBOMs, findings and live events in
// Postgres. paindash runs as a single replica and is the only writer, so a
// version counter bumped on every write lets readers cache derived views.
package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/n0cl0ud/paindash/internal/model"
)

//go:embed migrations/*.sql
var migrations embed.FS

// State keys.
const (
	StateInventorySync = "inventory_last_sync"
	StateVulnDBBuilt   = "vulndb_built_at"
	StateVulnDBChecked = "vulndb_checked_at"
	StateKEVLoaded     = "kev_loaded"
	StateKEVSize       = "kev_size"
	StateEPSSRefreshed = "epss_refreshed"
	StateInitialScan   = "initial_scan_done"
	StateMatchRules    = "match_rules_version"
	StateExposure      = "exposure_available"
	// When the history facts begin, for the whole instance (migration 020).
	StateFactsSince = "history_facts_since"
	// Exception markers recorded on every env's history were pruned.
	StateExceptionMarkers = "history_exception_markers_pruned"
)

type Store struct {
	pool    *pgxpool.Pool
	version atomic.Int64
}

// Open connects to Postgres. An empty url falls back to the standard libpq
// variables (PGHOST, PGUSER, PGPASSWORD, PGDATABASE, PGSSLMODE...), which
// keeps the password out of a URL where special characters would need
// escaping. maxConns caps the pool: the database server may be shared.
func Open(ctx context.Context, url string, maxConns int) (*Store, error) {
	return OpenWith(ctx, url, Options{MaxConns: maxConns})
}

// Options of OpenWith.
type Options struct {
	MaxConns int
	// Token, when set, gives the password of each new connection, in place of the
	// one of the URL: one that expires, as with IAM authentication.
	Token func(ctx context.Context, host string, port uint16, user string) (string, error)
	// Warn tells what makes the connection weaker than it could be.
	Warn func(msg string, args ...any)
}

// minVersion is the oldest PostgreSQL that paindash is tested with.
const minVersion = 15

// OpenWith is Open with a password that comes from somewhere else than the URL.
func OpenWith(ctx context.Context, url string, o Options) (*Store, error) {
	cfg, err := poolConfig(url, o)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	var version int
	if err := pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
		pool.Close()
		return nil, err
	}
	if version < minVersion*10000 && o.Warn != nil {
		o.Warn("this version of PostgreSQL is not supported anymore: upgrade it", "version", version/10000, "oldest_supported", minVersion)
	}
	s := &Store{pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func poolConfig(url string, o Options) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	if o.MaxConns > 0 && o.MaxConns <= math.MaxInt32 {
		cfg.MaxConns = int32(o.MaxConns)
	}
	if o.Warn == nil {
		o.Warn = func(string, ...any) {}
	}
	if o.Token != nil {
		return cfg, useTokens(cfg, o)
	}
	if weak := weakTLS(cfg.ConnConfig); weak != "" {
		o.Warn(weak + " reads what paindash stores, and can ask for its password. Use sslmode=verify-full, with sslrootcert for a private CA")
	}
	return cfg, nil
}

// weakTLS tells who could answer in the place of the database, over the network:
// empty when its certificate says that it is the one of the URL.
func weakTLS(c *pgx.ConnConfig) string {
	hosts := []*pgconn.FallbackConfig{{Host: c.Host, TLSConfig: c.TLSConfig}}
	for _, f := range append(hosts, c.Fallbacks...) {
		if network, _ := pgconn.NetworkAddress(f.Host, f.Port); network == "unix" || local(f.Host) {
			continue
		}
		switch t := f.TLSConfig; {
		case t == nil:
			return "the connection to the database can be in clear: whoever listens or answers in its place"
		case t.InsecureSkipVerify && t.VerifyPeerCertificate == nil:
			return "the certificate of the database is not verified: whoever answers in its place"
		case t.InsecureSkipVerify && t.RootCAs != nil: // verify-ca: without a CA of its own, pgx checks the name too
			return "the name of the database is not checked against its certificate: any server with a certificate of the same CA"
		}
	}
	return ""
}

func local(host string) bool {
	a, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && a.IsLoopback()
}

// useTokens makes each new connection ask for its password. A token opens the
// database to whoever reads it, and is made for one host: it only goes to that
// one, over TLS.
func useTokens(cfg *pgxpool.Config, o Options) error {
	c, warn := cfg.ConnConfig, o.Warn
	if c.TLSConfig == nil {
		return errors.New("a token is never sent in clear: add sslmode=verify-full to the URL of the database, with sslrootcert for a private CA")
	}
	var fallbacks []*pgconn.FallbackConfig
	for _, f := range c.Fallbacks {
		if f.Host != c.Host || f.Port != c.Port {
			return errors.New("a token is made for one host: give only one in the URL of the database")
		}
		if f.TLSConfig != nil { // not the one of sslmode=prefer, in clear
			fallbacks = append(fallbacks, f)
		}
	}
	c.Fallbacks = fallbacks
	switch t := c.TLSConfig; {
	case t.InsecureSkipVerify && t.VerifyPeerCertificate == nil:
		warn("the certificate of the database is not verified: whoever answers in its place gets a token. Use sslmode=verify-full, with sslrootcert for a private CA")
	case t.InsecureSkipVerify && t.RootCAs != nil: // verify-ca: without a CA of its own, pgx checks the name too
		warn("the name of the database is not checked against its certificate: any server with a certificate of the same CA gets a token. Use sslmode=verify-full")
	}
	if c.Password != "" {
		warn("the password given for the database is not used: remove it")
	}
	cfg.BeforeConnect = func(ctx context.Context, c *pgx.ConnConfig) error {
		token, err := o.Token(ctx, c.Host, c.Port, c.User)
		if err != nil {
			return fmt.Errorf("database token: %w", err)
		}
		c.Password = token
		return nil
	}
	return nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Version changes after every committed write.
func (s *Store) Version() int64 { return s.version.Load() }

func (s *Store) changed() { s.version.Add(1) }

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	entries, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		sql, err := migrations.ReadFile("migrations/" + e.Name())
		if err != nil {
			return err
		}
		err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7151)`); err != nil {
				return err
			}
			var done bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`, e.Name()).Scan(&done); err != nil || done {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, e.Name())
			return err
		})
		if err != nil {
			return fmt.Errorf("%s: %w", e.Name(), err)
		}
	}
	return nil
}

// ---- inventory --------------------------------------------------------------

const containerCols = `c.env, c.cluster, c.namespace, c.kind, c.name, c.container, c.image, i.ref, c.digest, c.exposure, c.first_seen, c.last_seen,
	COALESCE(i.source, ''), COALESCE(i.revision, ''), i.distro, i.distro_eol`

func scanContainers(rows pgx.Rows) ([]model.Container, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.Container, error) {
		var c model.Container
		err := row.Scan(&c.Env, &c.Cluster, &c.Namespace, &c.Kind, &c.Name, &c.Container, &c.Image, &c.Ref, &c.Digest, &c.Exposure, &c.FirstSeen, &c.LastSeen,
			&c.Source, &c.Revision, &c.Distro, &c.DistroEOL)
		return c, err
	})
}

func (s *Store) Containers(ctx context.Context) ([]model.Container, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+containerCols+` FROM containers c JOIN images i USING (digest)`)
	if err != nil {
		return nil, err
	}
	return scanContainers(rows)
}

func (s *Store) ContainersForDigest(ctx context.Context, digest string) ([]model.Container, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+containerCols+` FROM containers c JOIN images i USING (digest) WHERE c.digest = $1`, digest)
	if err != nil {
		return nil, err
	}
	return scanContainers(rows)
}

func (s *Store) ContainersForVuln(ctx context.Context, vulnID string) ([]model.Container, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+containerCols+` FROM containers c JOIN images i USING (digest)
		WHERE c.digest IN (SELECT digest FROM findings WHERE vuln_id = $1 AND linked)`, vulnID)
	if err != nil {
		return nil, err
	}
	return scanContainers(rows)
}

// HasHistory reports whether paindash ever recorded an inventory, so the very
// first sync can stay quiet instead of announcing hundreds of "deployments".
func (s *Store) HasHistory(ctx context.Context) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM containers) OR EXISTS (SELECT 1 FROM deployments)`).Scan(&ok)
	return ok, err
}

type InventoryChange struct {
	Added    []model.Container
	Removed  []model.Container
	Exposed  []model.Container // still running, exposure changed
	Clusters []string          // clusters present in the snapshot: their rows get last_seen = now()
	Quiet    bool              // initial sync
}

func (s *Store) ApplyInventory(ctx context.Context, ch InventoryChange) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for _, c := range ch.Added {
			b.Queue(`INSERT INTO images (digest, ref, quiet) VALUES ($1, $2, $3) ON CONFLICT (digest) DO NOTHING`, c.Digest, c.Ref, ch.Quiet)
			b.Queue(`INSERT INTO containers (env, cluster, namespace, kind, name, container, digest, image, exposure)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
				c.Env, c.Cluster, c.Namespace, c.Kind, c.Name, c.Container, c.Digest, c.Image, cmpOr(c.Exposure, model.ExposureNone))
			b.Queue(`INSERT INTO deployments (env, cluster, namespace, kind, name, container, digest, image)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
				c.Env, c.Cluster, c.Namespace, c.Kind, c.Name, c.Container, c.Digest, c.Image)
		}
		for _, c := range ch.Exposed {
			b.Queue(`UPDATE containers SET exposure = $7
				WHERE cluster = $1 AND namespace = $2 AND kind = $3 AND name = $4 AND container = $5 AND digest = $6`,
				c.Cluster, c.Namespace, c.Kind, c.Name, c.Container, c.Digest, cmpOr(c.Exposure, model.ExposureNone))
		}
		for _, c := range ch.Removed {
			b.Queue(`DELETE FROM containers WHERE cluster = $1 AND namespace = $2 AND kind = $3 AND name = $4 AND container = $5 AND digest = $6`,
				c.Cluster, c.Namespace, c.Kind, c.Name, c.Container, c.Digest)
		}
		if len(ch.Added) > 0 || len(ch.Removed) > 0 {
			b.Queue(`UPDATE images i SET retired_at = NULL WHERE retired_at IS NOT NULL
				AND EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest)`)
			b.Queue(`UPDATE images i SET retired_at = now() WHERE retired_at IS NULL
				AND NOT EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest)`)
		}
		b.Queue(`UPDATE containers SET last_seen = now() WHERE cluster = ANY($1)`, ch.Clusters)
		b.Queue(`INSERT INTO state (key, value, updated_at) VALUES ($1, $2, now())
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = now()`,
			StateInventorySync, time.Now().UTC().Format(time.RFC3339))
		return tx.SendBatch(ctx, b).Close()
	})
	// last_seen and the sync time are not part of the read model: only a real
	// change of the inventory makes readers reload.
	if err == nil && len(ch.Added)+len(ch.Removed)+len(ch.Exposed) > 0 {
		s.changed()
	}
	return err
}

// Prune bounds the database size: images (with their SBOM and findings) that
// stopped running more than retention ago, older events, and repeated
// deployment rows (a CronJob run redeploys the same digest every time).
func (s *Store) Prune(ctx context.Context, retention time.Duration) (images int64, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		cutoff := time.Now().Add(-retention)
		tag, err := tx.Exec(ctx, `DELETE FROM images i WHERE retired_at < $1
			AND NOT EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest)`, cutoff)
		if err != nil {
			return err
		}
		images = tag.RowsAffected()
		if _, err := tx.Exec(ctx, `DELETE FROM events WHERE ts < $1`, cutoff); err != nil {
			return err
		}
		// Listed as expired for a while, so that their owner knows what stopped.
		if _, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE expires_at < now() - interval '7 days'`); err != nil {
			return err
		}
		// Who has no token, and was not seen for as long as a token can last: nothing
		// reads their groups from here. Not sooner: a token made late in a long
		// session needs the groups of its sign-in.
		if _, err := tx.Exec(ctx, `DELETE FROM principals p WHERE NOT EXISTS (SELECT 1 FROM api_tokens t WHERE t.subject = p.subject)
			AND p.seen_at < now() - interval '90 days'`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM fix_claims WHERE expires_at < now()`); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM deployments d USING deployments n
			WHERE n.cluster = d.cluster AND n.namespace = d.namespace AND n.kind = d.kind
			  AND n.name = d.name AND n.container = d.container AND n.digest = d.digest AND n.id > d.id`)
		return err
	})
	if err == nil {
		s.changed()
	}
	return images, err
}

// PreviousImage returns the image the workload container ran before digest.
func (s *Store) PreviousImage(ctx context.Context, c model.Container) (digest, image string, ok bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT digest, image FROM deployments
		WHERE cluster = $1 AND namespace = $2 AND kind = $3 AND name = $4 AND container = $5 AND digest <> $6
		ORDER BY deployed_at DESC LIMIT 1`,
		c.Cluster, c.Namespace, c.Kind, c.Name, c.Container, c.Digest).Scan(&digest, &image)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	return digest, image, err == nil, err
}

// ---- scanning ---------------------------------------------------------------

// ResetScanning puts back in the queue the images marked as being scanned,
// except the ones that are: left by a previous pod, or by a scan whose outcome
// could not be saved. The attempt counts: an image can be what kills the pod (out
// of memory), again at each restart. Each one waits longer, behind the others,
// and after maxAttempts the image is left alone for giveUp.
func (s *Store) ResetScanning(ctx context.Context, except []string, maxAttempts int, giveUp time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE images SET
			status = CASE WHEN attempts >= $2 THEN 'failed' ELSE 'pending' END,
			retry_at = now() + CASE WHEN attempts >= $2 THEN $3 ELSE greatest(attempts - 1, 0) * interval '2 minutes' END,
			error = CASE WHEN attempts >= $2 THEN 'paindash stopped during each of the ' || attempts || ' scans of this image: was it restarted, or out of memory?' ELSE error END
		WHERE status = 'scanning' AND digest <> ALL($1)`, nonNil(except), maxAttempts, giveUp)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() > 0 {
		s.changed()
	}
	return tag.RowsAffected(), nil
}

// ClaimImage picks the next running image to scan, images running in
// priorityEnv first.
func (s *Store) ClaimImage(ctx context.Context, priorityEnv string) (digest, ref string, quiet, ok bool, err error) {
	err = s.pool.QueryRow(ctx, `UPDATE images SET status = 'scanning', attempts = attempts + 1
		WHERE digest = (
			SELECT i.digest FROM images i
			WHERE i.status = 'pending' AND (i.retry_at IS NULL OR i.retry_at <= now())
			  AND EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest)
			ORDER BY EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest AND c.env = $1) DESC, i.first_seen
			LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING digest, ref, quiet`, priorityEnv).Scan(&digest, &ref, &quiet)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, false, nil
	}
	if err == nil {
		s.changed()
	}
	return digest, ref, quiet, err == nil, err
}

// FailScan records a failed attempt. It returns true when the image is given
// up on (status failed) rather than scheduled for a retry.
func (s *Store) FailScan(ctx context.Context, digest, msg string, maxAttempts int) (final bool, err error) {
	var status string
	err = s.pool.QueryRow(ctx, `UPDATE images SET
			status = CASE WHEN attempts >= $3 THEN 'failed' ELSE 'pending' END,
			retry_at = now() + attempts * interval '2 minutes',
			error = $2
		WHERE digest = $1 RETURNING status`, digest, msg, maxAttempts).Scan(&status)
	if err == nil {
		s.changed()
	}
	return status == "failed", err
}

// Requeue puts back in the queue, in wait, an image whose scan could not be
// tried: the attempt does not count.
func (s *Store) Requeue(ctx context.Context, digest string, wait time.Duration) error {
	tag, err := s.pool.Exec(ctx, `UPDATE images SET status = 'pending', attempts = greatest(attempts - 1, 0), retry_at = now() + $2
		WHERE digest = $1 AND status = 'scanning'`, digest, wait)
	if err == nil && tag.RowsAffected() > 0 {
		s.changed()
	}
	return err
}

// RetryFailed puts the images given up on back in the queue, with a fresh
// attempts budget: the cause may be gone (registry access, network policy). Not
// the ones that wait for longer (ResetScanning).
func (s *Store) RetryFailed(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE images i SET status = 'pending', attempts = 0, retry_at = NULL
		WHERE status = 'failed' AND (retry_at IS NULL OR retry_at <= now() + interval '10 minutes')
		  AND EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest)`)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() > 0 {
		s.changed()
	}
	return tag.RowsAffected(), nil
}

// PendingQuiet counts images of the initial inventory not scanned yet.
func (s *Store) PendingQuiet(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM images i WHERE quiet AND status IN ('pending', 'scanning')
		AND EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest)`).Scan(&n)
	return n, err
}

// RematchCandidates lists the running images whose SBOM was last matched
// against another vulnerability DB than the one built at built: all of them
// after an update, then the ones whose rematch failed or that had stopped
// running.
func (s *Store) RematchCandidates(ctx context.Context, built time.Time) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT digest FROM images i WHERE status = 'scanned' AND sbom IS NOT NULL
		AND db_built_at IS DISTINCT FROM $1
		AND EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest)`, built)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SetMatchRules records the matching rules in use. When they change, every
// image becomes a rematch candidate, and stays one until it is rematched.
func (s *Store) SetMatchRules(ctx context.Context, version string) (changed bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO state (key, value, updated_at) VALUES ($1, $2, now())
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = now() WHERE state.value <> excluded.value`, StateMatchRules, version)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		changed = true
		_, err = tx.Exec(ctx, `UPDATE images SET db_built_at = NULL WHERE db_built_at IS NOT NULL`)
		return err
	})
	return changed && err == nil, err
}

func (s *Store) SBOM(ctx context.Context, digest string) ([]byte, error) {
	var gz []byte
	if err := s.pool.QueryRow(ctx, `SELECT sbom FROM images WHERE digest = $1`, digest).Scan(&gz); err != nil {
		return nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// FoundIn returns the ones of vulns that at least one of the images has.
func (s *Store) FoundIn(ctx context.Context, digests, vulns []string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT vuln_id FROM findings WHERE digest = ANY($1) AND vuln_id = ANY($2) AND linked`, digests, vulns)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// OutdatedSBOM returns a running image whose SBOM was made before version, if
// any, starting with priorityEnv. held are the ones to leave alone.
func (s *Store) OutdatedSBOM(ctx context.Context, version int, priorityEnv string, held []string) (digest, ref string, ok bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT digest, ref FROM images i
		WHERE status = 'scanned' AND sbom IS NOT NULL AND sbom_version < $1
		  AND (retry_at IS NULL OR retry_at <= now()) AND digest <> ALL($2)
		  AND EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest)
		ORDER BY EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest AND c.env = $3) DESC, first_seen, digest
		LIMIT 1`, version, nonNil(held), priorityEnv).Scan(&digest, &ref)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	return digest, ref, err == nil, err
}

// SetSBOMVersion records which version made the stored SBOM of an image, or
// found that it lacks nothing.
func (s *Store) SetSBOMVersion(ctx context.Context, digest string, version int) error {
	_, err := s.pool.Exec(ctx, `UPDATE images SET sbom_version = $2 WHERE digest = $1`, digest, version)
	return err
}

// DelaySBOM leaves the outdated SBOM of a scanned image alone for a while.
func (s *Store) DelaySBOM(ctx context.Context, digest string, d time.Duration) error {
	_, err := s.pool.Exec(ctx, `UPDATE images SET retry_at = now() + $2 WHERE digest = $1 AND status = 'scanned'`, digest, d)
	return err
}

// ProvenanceMissing lists the images with an SBOM whose labels were never read.
func (s *Store) ProvenanceMissing(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT digest FROM images WHERE sbom IS NOT NULL AND source IS NULL`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Provenance is where an image was built from, from its OCI labels.
type Provenance struct{ Source, Revision string }

// SetProvenance records where images were built from ("" when unlabeled).
func (s *Store) SetProvenance(ctx context.Context, provs map[string]Provenance) error {
	b := &pgx.Batch{}
	for digest, p := range provs {
		b.Queue(`UPDATE images SET source = $2, revision = $3 WHERE digest = $1`, digest, p.Source, p.Revision)
	}
	if err := s.pool.SendBatch(ctx, b).Close(); err != nil {
		return err
	}
	s.changed()
	return nil
}

// ScanChange tells what a scan changed among the vulnerabilities that an image
// links: the ones that are not linked (model.Match.NotLinked) count nowhere.
type ScanChange struct {
	Added   []model.VulnRef // vulns that were not on this image before
	Removed []model.VulnRef
	NewKEV  []string // known vulns that just became KEV
	// NotLinked are the vulns that were not on this image before either, and
	// that it does not link: to enrich like the others, not to announce.
	NotLinked []string
}

// SaveMatches replaces the findings of an image and marks it scanned. sbom is
// nil on a rematch (the stored SBOM is kept).
func (s *Store) SaveMatches(ctx context.Context, digest string, sbom []byte, res model.ScanResult) (ScanChange, error) {
	var ch ScanChange
	var gz []byte
	if sbom != nil {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write(sbom); err != nil {
			return ch, err
		}
		if err := w.Close(); err != nil {
			return ch, err
		}
		gz = buf.Bytes()
	}

	vulns := map[string]model.Vuln{}      // with the worst severity on this image
	linked := map[string]model.Severity{} // the ones that a package links, with the worst severity of these
	type fkey struct{ vuln, purl string }
	news := map[fkey]model.Match{}
	for _, m := range res.Matches {
		v := m.Vuln
		if o, ok := vulns[v.ID]; ok && o.Severity.Rank() > v.Severity.Rank() {
			v.Severity = o.Severity
		}
		vulns[v.ID] = v
		if sev, ok := linked[v.ID]; !m.NotLinked && (!ok || m.Vuln.Severity.Rank() > sev.Rank()) {
			linked[v.ID] = m.Vuln.Severity
		}
		k := fkey{m.Vuln.ID, m.Pkg.PURL}
		// The same package in two binaries: linked when one of them links it,
		// with the functions of the ones that agree.
		switch o, ok := news[k]; {
		case ok && o.NotLinked == m.NotLinked:
			m.Symbols = model.MergeSymbols(o.Symbols, m.Symbols)
		case ok && m.NotLinked:
			continue
		}
		news[k] = m
	}
	// In the same order for every image: the ones saved at the same time lock
	// the vulnerabilities they share in turn, instead of each other.
	ids := slices.Sorted(maps.Keys(vulns))

	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM images WHERE digest = $1 FOR UPDATE`, digest); err != nil {
			return err
		}
		// Previous state of the vulns, to detect KEV transitions.
		wasKEV := map[string]bool{}
		rows, err := tx.Query(ctx, `SELECT id, kev FROM vulns WHERE id = ANY($1)`, ids)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var kev bool
			if err := rows.Scan(&id, &kev); err != nil {
				return err
			}
			wasKEV[id] = kev
		}
		if err := rows.Err(); err != nil {
			return err
		}

		// Previous findings of the image.
		old := map[fkey]bool{}
		oldVulns := map[string]bool{} // true: linked
		rows, err = tx.Query(ctx, `SELECT vuln_id, purl, linked FROM findings WHERE digest = $1`, digest)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k fkey
			var was bool
			if err := rows.Scan(&k.vuln, &k.purl, &was); err != nil {
				return err
			}
			old[k] = true
			oldVulns[k.vuln] = oldVulns[k.vuln] || was // also made for the ones that were not
		}
		if err := rows.Err(); err != nil {
			return err
		}

		b := &pgx.Batch{}
		for _, id := range ids {
			v := vulns[id]
			// Images matched against the same DB can know a vulnerability by
			// different records: the better-placed scorer stays and the aliases
			// add up, so that the row does not depend on the order of the scans.
			b.Queue(`INSERT INTO vulns (id, aliases, severity, cvss, epss, epss_percentile, kev, kev_added, description, url, cvss_source, cvss_scorer, db_built_at)
				VALUES ($1, $2, $3, $4, $5, $6, COALESCE($7, false), $8, $9, $10, $11, $12, $13)
				ON CONFLICT (id) DO UPDATE SET
					aliases = CASE WHEN vulns.db_built_at = excluded.db_built_at
						THEN ARRAY(SELECT DISTINCT a FROM unnest(vulns.aliases || excluded.aliases) AS a ORDER BY a) ELSE excluded.aliases END,
					severity = excluded.severity,
					(cvss, cvss_source, cvss_scorer) = (SELECT c.cvss, c.source, c.scorer FROM (VALUES
						(1, excluded.cvss, excluded.cvss_source, excluded.cvss_scorer, true),
						(2, vulns.cvss, vulns.cvss_source, vulns.cvss_scorer, vulns.db_built_at = excluded.db_built_at)) AS c (n, cvss, source, scorer, current)
						WHERE c.current ORDER BY COALESCE(array_position($14::text[], c.source), 0) DESC, c.n LIMIT 1),
					description = CASE WHEN excluded.description = '' THEN vulns.description ELSE excluded.description END,
					url = excluded.url,
					epss = COALESCE($5, vulns.epss), epss_percentile = COALESCE($6, vulns.epss_percentile),
					kev = vulns.kev OR COALESCE($7, false), kev_added = COALESCE(vulns.kev_added, $8),
					db_built_at = excluded.db_built_at, updated_at = now()`,
				v.ID, nonNil(v.Aliases), string(v.Severity), v.CVSS, v.EPSS, v.EPSSPercentile, v.KEV, v.KEVAddedAt, v.Description, v.URL,
				v.CVSSSource, v.CVSSScorer, nullTime(res.DBBuilt), model.Scorers)
			if v.KEV != nil && *v.KEV {
				if was, known := wasKEV[v.ID]; known && !was {
					ch.NewKEV = append(ch.NewKEV, v.ID)
				}
			}
		}
		for k := range old {
			if _, ok := news[k]; !ok {
				b.Queue(`DELETE FROM findings WHERE digest = $1 AND vuln_id = $2 AND purl = $3`, digest, k.vuln, k.purl)
			}
		}
		for k, m := range news {
			b.Queue(`INSERT INTO findings (digest, vuln_id, pkg_name, pkg_version, pkg_type, purl, fixed_in, source, location, severity, fix_state, fix_target, url, symbols, linked)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
				ON CONFLICT (digest, vuln_id, purl) DO UPDATE SET
					pkg_name = excluded.pkg_name, pkg_version = excluded.pkg_version,
					pkg_type = excluded.pkg_type, fixed_in = excluded.fixed_in,
					source = excluded.source, location = excluded.location,
					severity = excluded.severity, fix_state = excluded.fix_state,
					fix_target = excluded.fix_target, url = excluded.url, symbols = excluded.symbols, linked = excluded.linked,
					first_seen = CASE WHEN excluded.linked = findings.linked THEN findings.first_seen ELSE now() END`,
				digest, k.vuln, m.Pkg.Name, m.Pkg.Version, m.Pkg.Type, k.purl, nonNil(m.FixedIn), m.Source, m.Location,
				string(m.Vuln.Severity), m.FixState, m.FixTarget, m.Vuln.URL, nonNil(m.Symbols), !m.NotLinked)
		}
		b.Queue(`UPDATE images SET status = 'scanned', error = NULL, retry_at = NULL,
				sbom = COALESCE($2, sbom), sbom_at = CASE WHEN $2::bytea IS NULL THEN sbom_at ELSE now() END,
				packages_version = CASE WHEN $2::bytea IS NULL THEN packages_version ELSE 0 END,
				matched_at = now(), db_built_at = $3, distro = $4, distro_eol = $5
			WHERE digest = $1`, digest, gz, nullTime(res.DBBuilt), res.Distro, res.DistroEOL)
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return err
		}

		for id, sev := range linked {
			if v := vulns[id]; !oldVulns[id] {
				ch.Added = append(ch.Added, model.VulnRef{ID: id, Severity: sev, KEV: (v.KEV != nil && *v.KEV) || wasKEV[id]})
			}
		}
		for _, id := range ids {
			_, links := linked[id]
			if _, was := oldVulns[id]; !links && !was {
				ch.NotLinked = append(ch.NotLinked, id)
			}
		}
		var gone []string
		for id, was := range oldVulns {
			if _, still := linked[id]; was && !still {
				gone = append(gone, id)
			}
		}
		if len(gone) > 0 {
			rows, err := tx.Query(ctx, `SELECT id, severity, kev FROM vulns WHERE id = ANY($1)`, gone)
			if err != nil {
				return err
			}
			ch.Removed, err = vulnRefs(rows)
			return err
		}
		return nil
	})
	if err == nil {
		s.changed()
	}
	return ch, err
}

// vulnRefs reads (id, severity, kev) rows. A vulnerability can have several,
// one per package: its worst severity counts.
func vulnRefs(rows pgx.Rows) ([]model.VulnRef, error) {
	defer rows.Close()
	var out []model.VulnRef
	at := map[string]int{}
	for rows.Next() {
		var v model.VulnRef
		var sev string
		if err := rows.Scan(&v.ID, &sev, &v.KEV); err != nil {
			return nil, err
		}
		v.Severity = model.ParseSeverity(sev)
		i, ok := at[v.ID]
		switch {
		case !ok:
			at[v.ID] = len(out)
			out = append(out, v)
		case v.Severity.Rank() > out[i].Severity.Rank():
			out[i].Severity = v.Severity
		}
	}
	return out, rows.Err()
}

// findingSeverity is the severity of a finding f, or of its vulnerability v
// when the image has not been matched since findings have their own.
const findingSeverity = `COALESCE(NULLIF(f.severity, ''), v.severity)`

// VulnRefs describes vulnerabilities, with their worst severity among the
// running images.
func (s *Store) VulnRefs(ctx context.Context, ids []string) (map[string]model.VulnRef, error) {
	rows, err := s.pool.Query(ctx, `SELECT v.id, `+findingSeverity+`, v.kev FROM vulns v
		LEFT JOIN findings f ON f.vuln_id = v.id AND f.linked AND f.digest IN (SELECT digest FROM containers) WHERE v.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	refs, err := vulnRefs(rows)
	if err != nil {
		return nil, err
	}
	out := make(map[string]model.VulnRef, len(refs))
	for _, r := range refs {
		out[r.ID] = r
	}
	return out, nil
}

// DeployedBefore reports whether this workload container already ran this
// digest before the deployment just recorded (e.g. a CronJob run).
func (s *Store) DeployedBefore(ctx context.Context, c model.Container) (bool, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM deployments
		WHERE cluster = $1 AND namespace = $2 AND kind = $3 AND name = $4 AND container = $5 AND digest = $6`,
		c.Cluster, c.Namespace, c.Kind, c.Name, c.Container, c.Digest).Scan(&n)
	return n > 1, err
}

// ImageVulns lists the distinct vulns of a scanned image.
func (s *Store) ImageVulns(ctx context.Context, digest string) ([]model.VulnRef, error) {
	rows, err := s.pool.Query(ctx, `SELECT v.id, `+findingSeverity+`, v.kev FROM findings f JOIN vulns v ON v.id = f.vuln_id WHERE f.digest = $1 AND f.linked`, digest)
	if err != nil {
		return nil, err
	}
	return vulnRefs(rows)
}

// CompareImages diffs the vulns of two images. ok is false unless both are scanned.
func (s *Store) CompareImages(ctx context.Context, oldDigest, newDigest string) (added, removed []model.VulnRef, ok bool, err error) {
	var scanned int
	if err = s.pool.QueryRow(ctx, `SELECT count(*) FROM images WHERE digest IN ($1, $2) AND status = 'scanned'`, oldDigest, newDigest).Scan(&scanned); err != nil || scanned != 2 {
		return nil, nil, false, err
	}
	const q = `SELECT v.id, ` + findingSeverity + `, v.kev FROM findings f JOIN vulns v ON v.id = f.vuln_id
		WHERE f.digest = $1 AND f.linked AND f.vuln_id NOT IN (SELECT vuln_id FROM findings WHERE digest = $2 AND linked)`
	rows, err := s.pool.Query(ctx, q, newDigest, oldDigest)
	if err != nil {
		return nil, nil, false, err
	}
	if added, err = vulnRefs(rows); err != nil {
		return nil, nil, false, err
	}
	rows, err = s.pool.Query(ctx, q, oldDigest, newDigest)
	if err != nil {
		return nil, nil, false, err
	}
	removed, err = vulnRefs(rows)
	return added, removed, err == nil, err
}

func (s *Store) ImageScanned(ctx context.Context, digest string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM images WHERE digest = $1 AND status = 'scanned')`, digest).Scan(&ok)
	return ok, err
}

// ---- enrichment -------------------------------------------------------------

func (s *Store) CVEIDs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM vulns WHERE id LIKE 'CVE-%'`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

type EPSS struct{ Score, Percentile float64 }

func (s *Store) SetEPSS(ctx context.Context, scores map[string]EPSS) error {
	if len(scores) == 0 {
		return nil
	}
	ids := make([]string, 0, len(scores))
	sc := make([]float64, 0, len(scores))
	pc := make([]float64, 0, len(scores))
	for id, e := range scores {
		ids, sc, pc = append(ids, id), append(sc, e.Score), append(pc, e.Percentile)
	}
	_, err := s.pool.Exec(ctx, `UPDATE vulns v SET epss = e.score, epss_percentile = e.pct
		FROM unnest($1::text[], $2::double precision[], $3::double precision[]) AS e(id, score, pct)
		WHERE v.id = e.id`, ids, sc, pc)
	if err == nil {
		s.changed()
	}
	return err
}

// WithoutEPSS returns the ones of ids that have no EPSS score yet.
func (s *Store) WithoutEPSS(ctx context.Context, ids []string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM vulns WHERE id = ANY($1) AND epss IS NULL`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ClearKEV takes the KEV flag off the vulns that are not in the catalog, the
// whole of it, and returns them.
func (s *Store) ClearKEV(ctx context.Context, catalog map[string]time.Time) ([]string, error) {
	rows, err := s.pool.Query(ctx, `UPDATE vulns SET kev = false, kev_added = NULL
		WHERE kev AND id <> ALL($1) RETURNING id`, slices.Collect(maps.Keys(catalog)))
	if err != nil {
		return nil, err
	}
	cleared, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err == nil && len(cleared) > 0 {
		s.changed()
	}
	return cleared, err
}

// MarkKEV flags vulns listed in the CISA KEV catalog and returns the ones that
// were not flagged yet.
func (s *Store) MarkKEV(ctx context.Context, catalog map[string]time.Time) ([]string, error) {
	if len(catalog) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(catalog))
	added := make([]*time.Time, 0, len(catalog))
	for id, t := range catalog {
		ids, added = append(ids, id), append(added, nullTime(t))
	}
	rows, err := s.pool.Query(ctx, `UPDATE vulns v SET kev = true, kev_added = k.added
		FROM unnest($1::text[], $2::timestamptz[]) AS k(id, added)
		WHERE v.id = k.id AND NOT v.kev RETURNING v.id`, ids, added)
	if err != nil {
		return nil, err
	}
	newly, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err == nil && len(newly) > 0 {
		s.changed()
	}
	return newly, err
}

// ---- events & state ---------------------------------------------------------

func (s *Store) AddEvent(ctx context.Context, ev *model.LiveEvent) error {
	return addEvent(ctx, s.pool, ev)
}

func addEvent(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, ev *model.LiveEvent) error {
	var workload, delta, scope []byte
	var sev *string
	var err error
	if ev.Severity != nil {
		s := string(*ev.Severity)
		sev = &s
	}
	if ev.Workload != nil {
		if workload, err = json.Marshal(ev.Workload); err != nil {
			return err
		}
	}
	if ev.Scope != nil {
		if scope, err = json.Marshal(ev.Scope); err != nil {
			return err
		}
	}
	if ev.Delta != nil {
		if delta, err = json.Marshal(ev.Delta); err != nil {
			return err
		}
	}
	return db.QueryRow(ctx, `INSERT INTO events (env, cluster, type, title, severity, workload, image, delta, scope)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id, ts`,
		ev.Env, ev.Cluster, string(ev.Type), ev.Title, sev, workload, ev.Image, delta, scope).Scan(&ev.ID, &ev.TS)
}

func (s *Store) Events(ctx context.Context, env string, limit int) ([]model.LiveEvent, error) {
	return s.EventsBefore(ctx, env, 0, limit)
}

// EventsBefore returns the last events of an env that are older than the one
// of an id (0: the last ones), to read further back.
func (s *Store) EventsBefore(ctx context.Context, env string, before int64, limit int) ([]model.LiveEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+eventCols+`
		FROM events WHERE (env = $1 OR env = '*') AND ($3::bigint = 0 OR id < $3::bigint) ORDER BY id DESC LIMIT $2`, env, limit, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanEvent)
}

const eventCols = `id, ts, env, cluster, type, title, severity, workload, image, delta, scope`

func scanEvent(row pgx.CollectableRow) (model.LiveEvent, error) {
	var ev model.LiveEvent
	var typ string
	var sev *string
	var workload, delta, scope []byte
	if err := row.Scan(&ev.ID, &ev.TS, &ev.Env, &ev.Cluster, &typ, &ev.Title, &sev, &workload, &ev.Image, &delta, &scope); err != nil {
		return ev, err
	}
	if scope != nil {
		ev.Scope = &model.EventScope{}
		if err := json.Unmarshal(scope, ev.Scope); err != nil {
			return ev, err
		}
	}
	ev.Type = model.EventType(typ)
	if sev != nil {
		severity := model.Severity(*sev)
		ev.Severity = &severity
	}
	if workload != nil {
		ev.Workload = &model.WorkloadRef{}
		if err := json.Unmarshal(workload, ev.Workload); err != nil {
			return ev, err
		}
	}
	if delta != nil {
		ev.Delta = &model.Delta{}
		if err := json.Unmarshal(delta, ev.Delta); err != nil {
			return ev, err
		}
	}
	return ev, nil
}

// EventsSince lists the events of env (and of all envs) after since, oldest
// first.
func (s *Store) EventsSince(ctx context.Context, env string, since time.Time, limit int) ([]model.LiveEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+eventCols+`
		FROM events WHERE (env = $1 OR env = '*') AND ts > $2 ORDER BY id LIMIT $3`, env, since, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanEvent)
}

// ExceptionEnvs lists the envs where an exception covers a running container
// (whatever its state): where adding, revoking or expiring it moves the numbers.
func (s *Store) ExceptionEnvs(ctx context.Context, e model.Exception) ([]string, error) {
	// One row per type of package, as in the findings.
	rows, err := s.pool.Query(ctx, `SELECT c.env, c.cluster, c.namespace, c.kind, c.name, c.container, f.versions
		FROM containers c JOIN (SELECT digest, array_agg(pkg_version) AS versions FROM findings
			WHERE vuln_id = $1 AND pkg_name = $2 AND linked GROUP BY digest, pkg_type) f USING (digest)`, e.VulnID, e.Package)
	if err != nil {
		return nil, err
	}
	var envs []string
	var env string
	var a model.AffectedContainer
	_, err = pgx.ForEachRow(rows, []any{&env, &a.Cluster, &a.Namespace, &a.Kind, &a.Name, &a.Container, &a.Versions}, func() error {
		if e.Covers(e.VulnID, e.Package, a) && !slices.Contains(envs, env) {
			envs = append(envs, env)
		}
		return nil
	})
	sort.Strings(envs)
	return envs, err
}

// ---- history ----------------------------------------------------------------

func (s *Store) AddHistory(ctx context.Context, env string, p model.HistoryPoint) error {
	changes, err := json.Marshal(nonNil(p.Changes))
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO history (env, taken_at, kev, critical_fixable, high_fixable_internet, excepted, changes)
		VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`,
		env, p.At, p.KEV, p.CriticalFixable, p.HighFixableInternet, p.Excepted, changes)
	return err
}

// History returns the points of every env taken since since, preceded by the
// last one before it (the value at the start of the window), oldest first.
func (s *Store) History(ctx context.Context, since time.Time) (map[string][]model.HistoryPoint, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT env, taken_at, kev, critical_fixable, high_fixable_internet, excepted, changes FROM history WHERE taken_at >= $1
		UNION ALL
		SELECT DISTINCT ON (env) env, taken_at, kev, critical_fixable, high_fixable_internet, excepted, '[]'::jsonb
			FROM history WHERE taken_at < $1 ORDER BY env, taken_at DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]model.HistoryPoint{}
	for rows.Next() {
		var env string
		var p model.HistoryPoint
		var changes []byte
		if err := rows.Scan(&env, &p.At, &p.KEV, &p.CriticalFixable, &p.HighFixableInternet, &p.Excepted, &changes); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(changes, &p.Changes); err != nil {
			return nil, err
		}
		out[env] = append(out[env], p)
	}
	for _, ps := range out {
		sort.Slice(ps, func(i, j int) bool { return ps[i].At.Before(ps[j].At) })
	}
	return out, rows.Err()
}

// LastHistory returns the latest point of each env.
func (s *Store) LastHistory(ctx context.Context) (map[string]model.HistoryPoint, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (env) env, taken_at, kev, critical_fixable, high_fixable_internet, excepted
		FROM history ORDER BY env, taken_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]model.HistoryPoint{}
	for rows.Next() {
		var env string
		var p model.HistoryPoint
		if err := rows.Scan(&env, &p.At, &p.KEV, &p.CriticalFixable, &p.HighFixableInternet, &p.Excepted); err != nil {
			return nil, err
		}
		out[env] = p
	}
	return out, rows.Err()
}

// PruneExceptionMarkers drops the exception changes of the history points
// whose excepted count did not move: exception events used to be recorded for
// every env, whether or not the exception covered anything there.
func (s *Store) PruneExceptionMarkers(ctx context.Context) (int, error) {
	rows, err := s.pool.Query(ctx, `SELECT env, taken_at, excepted, changes FROM history ORDER BY env, taken_at`)
	if err != nil {
		return 0, err
	}
	b := &pgx.Batch{}
	prevEnv, prevExcepted := "", -1
	for rows.Next() {
		var env string
		var at time.Time
		var excepted int
		var raw []byte
		if err := rows.Scan(&env, &at, &excepted, &raw); err != nil {
			return 0, err
		}
		if env != prevEnv {
			prevEnv, prevExcepted = env, -1
		}
		var changes []model.HistoryChange
		if err := json.Unmarshal(raw, &changes); err == nil && excepted == prevExcepted {
			kept := slices.DeleteFunc(slices.Clone(changes), func(c model.HistoryChange) bool {
				return c.Type == model.EventExceptionAdd || c.Type == model.EventExceptionRev || c.Type == model.EventExceptionExp
			})
			if len(kept) < len(changes) {
				out, _ := json.Marshal(nonNil(kept))
				b.Queue(`UPDATE history SET changes = $3 WHERE env = $1 AND taken_at = $2`, env, at, out)
			}
		}
		prevExcepted = excepted
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if b.Len() > 0 {
		if err := s.pool.SendBatch(ctx, b).Close(); err != nil {
			return 0, err
		}
	}
	return b.Len(), nil
}

// HistoryStart is when the oldest point was taken (zero when there is none).
func (s *Store) HistoryStart(ctx context.Context) (time.Time, error) {
	var t *time.Time
	err := s.pool.QueryRow(ctx, `SELECT min(taken_at) FROM history`).Scan(&t)
	if err != nil || t == nil {
		return time.Time{}, err
	}
	return *t, nil
}

// FactSpan is a history fact and when it held: Until is zero while it still does.
type FactSpan struct {
	Fact         model.HistoryFact
	Since, Until time.Time
}

const factCols = `env, cluster, namespace, kind, name, vuln_id, pkg_name, pkg_type, severity, kev, has_fix, suspect, covered, exposure`

// scanFact reads factCols, then extra columns into extra.
func scanFact(row pgx.Row, f *model.HistoryFact, extra ...any) error {
	var sev string
	err := row.Scan(append([]any{&f.Env, &f.Cluster, &f.Namespace, &f.Kind, &f.Name, &f.VulnID, &f.PkgName, &f.PkgType,
		&sev, &f.KEV, &f.HasFix, &f.Suspect, &f.Covered, &f.Exposure}, extra...)...)
	f.Severity = model.Severity(sev)
	return err
}

// OpenHistoryFacts returns the facts that still hold, with their row ids. A
// second open row of the same fact comes back in duplicates, to be closed.
func (s *Store) OpenHistoryFacts(ctx context.Context) (open map[model.HistoryFact]int64, duplicates []int64, err error) {
	rows, err := s.pool.Query(ctx, `SELECT `+factCols+`, id FROM history_facts WHERE until IS NULL ORDER BY id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	open = map[model.HistoryFact]int64{}
	for rows.Next() {
		var f model.HistoryFact
		var id int64
		if err := scanFact(rows, &f, &id); err != nil {
			return nil, nil, err
		}
		if _, dup := open[f]; dup {
			duplicates = append(duplicates, id)
			continue
		}
		open[f] = id
	}
	return open, duplicates, rows.Err()
}

// UpdateHistoryFacts closes the rows closed and opens a row for each fact of
// opened, both at at, in one transaction. It returns the new rows' ids, in the
// order of opened.
func (s *Store) UpdateHistoryFacts(ctx context.Context, closed []int64, opened []model.HistoryFact, at time.Time) ([]int64, error) {
	ids := make([]int64, len(opened))
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if len(closed) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE history_facts SET until = $2 WHERE id = ANY($1) AND until IS NULL`, closed, at); err != nil {
				return err
			}
		}
		if len(opened) == 0 {
			return nil
		}
		b := &pgx.Batch{}
		for _, f := range opened {
			b.Queue(`INSERT INTO history_facts (`+factCols+`, since)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id`,
				f.Env, f.Cluster, f.Namespace, f.Kind, f.Name, f.VulnID, f.PkgName, f.PkgType,
				string(f.Severity), f.KEV, f.HasFix, f.Suspect, f.Covered, f.Exposure, at)
		}
		br := tx.SendBatch(ctx, b)
		for i := range opened {
			if err := br.QueryRow().Scan(&ids[i]); err != nil {
				br.Close()
				return err
			}
		}
		return br.Close()
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// HistoryFactsSince returns the facts of env that held at some point after
// since, by their start, and when the env's facts begin (zero when it has none).
func (s *Store) HistoryFactsSince(ctx context.Context, env string, since time.Time) ([]FactSpan, time.Time, error) {
	var first *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT min(since) FROM history_facts WHERE env = $1`, env).Scan(&first); err != nil || first == nil {
		return nil, time.Time{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+factCols+`, since, until FROM history_facts
		WHERE env = $1 AND (until IS NULL OR until > $2) ORDER BY since, id`, env, since)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	var out []FactSpan
	for rows.Next() {
		var sp FactSpan
		var until *time.Time
		if err := scanFact(rows, &sp.Fact, &sp.Since, &until); err != nil {
			return nil, time.Time{}, err
		}
		if until != nil {
			sp.Until = *until
		}
		out = append(out, sp)
	}
	return out, *first, rows.Err()
}

func (s *Store) SetState(ctx context.Context, key, value string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO state (key, value, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = now()`, key, value)
	if err == nil {
		s.changed()
	}
	return err
}

func (s *Store) State(ctx context.Context, key string) (string, error) {
	var v string
	err := s.pool.QueryRow(ctx, `SELECT value FROM state WHERE key = $1`, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// Secret returns the secret called name, created from fresh random bytes on
// first use: the same value across restarts, without configuration.
func (s *Store) Secret(ctx context.Context, name string, size int) ([]byte, error) {
	fresh := make([]byte, size)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO secrets (name, value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`, name, fresh); err != nil {
		return nil, err
	}
	var v []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM secrets WHERE name = $1`, name).Scan(&v)
	return v, err
}

// ---- API tokens -------------------------------------------------------------

// A token comes with what was last read of the groups of its owner.
const (
	tokenCols = `t.id, t.name, t.owner, t.created_at, t.expires_at, t.last_used_at, t.role, t.scope, t.mode, t.account, t.subject, p.groups, p.seen_at`
	tokenFrom = ` FROM api_tokens t LEFT JOIN principals p ON p.subject = t.subject`
)

func scanToken(row pgx.CollectableRow) (model.APIToken, error) {
	var t model.APIToken
	var scope []byte
	if err := row.Scan(&t.ID, &t.Name, &t.Owner, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.Role, &scope, &t.Mode, &t.Account, &t.Subject, &t.Groups, &t.SeenAt); err != nil {
		return t, err
	}
	t.Claims = t.Role == "fixer"
	if scope != nil {
		t.Scope = &model.TokenScope{}
		return t, json.Unmarshal(scope, t.Scope)
	}
	return t, nil
}

func (s *Store) AddToken(ctx context.Context, hash []byte, t model.APIToken) (model.APIToken, error) {
	var scope []byte
	if t.Scope != nil {
		var err error
		if scope, err = json.Marshal(t.Scope); err != nil {
			return t, err
		}
	}
	rows, err := s.pool.Query(ctx, `WITH t AS (INSERT INTO api_tokens (hash, name, owner, role, scope, mode, account, subject, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *)
		SELECT `+tokenCols+` FROM t LEFT JOIN principals p ON p.subject = t.subject`, hash, t.Name, t.Owner, t.Role, scope, t.Mode, t.Account, t.Subject, t.ExpiresAt)
	if err != nil {
		return t, err
	}
	return pgx.CollectExactlyOneRow(rows, scanToken)
}

// SeePrincipal notes the groups of a user as they were read at a time: the
// ones that their API tokens have from then on. An older reading than the one
// that is kept changes nothing.
func (s *Store) SeePrincipal(ctx context.Context, subject string, groups []string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO principals (subject, groups, seen_at) VALUES ($1, $2, $3)
		ON CONFLICT (subject) DO UPDATE SET groups = excluded.groups, seen_at = excluded.seen_at
		WHERE principals.seen_at <= excluded.seen_at`, subject, nonNil(groups), at)
	return err
}

// UpdatePrincipal notes the same of a user who is already there: of somebody
// who is not let in anymore, and of nobody else.
func (s *Store) UpdatePrincipal(ctx context.Context, subject string, groups []string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE principals SET groups = $2, seen_at = $3 WHERE subject = $1 AND seen_at <= $3`, subject, nonNil(groups), at)
	return err
}

// TokenByHash returns a token that has not expired, nil when there is none, and
// notes its use, to the minute.
func (s *Store) TokenByHash(ctx context.Context, hash []byte) (*model.APIToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+tokenCols+tokenFrom+` WHERE t.hash = $1 AND t.expires_at > now()`, hash)
	if err != nil {
		return nil, err
	}
	t, err := pgx.CollectExactlyOneRow(rows, scanToken)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if t.LastUsedAt == nil || time.Since(*t.LastUsedAt) > time.Minute {
		_, err = s.pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = now() WHERE id = $1`, t.ID)
	}
	return &t, err
}

// TokenHashes returns the hashes of the tokens that have not expired, so many at
// most, the last used first.
func (s *Store) TokenHashes(ctx context.Context, most int) ([][]byte, error) {
	rows, err := s.pool.Query(ctx, `SELECT hash FROM api_tokens WHERE expires_at > now() ORDER BY last_used_at DESC NULLS LAST, id DESC LIMIT $1`, most)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[[]byte])
}

// CountTokens counts the tokens of a user that still work.
func (s *Store) CountTokens(ctx context.Context, subject string) (n int, err error) {
	err = s.pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE subject = $1 AND expires_at > now()`, subject).Scan(&n)
	return n, err
}

// ReplaceTokens revokes the other tokens of the same owner and name.
func (s *Store) ReplaceTokens(ctx context.Context, by model.APIToken) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM api_tokens WHERE subject = $1 AND name = $2 AND id <> $3`, by.Subject, by.Name, by.ID)
	return err
}

// Tokens lists the tokens of a user, or of everyone (""), the recently expired
// ones included.
func (s *Store) Tokens(ctx context.Context, subject string) ([]model.APIToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+tokenCols+tokenFrom+` WHERE $1::text IN ('', t.subject) ORDER BY t.owner, t.expires_at DESC, t.id DESC`, subject)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanToken)
}

// RevokeToken deletes a token of a user, or of anyone ("").
func (s *Store) RevokeToken(ctx context.Context, id int64, subject string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM api_tokens WHERE id = $1 AND $2::text IN ('', subject)`, id, subject)
	return tag.RowsAffected() > 0, err
}

// RevokeTokensOf deletes all the tokens of whoever has that name on one of
// them: the others can have another name, the one of that day.
func (s *Store) RevokeTokensOf(ctx context.Context, owner string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM api_tokens WHERE owner = $1
		OR subject IN (SELECT subject FROM api_tokens WHERE owner = $1 AND subject <> '')`, owner)
	return tag.RowsAffected(), err
}

// ---- claims of fix tasks ----------------------------------------------------

// MaxClaims is how many fix tasks a user can hold at once, their agents included.
const MaxClaims = 20

var ErrTooManyClaims = fmt.Errorf("%d fix tasks claimed already: release some first", MaxClaims)

// A claim is its rows, one per place, written together: they have the same
// times and the same pull request.
const (
	claimCols  = `env, kind, repo, image, array_agg(place ORDER BY place), claimed_by, claimed_subject, via, pull_request, claimed_at, expires_at`
	claimGroup = ` GROUP BY env, kind, repo, image, claimed_by, claimed_subject, via, pull_request, claimed_at, expires_at`
	// claimMine tells the claims of an account ($1), by its name ($2) for the ones without an account.
	claimMine = `CASE WHEN claimed_subject = '' THEN claimed_by = $2 ELSE claimed_subject = $1 END`
)

func scanClaim(row pgx.CollectableRow) (model.FixClaim, error) {
	var c model.FixClaim
	err := row.Scan(&c.Env, &c.Kind, &c.Repo, &c.Image, &c.Places, &c.By, &c.Subject, &c.Via, &c.PullRequest, &c.At, &c.ExpiresAt)
	return c, err
}

// FixClaims lists the claims that have not expired. Some can be about images
// that no longer run (model.FixClaim.Concerns).
func (s *Store) FixClaims(ctx context.Context) ([]model.FixClaim, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+claimCols+` FROM fix_claims WHERE expires_at > now()`+claimGroup+` ORDER BY claimed_at, env, repo, image`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanClaim)
}

// ClaimFix makes or renews a claim on the places of a fix task: for a day, and
// for two weeks once it has its pull request. mine is false when somebody else
// has one of these places: the claim is theirs. A place whose claim expired is
// free, and so are the places of other images: a claim is about the ones it
// names. ErrTooManyClaims keeps the work of everyone else from being frozen.
func (s *Store) ClaimFix(ctx context.Context, c model.FixClaim) (got model.FixClaim, mine bool, err error) {
	if len(c.Places) == 0 {
		return got, false, errors.New("a claim without a place")
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// One claim at a time: two for the same new place would both find it free.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('paindash.fix_claims'))`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM fix_claims WHERE env = $1 AND place = ANY($2) AND expires_at <= now()`, c.Env, c.Places); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+claimCols+` FROM fix_claims WHERE (env, kind, repo, image, claimed_by, claimed_subject, via) IN (
				SELECT env, kind, repo, image, claimed_by, claimed_subject, via FROM fix_claims
				WHERE env = $3 AND place = ANY($4) AND NOT (`+claimMine+` AND via = $5))`+
			claimGroup+` ORDER BY claimed_at LIMIT 1`, c.Subject, c.By, c.Env, c.Places, c.Via)
		if err != nil {
			return err
		}
		if got, err = pgx.CollectExactlyOneRow(rows, scanClaim); err == nil || !errors.Is(err, pgx.ErrNoRows) {
			return err // theirs, or an error
		}
		var others int
		if err := tx.QueryRow(ctx, `SELECT count(DISTINCT (env, kind, repo, image)) FROM fix_claims
			WHERE `+claimMine+` AND expires_at > now() AND (env, kind, repo, image) <> ($3, $4, $5, $6)`,
			c.Subject, c.By, c.Env, c.Kind, c.Repo, c.Image).Scan(&others); err != nil {
			return err
		}
		if others >= MaxClaims {
			return ErrTooManyClaims
		}
		// What the claim keeps of the one it renews: since when, and its pull request.
		var at *time.Time
		pr := c.PullRequest
		var was string
		var since time.Time
		switch err := tx.QueryRow(ctx, `SELECT pull_request, claimed_at FROM fix_claims
			WHERE `+claimMine+` AND env = $3 AND place = ANY($4) AND via = $5 ORDER BY claimed_at LIMIT 1`, c.Subject, c.By, c.Env, c.Places, c.Via).Scan(&was, &since); {
		case err == nil:
			if at = &since; pr == "" {
				pr = was
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		// Its former places are not its places anymore: the images changed.
		if _, err := tx.Exec(ctx, `DELETE FROM fix_claims WHERE `+claimMine+` AND via = $3 AND (env, kind, repo, image) = ($4, $5, $6, $7)
			OR env = $4 AND place = ANY($8)`, c.Subject, c.By, c.Via, c.Env, c.Kind, c.Repo, c.Image, c.Places); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO fix_claims (env, place, kind, repo, image, claimed_by, claimed_subject, via, pull_request, claimed_at, expires_at)
			SELECT $1, p, $3, $4, $5, $6, $10, $7, $8, COALESCE($9, now()), now() + CASE WHEN $8 = '' THEN interval '1 day' ELSE interval '14 days' END
			FROM unnest($2::text[]) AS p`, c.Env, c.Places, c.Kind, c.Repo, c.Image, c.By, c.Via, pr, at, c.Subject); err != nil {
			return err
		}
		if rows, err = tx.Query(ctx, `SELECT `+claimCols+` FROM fix_claims WHERE env = $1 AND place = ANY($2)`+claimGroup, c.Env, c.Places); err != nil {
			return err
		}
		got, err = pgx.CollectExactlyOneRow(rows, scanClaim)
		mine = err == nil
		return err
	})
	return got, mine, err
}

// ReleaseFix ends the claims on the places of a fix task, only the ones of c.By
// when it is set.
func (s *Store) ReleaseFix(ctx context.Context, c model.FixClaim) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM fix_claims WHERE env = $3 AND place = ANY($4) AND ($1 = '' AND $2 = '' OR `+claimMine+`)`,
		c.Subject, c.By, c.Env, c.Places)
	return tag.RowsAffected() > 0, err
}

// DeleteSecret forgets a secret that is not used anymore.
func (s *Store) DeleteSecret(ctx context.Context, name string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM secrets WHERE name = $1`, name)
	return err
}

// RevokeSession records a session ended before its expiry, and forgets the
// ones that have expired since.
func (s *Store) RevokeSession(ctx context.Context, id string, expires time.Time) error {
	b := &pgx.Batch{}
	b.Queue(`INSERT INTO revoked_sessions (id, expires_at) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING`, id, expires)
	b.Queue(`DELETE FROM revoked_sessions WHERE expires_at <= now()`)
	return s.pool.SendBatch(ctx, b).Close()
}

// RevokedSessions returns the sessions ended before an expiry still to come.
func (s *Store) RevokedSessions(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, expires_at FROM revoked_sessions WHERE expires_at > now()`)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	var id string
	var expires time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &expires}, func() error {
		out[id] = expires
		return nil
	})
	return out, err
}

func (s *Store) SetStateTime(ctx context.Context, key string, t time.Time) error {
	return s.SetState(ctx, key, t.UTC().Format(time.RFC3339))
}

func (s *Store) StateTime(ctx context.Context, key string) (time.Time, error) {
	v, err := s.State(ctx, key)
	if err != nil || v == "" {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339, v)
}

// ---- read model -------------------------------------------------------------

// Dataset loads everything the read API needs in one consistent snapshot.
func (s *Store) Dataset(ctx context.Context) (*model.Dataset, error) {
	ds := &model.Dataset{
		Findings:    map[string][]model.FindingRow{},
		NotLinked:   map[string][]model.FindingRow{},
		Vulns:       map[string]model.Vuln{},
		ImageStatus: map[string]string{},
		ImageErrors: map[string]model.ImageError{},
		State:       map[string]string{},
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // read-only

	// In a fixed order: the views that keep one of several do not change when
	// nothing did.
	rows, err := tx.Query(ctx, `SELECT `+containerCols+` FROM containers c JOIN images i USING (digest)
		ORDER BY c.cluster, c.namespace, c.kind, c.name, c.container, c.digest`)
	if err != nil {
		return nil, err
	}
	if ds.Containers, err = scanContainers(rows); err != nil {
		return nil, err
	}

	rows, err = tx.Query(ctx, `SELECT digest, vuln_id, pkg_name, pkg_version, pkg_type, purl, fixed_in, first_seen, source, location,
			severity, fix_state, fix_target, url, array_to_string(symbols[1:$1], E'\n'), cardinality(symbols), linked
		FROM findings WHERE digest IN (SELECT digest FROM containers)`, model.ShownSymbols)
	if err != nil {
		return nil, err
	}
	symbols := map[string][]string{} // the images that run the same binaries share them
	for rows.Next() {
		var digest, sev, syms string
		var f model.FindingRow
		var linked bool
		if err := rows.Scan(&digest, &f.VulnID, &f.Pkg.Name, &f.Pkg.Version, &f.Pkg.Type, &f.Pkg.PURL, &f.FixedIn, &f.FirstSeen, &f.Source, &f.Location,
			&sev, &f.FixState, &f.FixTarget, &f.URL, &syms, &f.SymbolCount, &linked); err != nil {
			return nil, err
		}
		if f.SymbolCount > 0 {
			if _, ok := symbols[syms]; !ok {
				symbols[syms] = strings.Split(syms, "\n")
			}
			f.Symbols = symbols[syms]
		}
		if sev != "" {
			f.Severity = model.ParseSeverity(sev)
		}
		if !linked {
			ds.NotLinked[digest] = append(ds.NotLinked[digest], f)
			continue
		}
		ds.Findings[digest] = append(ds.Findings[digest], f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = tx.Query(ctx, `SELECT id, aliases, severity, cvss, cvss_source, cvss_scorer, epss, epss_percentile, kev, kev_added, description, url
		FROM vulns WHERE id IN (SELECT vuln_id FROM findings WHERE digest IN (SELECT digest FROM containers))`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v model.Vuln
		var sev string
		var kev bool
		if err := rows.Scan(&v.ID, &v.Aliases, &sev, &v.CVSS, &v.CVSSSource, &v.CVSSScorer, &v.EPSS, &v.EPSSPercentile, &kev, &v.KEVAddedAt, &v.Description, &v.URL); err != nil {
			return nil, err
		}
		// One of the known ones: it goes in prompts as it is.
		if v.KEV = &kev; sev != "" {
			v.Severity = model.ParseSeverity(sev)
		}
		ds.Vulns[v.ID] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = tx.Query(ctx, `SELECT digest, status, COALESCE(error, ''), attempts FROM images WHERE digest IN (SELECT digest FROM containers)`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var d, st, msg string
		var attempts int
		if err := rows.Scan(&d, &st, &msg, &attempts); err != nil {
			return nil, err
		}
		ds.ImageStatus[d] = st
		if msg != "" {
			ds.ImageErrors[d] = model.ImageError{Error: msg, Attempts: attempts}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = tx.Query(ctx, `SELECT `+exceptionCols+` FROM exceptions WHERE revoked_at IS NULL AND expires_at > now()`)
	if err != nil {
		return nil, err
	}
	if ds.Exceptions, err = scanExceptions(rows); err != nil {
		return nil, err
	}

	rows, err = tx.Query(ctx, `SELECT key, value FROM state`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		ds.State[k] = v
	}
	return ds, rows.Err()
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// ---- exceptions -------------------------------------------------------------

const exceptionCols = `id, vuln_id, pkg_name, namespace, workload, container, max_version, justification, statement, author, author_subject,
	created_at, expires_at, revoked_at, revoked_by, revoked_by_subject`

func scanExceptions(rows pgx.Rows) ([]model.Exception, error) {
	now := time.Now()
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.Exception, error) {
		var e model.Exception
		err := row.Scan(&e.ID, &e.VulnID, &e.Package, &e.Namespace, &e.Workload, &e.Container, &e.MaxVersion, &e.Justification, &e.Statement,
			&e.Author, &e.AuthorSubject, &e.CreatedAt, &e.ExpiresAt, &e.RevokedAt, &e.RevokedBy, &e.RevokedBySubject)
		e.State = e.StateAt(now)
		return e, err
	})
}

// Exceptions lists every exception, active and expiring first, then the most
// recently expired or revoked.
func (s *Store) Exceptions(ctx context.Context) ([]model.Exception, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+exceptionCols+` FROM exceptions
		ORDER BY (revoked_at IS NULL AND expires_at > now()) DESC,
		         CASE WHEN revoked_at IS NULL AND expires_at > now() THEN expires_at END ASC,
		         COALESCE(revoked_at, expires_at) DESC`)
	if err != nil {
		return nil, err
	}
	return scanExceptions(rows)
}

func (s *Store) AddException(ctx context.Context, e model.Exception) (model.Exception, error) {
	rows, err := s.pool.Query(ctx, `INSERT INTO exceptions (vuln_id, pkg_name, namespace, workload, container, max_version, justification, statement, author, expires_at, author_subject, expiring_notified)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $10 <= now() + $12) RETURNING `+exceptionCols,
		e.VulnID, e.Package, e.Namespace, e.Workload, e.Container, e.MaxVersion, e.Justification, e.Statement, e.Author, e.ExpiresAt, e.AuthorSubject,
		model.ExpiringWithin) // one made for less than that is not announced as expiring right away
	if err != nil {
		return e, err
	}
	out, err := scanExceptions(rows)
	if err != nil || len(out) == 0 {
		return e, err
	}
	s.changed()
	return out[0], nil
}

// RevokeException ends an exception now. ok is false if it does not exist or
// was already revoked. by is the name of who does it, and subject their account.
func (s *Store) RevokeException(ctx context.Context, id int64, by, subject string) (model.Exception, bool, error) {
	rows, err := s.pool.Query(ctx, `UPDATE exceptions SET revoked_at = now(), revoked_by = $2, revoked_by_subject = $3
		WHERE id = $1 AND revoked_at IS NULL RETURNING `+exceptionCols, id, by, subject)
	if err != nil {
		return model.Exception{}, false, err
	}
	out, err := scanExceptions(rows)
	if err != nil || len(out) == 0 {
		return model.Exception{}, false, err
	}
	s.changed()
	return out[0], true, nil
}

// ExpiringUnnotified returns the exceptions that expire soon
// (model.ExpiringWithin) and that AnnounceException did not tell about.
func (s *Store) ExpiringUnnotified(ctx context.Context) ([]model.Exception, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+exceptionCols+` FROM exceptions
		WHERE NOT expiring_notified AND revoked_at IS NULL AND expires_at > now() AND expires_at <= now() + $1 ORDER BY expires_at, id`, model.ExpiringWithin)
	if err != nil {
		return nil, err
	}
	return scanExceptions(rows)
}

// ExpiredUnnotified returns the ones that expired, and that it did not tell
// about either.
func (s *Store) ExpiredUnnotified(ctx context.Context) ([]model.Exception, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+exceptionCols+` FROM exceptions
		WHERE NOT expiry_notified AND revoked_at IS NULL AND expires_at <= now() ORDER BY expires_at, id`)
	if err != nil {
		return nil, err
	}
	out, err := scanExceptions(rows)
	if err == nil && len(out) > 0 {
		s.changed() // their findings are back, whether it is told or not
	}
	return out, err
}

// AnnounceException records the events that tell that an exception expires soon,
// or that it did, once: with the mark that they were told, or not at all. told is false when they
// were already, or when it was revoked meanwhile.
func (s *Store) AnnounceException(ctx context.Context, id int64, expired bool, events []model.LiveEvent) (told bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE exceptions SET expiring_notified = expiring_notified OR NOT $2, expiry_notified = expiry_notified OR $2
			WHERE id = $1 AND revoked_at IS NULL AND NOT CASE WHEN $2 THEN expiry_notified ELSE expiring_notified END`, id, expired)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		told = true
		for i := range events {
			if err := addEvent(ctx, tx, &events[i]); err != nil {
				return err
			}
		}
		return nil
	})
	return told && err == nil, err
}

package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/n0cl0ud/paindash/internal/model"
)

// PackagesMissing lists the images with an SBOM whose packages were not listed
// by these rules, the ones that run first.
func (s *Store) PackagesMissing(ctx context.Context, version int) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT digest FROM images i WHERE sbom IS NOT NULL AND packages_version < $1
		ORDER BY EXISTS (SELECT 1 FROM containers c WHERE c.digest = i.digest) DESC, first_seen, digest`, version)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SetPackages replaces what an image is known to contain: a part of it only, if
// partial.
func (s *Store) SetPackages(ctx context.Context, digest string, version int, pkgs []model.InstalledPackage, partial bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE images SET packages_version = $2, packages_partial = $3 WHERE digest = $1`, digest, version, partial)
		if err != nil || tag.RowsAffected() == 0 { // pruned meanwhile
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM packages WHERE digest = $1`, digest); err != nil {
			return err
		}
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"packages"}, []string{"digest", "name", "version", "type", "locations"},
			pgx.CopyFromSlice(len(pkgs), func(i int) ([]any, error) {
				p := pkgs[i]
				return []any{digest, p.Name, p.Version, p.Type, nonNil(p.Locations)}, nil
			}))
		return err
	})
}

// PackageSearch asks for the packages whose name contains Text, or for the ones
// of that very Name, whatever the case.
type PackageSearch struct {
	Text, Name string
	Packages   int // at most, for a Text
	Rows       int // at most, whatever the images declare
	Version    int // of the rules that list the packages of an image
	Timeout    time.Duration
}

// PackageHit is a version of a package with the images that have it.
type PackageHit struct {
	Name, Type, Version string
	Digests             []string
	Locations           [][]string // of each image, for a package asked by its name
}

type PackageHits struct {
	Hits        []PackageHit
	Total       int  // packages found, for a Text
	Truncated   bool // there were more rows
	NotSearched int  // images whose packages are not known, or not all of them
}

// ErrSearchTooLong is a search that the database gave up.
var ErrSearchTooLong = errors.New("the search takes too long")

// SearchPackages looks a package up among these images and no other. It holds
// one connection, for three times its timeout at most: the pool is small, and the scans
// need it too.
func (s *Store) SearchPackages(ctx context.Context, digests []string, q PackageSearch) (out PackageHits, err error) {
	digests = nonNil(digests)
	ctx, cancel := context.WithTimeout(ctx, 3*q.Timeout) // the wait for a connection included
	defer cancel()
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`, strconv.FormatInt(q.Timeout.Milliseconds(), 10)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM images WHERE digest = ANY($1) AND (packages_version < $2 OR packages_partial)`,
			digests, q.Version).Scan(&out.NotSearched); err != nil {
			return err
		}
		if q.Name != "" {
			return out.named(ctx, tx, digests, q)
		}
		return out.containing(ctx, tx, digests, q)
	})
	if e, ok := errors.AsType[*pgconn.PgError](err); ok && e.Code == "57014" || errors.Is(err, context.DeadlineExceeded) { // query_canceled
		err = ErrSearchTooLong
	}
	return out, err
}

// containing finds that very name before the others, then the ones that most
// images have.
func (out *PackageHits) containing(ctx context.Context, tx pgx.Tx, digests []string, q PackageSearch) error {
	rows, err := tx.Query(ctx, `WITH hits AS (
			SELECT name, type, version, digest FROM packages WHERE digest = ANY($1) AND strpos(lower(name), lower($2)) > 0
		), ranked AS (
			SELECT name, type, count(*) OVER () AS total,
				row_number() OVER (ORDER BY lower(name) = lower($2) DESC, count(DISTINCT digest) DESC, name COLLATE "C", type COLLATE "C") AS n
			FROM hits GROUP BY name, type
		)
		SELECT r.total, h.name, h.type, h.version, array_agg(h.digest ORDER BY h.digest)
		FROM ranked r JOIN hits h USING (name, type) WHERE r.n <= $3
		GROUP BY r.n, r.total, h.name, h.type, h.version ORDER BY r.n, h.version COLLATE "C" LIMIT $4::int + 1`, digests, q.Text, q.Packages, q.Rows)
	if err != nil {
		return err
	}
	// One copy of each digest, not one per package.
	same := make(map[string]string, len(digests))
	for _, d := range digests {
		same[d] = d
	}
	var h PackageHit
	_, err = pgx.ForEachRow(rows, []any{&out.Total, &h.Name, &h.Type, &h.Version, &h.Digests}, func() error {
		if len(out.Hits) == q.Rows {
			out.Truncated = true
			return nil
		}
		for i, d := range h.Digests {
			h.Digests[i] = same[d]
		}
		out.Hits = append(out.Hits, h)
		h.Digests = nil
		return nil
	})
	return err
}

// named finds the packages of that name, with where each image has them.
func (out *PackageHits) named(ctx context.Context, tx pgx.Tx, digests []string, q PackageSearch) error {
	rows, err := tx.Query(ctx, `SELECT name, type, version, digest, locations FROM packages
		WHERE lower(name) = lower($2) AND digest = ANY($1)
		ORDER BY name COLLATE "C", type COLLATE "C", version COLLATE "C", digest LIMIT $3::int + 1`, digests, q.Name, q.Rows)
	if err != nil {
		return err
	}
	var h PackageHit
	var digest string
	var locations []string
	n := 0
	_, err = pgx.ForEachRow(rows, []any{&h.Name, &h.Type, &h.Version, &digest, &locations}, func() error {
		if n++; n > q.Rows {
			out.Truncated = true
			return nil
		}
		if n := len(out.Hits); n == 0 || out.Hits[n-1].Name != h.Name || out.Hits[n-1].Type != h.Type || out.Hits[n-1].Version != h.Version {
			out.Hits = append(out.Hits, h)
		}
		last := &out.Hits[len(out.Hits)-1]
		last.Digests, last.Locations = append(last.Digests, digest), append(last.Locations, locations)
		locations = nil
		return nil
	})
	return err
}

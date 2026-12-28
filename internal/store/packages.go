package store

import (
	"context"

	"github.com/jackc/pgx/v5"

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

// SetPackages replaces what an image is known to contain.
func (s *Store) SetPackages(ctx context.Context, digest string, version int, pkgs []model.InstalledPackage) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE images SET packages_version = $2 WHERE digest = $1`, digest, version)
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

// PackageHit is a version of a package with the images that have it.
type PackageHit struct {
	Name, Type, Version string
	Digests             []string
	Locations           [][]string // of each image, for a package asked by its name
}

// SearchPackages finds the packages whose name contains text, whatever its
// case, among these images and no other: the limit first ones, that very name
// before the others, then the ones that most images have. total counts them all.
func (s *Store) SearchPackages(ctx context.Context, digests []string, text string, limit int) (hits []PackageHit, total int, err error) {
	rows, err := s.pool.Query(ctx, `WITH hits AS (
			SELECT name, type, version, digest FROM packages WHERE digest = ANY($1) AND strpos(lower(name), lower($2)) > 0
		), ranked AS (
			SELECT name, type, count(*) OVER () AS total,
				row_number() OVER (ORDER BY lower(name) = lower($2) DESC, count(DISTINCT digest) DESC, name COLLATE "C", type COLLATE "C") AS n
			FROM hits GROUP BY name, type
		)
		SELECT r.total, h.name, h.type, h.version, array_agg(h.digest ORDER BY h.digest)
		FROM ranked r JOIN hits h USING (name, type) WHERE r.n <= $3
		GROUP BY r.n, r.total, h.name, h.type, h.version ORDER BY r.n, h.version COLLATE "C"`, nonNil(digests), text, limit)
	if err != nil {
		return nil, 0, err
	}
	var h PackageHit
	_, err = pgx.ForEachRow(rows, []any{&total, &h.Name, &h.Type, &h.Version, &h.Digests}, func() error {
		hits = append(hits, h)
		h.Digests = nil
		return nil
	})
	return hits, total, err
}

// PackagesNamed finds the packages of that very name, whatever its case, among
// these images and no other, with where each image has them.
func (s *Store) PackagesNamed(ctx context.Context, digests []string, name string) ([]PackageHit, error) {
	rows, err := s.pool.Query(ctx, `SELECT name, type, version, digest, locations FROM packages
		WHERE lower(name) = lower($2) AND digest = ANY($1)
		ORDER BY name COLLATE "C", type COLLATE "C", version COLLATE "C", digest`, nonNil(digests), name)
	if err != nil {
		return nil, err
	}
	var hits []PackageHit
	var h PackageHit
	var digest string
	var locations []string
	_, err = pgx.ForEachRow(rows, []any{&h.Name, &h.Type, &h.Version, &digest, &locations}, func() error {
		if n := len(hits); n == 0 || hits[n-1].Name != h.Name || hits[n-1].Type != h.Type || hits[n-1].Version != h.Version {
			hits = append(hits, h)
		}
		last := &hits[len(hits)-1]
		last.Digests, last.Locations = append(last.Digests, digest), append(last.Locations, locations)
		locations = nil
		return nil
	})
	return hits, err
}

// WithoutPackages counts the ones of these images whose packages are not known:
// not scanned yet, or that could not be.
func (s *Store) WithoutPackages(ctx context.Context, digests []string) (n int, err error) {
	err = s.pool.QueryRow(ctx, `SELECT count(*) FROM images WHERE digest = ANY($1) AND packages_version = 0`, nonNil(digests)).Scan(&n)
	return n, err
}

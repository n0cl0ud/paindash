// Package storetest gives tests a store on a real PostgreSQL: what it does is
// mostly SQL, which a fake would not check.
package storetest

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/n0cl0ud/paindash/internal/store"
)

// EnvURL names the server tests may create databases on (make test-db, or the
// service container of the CI).
const EnvURL = "PAINDASH_TEST_DATABASE_URL"

// Open returns a store on an empty database of its own, dropped when the test
// ends. Without a server the test is skipped, except in CI.
func Open(t testing.TB) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), URL(t), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// URL creates the database of Open, for tests that also query it directly.
func URL(t testing.TB) string {
	t.Helper()
	server := os.Getenv(EnvURL)
	if server == "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is not set", EnvURL)
		}
		t.Skipf("%s is not set: make test-db", EnvURL)
	}
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	exec := func(sql string) error {
		conn, err := pgx.Connect(ctx, server)
		if err != nil {
			return err
		}
		defer conn.Close(ctx)
		_, err = conn.Exec(ctx, sql)
		return err
	}
	name := pgx.Identifier{"paindash_test_" + rand.Text()}
	if err := exec("CREATE DATABASE " + name.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := exec("DROP DATABASE " + name.Sanitize() + " WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	u.Path = "/" + name[0]
	return u.String()
}

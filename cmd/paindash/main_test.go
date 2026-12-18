package main

import (
	"slices"
	"strings"
	"testing"
)

// The way to sign in to the database is checked before anything connects.
func TestDatabaseAuth(t *testing.T) {
	t.Setenv("PAINDASH_DATABASE_URL", "postgres://paindash@db.example.com/paindash?sslmode=disable&connect_timeout=1")
	for mode, want := range map[string]string{
		"iam":     `unknown mode "iam" (password or aws-iam)`,
		"aws-iam": "never sent in clear", // refused before any token is made
	} {
		t.Setenv("PAINDASH_DATABASE_AUTH", mode)
		t.Setenv("AWS_REGION", "eu-west-3")
		if _, err := openStore(t.Context(), 1); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", mode, err)
		}
	}
	for auth, tc := range map[string]struct {
		ecr  string
		want bool
	}{"aws-iam": {"", true}, "password": {"", false}, "": {"", false}} {
		t.Setenv("PAINDASH_DATABASE_AUTH", auth)
		t.Setenv("PAINDASH_ECR_REGISTRIES", tc.ecr)
		if cli, err := scannerCLI(); err != nil || cli.NoAWS != tc.want {
			t.Errorf("%q: the scanners without AWS credentials: %v, %v", auth, cli.NoAWS, err)
		}
	}
	t.Setenv("PAINDASH_DATABASE_AUTH", "aws-iam")
	t.Setenv("PAINDASH_ECR_REGISTRIES", "123456789012.dkr.ecr.eu-west-3.amazonaws.com")
	if cli, err := scannerCLI(); err != nil || cli.NoAWS {
		t.Errorf("with ECR: %v %v", cli.NoAWS, err)
	}
}

func TestEnvNames(t *testing.T) {
	for in, want := range map[string][]string{
		"":                  {"prod", "test", "dev"},
		" , ":               {"prod", "test", "dev"},
		"prod, test ,,dev ": {"prod", "test", "dev"},
		"live":              {"live"},
	} {
		t.Setenv("PAINDASH_ENVS", in)
		if got := envNames(); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

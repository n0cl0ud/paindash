package main

import (
	"slices"
	"testing"
)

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

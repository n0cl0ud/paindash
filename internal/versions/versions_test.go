package versions

import (
	"slices"
	"testing"
)

func TestCompare(t *testing.T) {
	// Each list is in order.
	for _, list := range [][]string{
		{"1.2.9", "1.2.10", "1.3", "1.3.1", "2"},
		{"v0.9.0", "0.10.0", "v0.10.1"},
		{"go1.21.9", "1.22.0", "go1.22.1"},
		{"1.1.1k-r0", "1.1.1l-r0", "1.1.1n-r0", "1.1.1n-r1"},
		{"3.0.9-1", "3.0.11-1~deb12u2", "3.0.15-1~deb12u1"},
		{"2:1.30-9.el8", "2:1.30-11.el8_10"},
		{"1.0.0-alpha", "1.0.0-beta", "1.0.0-RC1", "1.0.0-rc2"},
		{"20230311", "20240203"},
	} {
		for i := range list {
			for j := range list {
				got, want := Compare(list[i], list[j]), 0
				switch {
				case i < j:
					want = -1
				case i > j:
					want = 1
				}
				if got != want {
					t.Errorf("Compare(%s, %s) = %d, want %d", list[i], list[j], got, want)
				}
			}
		}
	}
	if Compare("v1.2.3", "1.2.3") != 0 {
		t.Error("a v prefix is not part of the version")
	}
	vs := []string{"2.9.8", "1.10.28", "2.2.28"}
	if Sort(vs); !slices.Equal(vs, []string{"1.10.28", "2.2.28", "2.9.8"}) {
		t.Errorf("sorted: %v", vs)
	}
}

func TestTarget(t *testing.T) {
	fixes := []string{"2.9.8", "1.10.28", "2.2.28"}
	for installed, want := range map[string]string{
		"1.10.2": "1.10.28",
		"2.2.10": "2.2.28", // not 1.10.28, a downgrade
		"2.5.0":  "2.9.8",
		"2.9.8":  "",
		"3.0.0":  "",
	} {
		if got := Target(installed, fixes); got != want {
			t.Errorf("Target(%s) = %q, want %q", installed, got, want)
		}
	}
}

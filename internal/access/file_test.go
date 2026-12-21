package access

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The policy of a file follows the file, and never opens more than what was
// read: gone or broken, the previous one stays.
func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.json")
	write := func(bindings string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"version": 1, "bindings": [`+bindings+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var logged []string
	log := func(msg string, args ...any) { logged = append(logged, msg+" "+fmt.Sprint(args...)) }
	if _, err := FromFile(path, log, log); err == nil {
		t.Fatal("a policy from no file")
	}
	write(`{"name": "a", "groups": ["g"], "role": "admin"}`)
	if _, err := FromFile(path, log, log); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), `role "admin"`) {
		t.Fatalf("a policy from a file that is none: %v", err)
	}
	write(`{"name": "readers", "groups": ["team-a*"], "role": "reader", "namespaces": ["pay*"]}`)
	f, err := FromFile(path, log, log)
	if err != nil || !f.Valid() || len(logged) != 1 || !strings.Contains(logged[0], `"pay*" also names`) {
		t.Fatalf("%v, logged %q", err, logged)
	}
	clock := time.Now()
	f.now = func() time.Time { return clock }
	level := func() Level { return f.Policy().For([]string{"team-a*"}, nil).Level("prod", "eu-1", "pay", "api") }
	if level() != Reader {
		t.Fatal("the policy of the file is not in force")
	}
	step := func(change func()) {
		t.Helper()
		level() // looked at just now: not again within ten seconds
		logged = nil
		change()
		later := time.Now().Add(time.Duration(len(logged)+1) * time.Hour) // another time for the file, whatever the clock of the disk
		_ = os.Chtimes(path, later, later.Add(time.Duration(clock.UnixNano()%1000)*time.Second))
		if level(); len(logged) != 0 {
			t.Errorf("read again before its time: %q", logged)
		}
		clock = clock.Add(fileCheck)
	}
	// Another one: in force at the next look, and said.
	step(func() {
		write(`{"name": "editors", "groups": ["team-a*"], "role": "editor", "namespaces": ["pay-*"]}, {"name": "tokens", "authenticated": true, "grant": ["tokens:create"]}`)
	})
	if level() != None || f.Policy().For([]string{"team-a*"}, nil).Level("prod", "eu-1", "pay-eu", "api") != Editor || !f.Valid() ||
		len(logged) != 1 || !strings.Contains(logged[0], "access policy read again") || !strings.Contains(logged[0], "editors, tokens") || !strings.Contains(logged[0], "readers") {
		t.Errorf("after a change: %q", logged)
	}
	// The same names on other roles: said too.
	step(func() {
		write(`{"name": "editors", "groups": ["team-a*"], "role": "fixer", "namespaces": ["pay-*"]}, {"name": "tokens", "authenticated": true, "grant": ["tokens:create"]}`)
	})
	if f.Policy().For([]string{"team-a*"}, nil).Level("prod", "eu-1", "pay-eu", "api") != Fixer || len(logged) != 1 || !strings.Contains(logged[0], "addededitors") || !strings.Contains(logged[0], "removededitors") {
		t.Errorf("after a change of role: %q", logged)
	}
	step(func() {
		write(`{"name": "editors", "groups": ["team-a*"], "role": "editor", "namespaces": ["pay-*"]}, {"name": "tokens", "authenticated": true, "grant": ["tokens:create"]}`)
	})
	// Broken, then gone: the last one that was read stays, and it is said at each look.
	for _, broken := range []func(){
		func() { write(`{"name": "everybody", "authenticated": true, "role": "owner"}`) },
		func() { _ = os.WriteFile(path, nil, 0o600) },
		func() { _ = os.Remove(path) },
	} {
		step(broken)
		for range 2 {
			logged = nil
			if level() != None || f.Policy().For([]string{"team-a*"}, nil).Max() != Editor || f.Valid() || len(logged) != 1 || !strings.Contains(logged[0], "the previous one stays in force") {
				t.Errorf("with a file that is no policy: %s, valid=%t, %q", f.Policy().For([]string{"team-a*"}, nil).Max(), f.Valid(), logged)
			}
			clock = clock.Add(fileCheck)
		}
	}
	// A policy again: in force, and valid.
	step(func() { write(`{"name": "readers", "groups": ["team-a*"], "role": "summary"}`) })
	if f.Policy().For([]string{"team-a*"}, nil).Max() != Summary || !f.Valid() {
		t.Errorf("after the file is a policy again: %q", logged)
	}
	// The same file, looked at again: nothing to say.
	logged = nil
	clock = clock.Add(fileCheck)
	if f.Policy(); len(logged) != 0 {
		t.Errorf("nothing changed: %q", logged)
	}
}

func TestDescribeAndExplain(t *testing.T) {
	p := policy(t, teams+`,
	{"name": "payments in prod, to edit", "groups": ["pay-prod"], "role": "editor", "envs": ["prod"], "namespaces": ["pay"]}`)
	if got := strings.Join(p.Describe(), "\n"); !strings.Contains(got, "direction: the groups cto: summary on everything\n") ||
		!strings.Contains(got, "payments: the groups team-pay: editor on namespaces pay, pay-*\n") ||
		!strings.Contains(got, "payments in prod, to read: the groups pay-oncall: reader on envs prod, in namespaces pay\n") ||
		!strings.Contains(got, "tokens: anyone who signed in: granted tokens:create\n") {
		t.Errorf("described as\n%s", got)
	}
	for groups, want := range map[string][]string{
		"nobody": {"no binding gives these groups a role: they do not get in"},
		"team-pay": {"bindings: payments, tokens", "  editor on namespaces pay, pay-* (payments)", "highest role: editor", "grants: tokens:create",
			"exceptions: records and revokes them for namespaces pay, pay-* (payments)", "on prod/eu-1/pay/api: editor"},
		"sec":      {"highest role: editor", "grants: tokens:create, tokens:admin", "exceptions: records and revokes them for all workloads"},
		"pay-prod": {"highest role: editor", "exceptions: none, although an editor: an exception applies in every environment and cluster", "on prod/eu-1/pay/api: editor"},
		"cto":      {"  summary on everything (direction)", "highest role: summary", "on prod/eu-1/pay/api: summary"},
	} {
		got := strings.Join(p.Explain(strings.Split(groups, ","), "prod", "eu-1", "pay", "api"), "\n")
		for _, line := range want {
			if !strings.Contains(got+"\n", line) {
				t.Errorf("%s: no %q in\n%s", groups, line, got)
			}
		}
	}
	closed := Nobody()
	if got := closed.Explain([]string{"sec"}, "", "", "", ""); len(got) != 1 || !strings.Contains(got[0], "do not get in") || closed.For([]string{"sec"}, nil).Enters() {
		t.Errorf("without a policy: %q", got)
	}
}

// Kubernetes replaces the files of a ConfigMap by turning a link to another
// directory: the policy follows, by the time of the file that the link reaches.
func TestFileBehindALink(t *testing.T) {
	dir := t.TempDir()
	version := func(name, role string, at time.Time) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, name, "access.json")
		if err := os.WriteFile(file, []byte(`{"version": 1, "bindings": [{"name": "readers", "groups": ["g"], "role": "`+role+`"}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	turn := func(to string) {
		t.Helper()
		next := filepath.Join(dir, "..data_tmp")
		if err := os.Symlink(to, next); err != nil {
			t.Skip("no symbolic links here:", err)
		}
		if err := os.Rename(next, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now().Add(-time.Hour)
	version("..2026_12_21_1", "reader", start)
	turn("..2026_12_21_1")
	if err := os.Symlink(filepath.Join("..data", "access.json"), filepath.Join(dir, "access.json")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	log := func(string, ...any) {}
	f, err := FromFile(filepath.Join(dir, "access.json"), log, log)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	f.now = func() time.Time { return clock }
	max := func() Level { return f.Policy().For([]string{"g"}, nil).Max() }
	if max() != Reader {
		t.Fatal("the policy behind the link is not read")
	}
	version("..2026_12_21_2", "editor", start.Add(time.Minute))
	turn("..2026_12_21_2")
	if clock = clock.Add(fileCheck); max() != Editor || !f.Valid() {
		t.Errorf("after the link turned: %s", max())
	}
	// Turned to a directory without the file, as between two writes: nothing changes.
	if err := os.Mkdir(filepath.Join(dir, "..empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	turn("..empty")
	if clock = clock.Add(fileCheck); max() != Editor || f.Valid() {
		t.Errorf("with the file gone behind the link: %s, valid=%t", max(), f.Valid())
	}
	turn("..2026_12_21_1")
	if clock = clock.Add(fileCheck); max() != Reader || !f.Valid() {
		t.Errorf("after the link turned back: %s", max())
	}
}

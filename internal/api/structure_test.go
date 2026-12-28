package api

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/auth"
)

// Every path of the API is in the table of routes, with what it takes: no
// handler is registered beside it.
func TestRoutesAreDeclared(t *testing.T) {
	// Whoever gets in reaches these: they tell somebody about themselves, and
	// nothing of what runs but through load.
	anyone := []string{"GET /api/meta", "GET /api/v1/meta", "GET /api/tokens", "POST /api/tokens/{id}/revoke"}
	s := testServer(testDataset())
	s.Tokens = tokensOfNobody(s)
	seen := map[string]bool{}
	for _, rt := range s.routes() {
		method, path, _ := strings.Cut(rt.pattern, " ")
		switch {
		case seen[rt.pattern] || rt.handle == nil || method != "GET" && method != "POST" || !strings.HasPrefix(path, "/api/"):
			t.Errorf("%s: declared twice, without a handler, or not a path of the API", rt.pattern)
		case rt.public:
			if rt.pattern != "POST /api/v1/token" {
				t.Errorf("%s is served to anybody: is that meant?", rt.pattern)
			}
		case rt.level == access.None && rt.grant == "" && !slices.Contains(anyone, rt.pattern):
			t.Errorf("%s takes no role and no grant: say what it takes, or list it here with why", rt.pattern)
		case method == "POST" && rt.level < access.Fixer && rt.grant == "" && !slices.Contains(anyone, rt.pattern):
			t.Errorf("%s changes something as a %s", rt.pattern, rt.level)
		}
		seen[rt.pattern] = true
	}
	var registered []string
	for _, file := range sources(t) {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(src), "\n") {
			if regexp.MustCompile(`\.(HandleFunc|Handle)\(`).MatchString(line) {
				registered = append(registered, strings.TrimSpace(line))
			}
		}
	}
	slices.Sort(registered)
	want := []string{
		`api.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {`, // what is no route: 404
		`api.HandleFunc(rt.pattern, s.guard(rt))`,
		`root.Handle("/", s.ui())`,
		`root.Handle("/api/", api)`,
	}
	if !slices.Equal(registered, want) {
		t.Errorf("handlers are registered beside the table of routes:\n%s", strings.Join(registered, "\n"))
	}
}

// tokensOfNobody are API tokens that no test makes: with them, the server
// declares their routes.
func tokensOfNobody(s *Server) *auth.Tokens {
	return auth.NewTokens(nil, "oidc", auth.Policy{}, nil, s.Log)
}

func sources(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(files, func(f string) bool { return strings.HasSuffix(f, "_test.go") })
}

// What reaches the store or the whole dataset without going through load is
// listed here, function by function: a handler that starts to is a place where
// somebody could read what is not theirs, to look at before it is added.
func TestReadsBesideLoadAreListed(t *testing.T) {
	want := map[string]string{
		// Everything that runs, for what is no reader of it.
		"(*Server).everything":      "root.Unrestricted s.root",
		"(*collector).refresh":      "Store.StateTime s.everything",                                                                                // the metrics and the history, of all
		"(*Server).openVEX":         "s.everything",                                                                                                // what an exception excuses, then filtered by what the caller reads
		"(*Server).root":            "Store.Dataset Store.Version",                                                                                 // the dataset itself
		"(*Server).loadAs":          "s.root",                                                                                                      // the part of the caller
		"(*Server).Handler":         "Store.FixClaims",                                                                                             // read by claimOf, for the tasks of the caller
		"(*Server).meta":            "Store.StateTime",                                                                                             // when the inventory was read: the same for all
		"(*Server).v1Meta":          "Store.StateTime",                                                                                             //
		"(*Server).events":          "Store.EventsBefore",                                                                                          // filtered by readsEvent
		"(*Server).exceptions":      "Store.Exceptions",                                                                                            // filtered by Access.Sees
		"(*Server).addException":    "Store.AddException",                                                                                          // after Access.MayExcept
		"(*Server).revokeException": "Store.Exceptions Store.RevokeException",                                                                      // after Access.Sees and Access.MayExcept
		"(*Server).announce":        "Store.AddEvent Store.ExceptionEnvs",                                                                          // writes the event of an exception, with its scope
		"(*Server).history":         "Store.History Store.HistoryFactsSince Store.HistoryStart",                                                    // whole envs for who counts them, else recounted
		"(*Server).claimTask":       "Store.ClaimFix",                                                                                              // on a task of the caller, after mayOn
		"(*Server).releaseTask":     "Store.ReleaseFix",                                                                                            // on the places of a task of the caller
		"(*Server).v1Packages":      "Store.PackagesNamed Store.SearchPackages Store.WithoutPackages",                                              // among the images of the caller only
		"(*Server).listTokens":      "Store.Tokens",                                                                                                // of the caller, or of everybody with the grant tokens:admin
		"(*Server).revokeToken":     "Store.RevokeToken",                                                                                           // of the caller, or of anybody with the grant tokens:admin
		"(*historian).observe":      "Store.AddHistory Store.EventsSince Store.LastHistory Store.PruneExceptionMarkers Store.SetState Store.State", // records, for all
		"(*factRecorder).record":    "Store.OpenHistoryFacts Store.UpdateHistoryFacts",
	}
	got := map[string][]string{}
	fset := token.NewFileSet()
	for _, file := range sources(t) {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				recv := fn.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					name = "(*" + fmt.Sprint(star.X) + ")." + name
				} else {
					name = fmt.Sprint(recv) + "." + name
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch inner, _ := sel.X.(*ast.SelectorExpr); {
				case inner != nil && inner.Sel.Name == "Store":
					got[name] = append(got[name], "Store."+sel.Sel.Name)
				case sel.Sel.Name == "Unrestricted":
					got[name] = append(got[name], "root.Unrestricted")
				case sel.Sel.Name == "everything" || sel.Sel.Name == "root" && fmt.Sprint(sel.X) != "x":
					got[name] = append(got[name], "s."+sel.Sel.Name)
				}
				return true
			})
		}
	}
	for name, calls := range got {
		slices.Sort(calls)
		if list := strings.Join(slices.Compact(calls), " "); list != want[name] {
			t.Errorf("%s reads beside load: %q, and %q is listed", name, list, want[name])
		}
	}
	for name := range want {
		if _, still := got[name]; !still {
			t.Errorf("%s is listed and reads nothing beside load anymore", name)
		}
	}
}

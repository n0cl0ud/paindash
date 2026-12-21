package api

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/view"
)

// MaxExceptionLifetime caps how long an exception can hide a finding.
const MaxExceptionLifetime = 180 * 24 * time.Hour

// exceptions lists the exceptions that the caller may read, the past ones
// too: the ones for everything, and the ones for what it can read.
func (s *Server) exceptions(w http.ResponseWriter, r *http.Request) {
	all, err := s.Store.Exceptions(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	// Editable: the caller may revoke it, or record it again.
	type item struct {
		model.Exception
		Editable bool `json:"editable"`
	}
	a, items := callerOf(r).access, []item{}
	for _, e := range all {
		if a.Sees(e) {
			_, editable := a.MayExcept(e.Namespace, e.Workload)
			items = append(items, item{e, editable})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type exceptionInput struct {
	VulnID        string    `json:"vulnId"`
	Package       string    `json:"package"`
	Namespace     string    `json:"namespace"`
	Workload      string    `json:"workload"`
	Container     string    `json:"container"`
	MaxVersion    string    `json:"maxVersion"`
	Justification string    `json:"justification"`
	Statement     string    `json:"statement"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

// trim removes the spaces around every field: a pasted one would make an
// exception that matches nothing.
func (in *exceptionInput) trim() {
	for _, f := range []*string{&in.VulnID, &in.Package, &in.Namespace, &in.Workload, &in.Container, &in.MaxVersion, &in.Justification, &in.Statement} {
		*f = strings.TrimSpace(*f)
	}
}

func (in exceptionInput) validate(now time.Time) error {
	for _, f := range []struct {
		name, value string
		max         int
	}{{"package", in.Package, 300}, {"namespace", in.Namespace, 63}, {"workload", in.Workload, 253}, {"container", in.Container, 63}, {"maxVersion", in.MaxVersion, 200}, {"statement", in.Statement, 4000}} {
		if len(f.value) > f.max {
			return fmt.Errorf("%s is longer than %d characters", f.name, f.max)
		}
		if !utf8.ValidString(f.value) || strings.ContainsFunc(f.value, func(r rune) bool {
			return unicode.IsControl(r) && (f.name != "statement" || r != '\n' && r != '\r' && r != '\t')
		}) {
			return fmt.Errorf("%s has control characters", f.name)
		}
	}
	switch {
	case in.VulnID == "" || in.Package == "":
		return fmt.Errorf("vulnId and package are required")
	case !model.ValidVulnID(in.VulnID):
		return fmt.Errorf("vulnId is not a vulnerability ID")
	case in.Workload != "" && in.Namespace == "":
		return fmt.Errorf("a workload exception needs its namespace")
	case in.Container != "" && in.Workload == "":
		return fmt.Errorf("a container exception needs its workload")
	case in.MaxVersion != "" && !strings.ContainsAny(in.MaxVersion, "0123456789"):
		return fmt.Errorf("maxVersion is not a version")
	case !slices.Contains(model.VexJustifications, in.Justification):
		return fmt.Errorf("unknown justification %q", in.Justification)
	case len(in.Statement) < 10:
		return fmt.Errorf("the statement must explain why, in at least 10 characters")
	case !in.ExpiresAt.After(now):
		return fmt.Errorf("expiresAt must be in the future")
	case in.ExpiresAt.Sub(now) > MaxExceptionLifetime:
		return fmt.Errorf("an exception expires within 180 days at most")
	}
	return nil
}

func (s *Server) addException(w http.ResponseWriter, r *http.Request) {
	if !s.writeAllowed(w, r) {
		return
	}
	var in exceptionInput
	if !decodeInput(w, r, &in) {
		return
	}
	in.trim()
	if err := in.validate(time.Now()); err != nil {
		badRequest(w, err)
		return
	}
	// An exception applies wherever its namespace and workload run: who records
	// it answers for all of that.
	by, ok := callerOf(r).access.MayExcept(in.Namespace, in.Workload)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not allowed: " + exceptionReach(in.Namespace, in.Workload)})
		return
	}
	e, err := s.Store.AddException(r.Context(), model.Exception{
		VulnID: in.VulnID, Package: in.Package, Namespace: in.Namespace, Workload: in.Workload, Container: in.Container, MaxVersion: in.MaxVersion,
		Justification: in.Justification, Statement: in.Statement, Author: s.author(r), ExpiresAt: in.ExpiresAt,
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Log.Info("exception recorded", "user", e.Author, "allowed_by", by, "id", e.ID, "vuln", e.VulnID, "package", e.Package, "namespace", e.Namespace, "workload", e.Workload)
	s.announce(r, e, model.EventExceptionAdd, fmt.Sprintf("Exception added: %s in %s%s, until %s (%s)",
		e.VulnID, e.Package, e.Scope(), e.ExpiresAt.UTC().Format("Jan 2, 2006"), e.Author))
	writeJSON(w, http.StatusCreated, e)
}

func (s *Server) revokeException(w http.ResponseWriter, r *http.Request) {
	if !s.writeAllowed(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	// The one who revokes answers for what the exception was for, as the one
	// who recorded it did. One that the caller may not read does not exist for it.
	all, err := s.Store.Exceptions(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	a := callerOf(r).access
	at := slices.IndexFunc(all, func(e model.Exception) bool { return e.ID == id })
	if at < 0 || !a.Sees(all[at]) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no active exception with this id"})
		return
	}
	by, allowed := a.MayExcept(all[at].Namespace, all[at].Workload)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not allowed: " + exceptionReach(all[at].Namespace, all[at].Workload)})
		return
	}
	e, ok, err := s.Store.RevokeException(r.Context(), id, s.author(r))
	switch {
	case err != nil:
		s.fail(w, err)
		return
	case !ok:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no active exception with this id"})
		return
	}
	s.Log.Info("exception revoked", "user", s.author(r), "allowed_by", by, "id", e.ID, "vuln", e.VulnID, "package", e.Package)
	s.announce(r, e, model.EventExceptionRev, fmt.Sprintf("Exception revoked: %s in %s%s (%s)", e.VulnID, e.Package, e.Scope(), s.author(r)))
	writeJSON(w, http.StatusOK, e)
}

// openVEX exports the active exceptions as an OpenVEX document, for auditors
// and scanners: what somebody answers for. With ?include=not-linked, also the
// vulnerabilities that the Go binaries of the running images do not link,
// which the scans found and nobody reviewed.
func (s *Server) openVEX(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.load(w, r)
	if !ok {
		return
	}
	type component struct {
		ID string `json:"@id"`
	}
	type product struct {
		ID            string      `json:"@id"`
		Subcomponents []component `json:"subcomponents,omitempty"`
	}
	type statement struct {
		Vulnerability   map[string]string `json:"vulnerability"`
		Products        []product         `json:"products"`
		Status          string            `json:"status"`
		StatusNotes     string            `json:"status_notes,omitempty"` // how it was determined, when nobody did
		Justification   string            `json:"justification"`
		ImpactStatement string            `json:"impact_statement,omitempty"`
		Timestamp       time.Time         `json:"timestamp"`
	}
	products := func(ps []view.VEXProduct) (out []product) {
		for _, p := range ps {
			x := product{ID: p.ID}
			for _, s := range p.Subcomponents {
				x.Subcomponents = append(x.Subcomponents, component{s})
			}
			out = append(out, x)
		}
		return out
	}
	now := s.now().UTC()
	doc := map[string]any{
		"@context":  "https://openvex.dev/ns/v0.2.0",
		"@id":       "urn:paindash:vex:" + strconv.FormatInt(now.Unix(), 10),
		"author":    "paindash",
		"timestamp": now,
		"version":   1,
	}
	// What an exception excuses is told from everything that runs: an image that
	// also runs where the exception does not apply is not excused, wherever
	// that is. Then the caller gets the images that it reads.
	whole, err := s.everything(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	reads := map[string]bool{}
	for _, c := range ds.Containers {
		reads[view.ImagePURL(c.Ref, c.Digest)] = true
	}
	stmts := []statement{}
	for _, e := range ds.Exceptions {
		if st := e.StateAt(now); st != "active" && st != "expiring" {
			continue
		}
		excused := view.VEXProducts(whole, e)
		if whole != ds {
			excused = slices.DeleteFunc(excused, func(p view.VEXProduct) bool { return strings.HasPrefix(p.ID, "pkg:oci/") && !reads[p.ID] })
		}
		if len(excused) == 0 {
			continue // nothing that the caller reads
		}
		stmts = append(stmts, statement{
			Vulnerability: map[string]string{"name": e.VulnID}, Products: products(excused),
			Status: "not_affected", Justification: e.Justification,
			ImpactStatement: fmt.Sprintf("%s%s (by %s, expires %s)", e.Statement, e.Scope(), e.Author, e.ExpiresAt.UTC().Format(time.RFC3339)),
			Timestamp:       e.CreatedAt.UTC(),
		})
	}
	if slices.Contains(csv(r.URL.Query().Get("include")), includeNotLinked) {
		for _, n := range view.NotLinkedVEX(ds) {
			stmts = append(stmts, statement{
				Vulnerability: map[string]string{"name": n.VulnID}, Products: products(n.Products),
				Status: "not_affected", Justification: notLinkedJustification, StatusNotes: notLinkedNotes(n),
				Timestamp: n.Since.UTC(),
			})
		}
	}
	doc["statements"] = stmts
	w.Header().Set("Content-Disposition", `attachment; filename="paindash.openvex.json"`)
	writeJSON(w, http.StatusOK, doc)
}

// exceptionReach tells what it takes to record or revoke an exception.
func exceptionReach(namespace, workload string) string {
	switch {
	case namespace == "":
		return "an exception for all workloads takes the role editor on everything"
	case workload == "":
		return "an exception for the namespace " + namespace + " takes the role editor on all of it, in every environment and cluster"
	}
	return "an exception for " + namespace + "/" + workload + " takes the role editor on it, in every environment and cluster"
}

// What OpenVEX calls a vulnerability whose functions a binary does not have.
const notLinkedJustification = "vulnerable_code_not_present"

// notLinkedNotes tells how paindash knows, and that nobody reviewed it.
func notLinkedNotes(n view.VEXNotLinked) string {
	functions := "the functions that the advisory names as vulnerable"
	if len(n.Symbols) > 0 {
		functions += " (" + strings.Join(n.Symbols, ", ")
		if more := n.SymbolCount - len(n.Symbols); more > 0 {
			functions += fmt.Sprintf(" and %d more", more)
		}
		functions += ")"
	}
	return "Found by paindash, reviewed by nobody: syft read the functions of the Go binary, grype compared them with " + functions + ", and the binary has none of them."
}

// sameSiteJSON guards state-changing requests against cross-site requests:
// a browser cannot send a JSON body to another origin without a CORS
// preflight, which this server never grants.
func sameSiteJSON(w http.ResponseWriter, r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	site := r.Header.Get("Sec-Fetch-Site")
	if !strings.HasPrefix(ct, "application/json") || (site != "" && site != "same-origin") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site or non-JSON write refused"})
		return false
	}
	return true
}

// identity returns the user behind a request that changes something. ok is
// false once it has answered: nobody, or an API token, which only reads.
func (s *Server) identity(w http.ResponseWriter, r *http.Request) (u model.User, ok bool) {
	switch user := auth.UserFrom(r.Context()); {
	case user == nil || user.Email == "" || user.Subject == "":
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no identity"})
	case user.Token:
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "an API token only reads"})
	default:
		return *user, true
	}
	return u, false
}

// writeAllowed guards the exceptions: they are recorded by somebody, from the
// UI, or by anyone when authentication is disabled. Whether that somebody may
// answer for a given exception is told by its access, for each of them.
func (s *Server) writeAllowed(w http.ResponseWriter, r *http.Request) bool {
	if !sameSiteJSON(w, r) {
		return false
	}
	if s.Auth == nil {
		return true
	}
	_, ok := s.identity(w, r)
	return ok
}

// author is who did it, from the authenticated identity.
func (s *Server) author(r *http.Request) string {
	if u := auth.UserFrom(r.Context()); u != nil && u.Email != "" {
		return u.Email
	}
	return "anonymous" // authentication disabled
}

// announce records an exception change in the feed of each env where it
// covers something (and so in their history), or of every env if none.
func (s *Server) announce(r *http.Request, e model.Exception, typ model.EventType, title string) {
	envs, err := s.Store.ExceptionEnvs(r.Context(), e)
	if err != nil {
		s.Log.Warn("exception envs", "err", err)
	}
	if len(envs) == 0 {
		envs = []string{model.AllEnvs}
	}
	for _, env := range envs {
		ev := model.LiveEvent{Env: env, Type: typ, Title: title, Scope: &model.EventScope{Namespace: e.Namespace, Workload: e.Workload}}
		if err := s.Store.AddEvent(r.Context(), &ev); err != nil {
			s.Log.Error("store event", "err", err)
			return
		}
		s.Hub.Publish(&ev)
	}
	s.Hub.Invalidate(model.AllEnvs)
}

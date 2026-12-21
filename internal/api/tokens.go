package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"

	"github.com/n0cl0ud/paindash/internal/access"
	"github.com/n0cl0ud/paindash/internal/auth"
	"github.com/n0cl0ud/paindash/internal/model"
)

// listTokens lists the tokens of the caller, or with ?all=1 the ones of
// everybody, for who is granted their administration.
func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	u, ok := s.identity(w, r)
	if !ok {
		return
	}
	subject := u.Subject
	if r.URL.Query().Get("all") == "1" {
		if !callerOf(r).access.Grants(access.TokensAdmin) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "not allowed: it takes the grant " + access.TokensAdmin})
			return
		}
		subject = "" // of everybody
	}
	items, err := s.Store.Tokens(r.Context(), subject)
	if err != nil {
		s.fail(w, err)
		return
	}
	if items == nil {
		items = []model.APIToken{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type tokenInput struct {
	Name string `json:"name"`
	Days int    `json:"days"`
	// The most that it does: summary, reader or fixer. Claims asks for fixer,
	// as the clients of before do.
	Role   string            `json:"role"`
	Claims bool              `json:"claims"`
	Scope  *model.TokenScope `json:"scope"` // what it is limited to
	// A client that waits on this computer (paindash-agent login).
	Challenge string `json:"challenge"`
	Callback  string `json:"callback"`
	State     string `json:"state"`
}

func (in tokenInput) request() auth.TokenRequest {
	return auth.TokenRequest{Name: in.Name, Days: in.Days, Role: in.Role, Claims: in.Claims, Scope: in.Scope}
}

// tokenRequest reads a POST about tokens. Read-only users can have tokens too:
// these change nothing that they could not.
func (s *Server) tokenRequest(w http.ResponseWriter, r *http.Request, in any) (u model.User, ok bool) {
	if !sameSiteJSON(w, r) {
		return u, false
	}
	if u, ok = s.identity(w, r); !ok {
		return u, false
	}
	return u, in == nil || decodeInput(w, r, in)
}

func decodeInput(w http.ResponseWriter, r *http.Request, in any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return false
	}
	return true
}

func (s *Server) failToken(w http.ResponseWriter, err error) {
	var refused auth.ErrToken
	if errors.As(err, &refused) {
		badRequest(w, err)
		return
	}
	s.fail(w, err)
}

// newToken is the only answer with the text of a token.
func newToken(w http.ResponseWriter, text string, tok model.APIToken) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, struct {
		model.APIToken
		Token string `json:"token"`
	}{tok, text})
}

func (s *Server) addToken(w http.ResponseWriter, r *http.Request) {
	var in tokenInput
	u, ok := s.tokenRequest(w, r, &in)
	if !ok {
		return
	}
	text, tok, err := s.Tokens.Create(r.Context(), u, in.request())
	if err != nil {
		s.failToken(w, err)
		return
	}
	newToken(w, text, tok)
}

// authorizeToken answers the user who agrees to give a token to a client: where
// the browser brings it the code to exchange.
func (s *Server) authorizeToken(w http.ResponseWriter, r *http.Request) {
	var in tokenInput
	u, ok := s.tokenRequest(w, r, &in)
	if !ok {
		return
	}
	callback, err := url.Parse(in.Callback)
	if err != nil || !thisComputer(callback) || in.State == "" || len(in.State) > 200 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the request does not come from a client on this computer"})
		return
	}
	code, err := s.Tokens.Authorize(u, in.request(), in.Challenge)
	if err != nil {
		s.failToken(w, err)
		return
	}
	callback.RawQuery = url.Values{"code": {code}, "state": {in.State}}.Encode()
	writeJSON(w, http.StatusOK, map[string]string{"redirect": callback.String()})
}

// thisComputer accepts the loopback addresses with a port, nothing that would
// send the code over a network (RFC 8252, 7.3).
func thisComputer(u *url.URL) bool {
	ip, err := netip.ParseAddr(u.Hostname())
	port, perr := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && ip.IsLoopback() && perr == nil && port > 0 && u.Scheme == "http" && u.User == nil && u.Fragment == "" && u.Path == "/callback"
}

func (s *Server) exchangeToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code     string `json:"code"`
		Verifier string `json:"verifier"`
	}
	if !sameSiteJSON(w, r) || !decodeInput(w, r, &in) {
		return
	}
	text, tok, err := s.Tokens.Exchange(r.Context(), in.Code, in.Verifier)
	if err != nil {
		s.failToken(w, err)
		return
	}
	newToken(w, text, tok)
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	u, ok := s.tokenRequest(w, r, nil)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		badRequest(w, errors.New("invalid id"))
		return
	}
	// Its own, or with the grant the one of anybody: somebody who left.
	subject, admin := u.Subject, callerOf(r).access.Grants(access.TokensAdmin)
	if admin {
		subject = ""
	}
	found, err := s.Store.RevokeToken(r.Context(), id, subject)
	switch {
	case err != nil:
		s.fail(w, err)
	case !found:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such token"})
	default:
		s.Log.Info("api token revoked", "user", u.Email, "token", id, "admin", admin)
		writeJSON(w, http.StatusOK, map[string]any{"id": id})
	}
}

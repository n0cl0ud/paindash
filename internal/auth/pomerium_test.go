package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/n0cl0ud/paindash/internal/model"
)

func TestPomerium(t *testing.T) {
	f := newFakeIdP(t) // its JWKS and signatures stand for Pomerium's
	const audience, issuer = "paindash.example.com", "authenticate.example.com"
	claims := func(changes map[string]any) map[string]any {
		c := map[string]any{"iss": issuer, "aud": audience, "sub": "u-1", "email": "alice@example.com", "groups": []string{"sec"},
			"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
		for k, v := range changes {
			c[k] = v
		}
		return c
	}
	table := newTable(time.Now)
	p := NewPomerium(context.Background(), f.srv.URL+"/jwks", audience, issuer, Policy{Allowed: []string{"sec", "dev"}, Editors: []string{"sec"}, Principals: NewPrincipals(table, testLog)}, testLog)
	for name, tc := range map[string]struct {
		assertion string
		status    int
		user      *model.User
	}{
		"editor":           {f.sign(claims(nil)), 200, &model.User{Email: "alice@example.com", Subject: "pomerium|u-1", CanEdit: true}},
		"reader":           {f.sign(claims(map[string]any{"groups": []string{"dev"}})), 200, &model.User{Email: "alice@example.com", Subject: "pomerium|u-1"}},
		"no email":         {f.sign(claims(map[string]any{"email": "", "user": "u-42"})), 200, &model.User{Email: "u-42", Subject: "pomerium|u-1", CanEdit: true}},
		"only a subject":   {f.sign(claims(map[string]any{"email": ""})), 200, &model.User{Email: "u-1", Subject: "pomerium|u-1", CanEdit: true}},
		"nobody":           {f.sign(claims(map[string]any{"email": "", "sub": ""})), 401, nil},
		"missing":          {"", 401, nil},
		"not a token":      {"garbage", 401, nil},
		"other audience":   {f.sign(claims(map[string]any{"aud": "other.example.com"})), 401, nil},
		"other issuer":     {f.sign(claims(map[string]any{"iss": "evil.example.com"})), 401, nil},
		"expired":          {f.sign(claims(map[string]any{"exp": time.Now().Add(-time.Minute).Unix()})), 401, nil},
		"tampered":         {f.sign(claims(nil)) + "x", 401, nil},
		"no allowed group": {f.sign(claims(map[string]any{"groups": []string{"hr"}})), 403, nil},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/meta", nil)
		if tc.assertion != "" {
			req.Header.Set(header, tc.assertion)
		}
		rec := httptest.NewRecorder()
		p.Middleware(echo).ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s: %d, want %d", name, rec.Code, tc.status)
			continue
		}
		var u *model.User
		if rec.Code == http.StatusOK {
			_ = json.NewDecoder(rec.Body).Decode(&u)
		}
		if (u == nil) != (tc.user == nil) || u != nil && (u.Email != tc.user.Email || u.CanEdit != tc.user.CanEdit) {
			t.Errorf("%s: user %+v, want %+v", name, u, tc.user)
		}
	}
	// The groups of who got in are noted for their API tokens: the ones that the
	// policy looks at, as the last assertion gave them, and of nobody else.
	req := httptest.NewRequest(http.MethodGet, "/api/meta", nil)
	req.Header.Set(header, f.sign(claims(map[string]any{"groups": []string{"dev", "hr", "staff"}})))
	p.Middleware(echo).ServeHTTP(httptest.NewRecorder(), req)
	if got := table.seen["pomerium|u-1"]; len(table.seen) != 1 || strings.Join(got.Groups, ",") != "dev" || time.Since(*got.SeenAt) > time.Minute {
		t.Errorf("noted: %+v", table.seen)
	}
	writes := table.writes
	for range 3 {
		p.Middleware(echo).ServeHTTP(httptest.NewRecorder(), req)
	}
	if table.writes != writes {
		t.Errorf("%d writes for the same groups within a minute", table.writes-writes)
	}
	// Out of their last group: refused, and noted, for their API tokens to stop.
	ctx := context.Background()
	tokens := NewTokens(table, "pomerium", Policy{Allowed: []string{"sec", "dev"}}, nil, testLog)
	token, _, err := tokens.Create(ctx, model.User{Email: "alice@example.com", Subject: "pomerium|u-1", Groups: []string{"dev"}}, TokenRequest{Name: "ci", Days: 1})
	if u, _, _ := tokens.user(ctx, token, netip.Addr{}); err != nil || u == nil {
		t.Fatalf("the token of somebody who is let in: %+v, %v", u, err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/meta", nil)
	req.Header.Set(header, f.sign(claims(map[string]any{"groups": []string{"hr"}})))
	rec := httptest.NewRecorder()
	p.Middleware(echo).ServeHTTP(rec, req)
	if got := table.seen["pomerium|u-1"]; rec.Code != http.StatusForbidden || len(got.Groups) != 0 || table.writes != writes+1 {
		t.Errorf("after the last group is gone: %d, noted %v after %d writes", rec.Code, got.Groups, table.writes-writes)
	}
	if u, asleep, err := tokens.user(ctx, token, netip.Addr{}); u != nil || asleep || err != nil {
		t.Errorf("the token of somebody who is refused: %+v, asleep %t, %v", u, asleep, err)
	}
	// Who never got in leaves no trace.
	req = httptest.NewRequest(http.MethodGet, "/api/meta", nil)
	req.Header.Set(header, f.sign(claims(map[string]any{"sub": "u-2", "email": "eve@example.com", "groups": []string{"hr"}})))
	rec = httptest.NewRecorder()
	if p.Middleware(echo).ServeHTTP(rec, req); rec.Code != http.StatusForbidden || len(table.seen) != 1 {
		t.Errorf("somebody who never got in: %d, noted %v", rec.Code, table.seen)
	}
}

func TestPomeriumIssuerWarning(t *testing.T) {
	for issuer, warned := range map[string]bool{"": true, "authenticate.example.com": false} {
		var log bytes.Buffer
		NewPomerium(context.Background(), "http://127.0.0.1:1/jwks", "a", issuer, Policy{}, slog.New(slog.NewTextHandler(&log, nil)))
		if got := strings.Contains(log.String(), "PAINDASH_POMERIUM_ISSUER"); got != warned {
			t.Errorf("issuer %q: warned %v", issuer, got)
		}
	}
}

// Package auth establishes who is calling: from the signed assertion of
// Pomerium, or from a session cookie paindash issues itself after an OpenID
// Connect login (oidc) or a password check against local accounts (local).
package auth

import (
	"context"
	"slices"

	"github.com/n0cl0ud/paindash/internal/model"
)

type ctxKey struct{}

type checkKey struct{}

// StillSignedIn tells whether the session that opened a request is still
// valid, for the requests that last: signed out, expired, or of an account
// that changed, it is not. True in the modes without sessions.
func StillSignedIn(ctx context.Context) bool {
	check, ok := ctx.Value(checkKey{}).(func() bool)
	return !ok || check()
}

// Policy decides from groups who gets in and who may record exceptions.
type Policy struct {
	Allowed []string // groups allowed in; empty: any authenticated user
	Editors []string // groups that may record and revoke exceptions; empty: anyone allowed in
}

func (p Policy) allows(groups []string) bool {
	return len(p.Allowed) == 0 || intersects(groups, p.Allowed)
}

// relevant keeps the groups the policy looks at: a session cookie stays small
// whatever the number of groups the identity provider returns.
func (p Policy) relevant(groups []string) []string {
	var out []string
	for _, g := range groups {
		if slices.Contains(p.Allowed, g) || slices.Contains(p.Editors, g) {
			out = append(out, g)
		}
	}
	return out
}

func (p Policy) user(email, subject string, groups []string) *model.User {
	if groups == nil {
		groups = []string{}
	}
	return &model.User{Email: email, Subject: subject, Groups: groups, CanEdit: len(p.Editors) == 0 || intersects(groups, p.Editors)}
}

func intersects(a, b []string) bool {
	return slices.ContainsFunc(a, func(g string) bool { return slices.Contains(b, g) })
}

// subjectOf identifies a user for good: the issuer, and its own identifier.
func subjectOf(issuer, id string) string {
	if id == "" {
		return ""
	}
	return issuer + "|" + id
}

// WithUser is the context of a request made by u.
func WithUser(ctx context.Context, u *model.User) context.Context {
	return context.WithValue(ctx, ctxKey{}, u)
}

// UserFrom returns the authenticated user, or nil when auth is disabled.
func UserFrom(ctx context.Context) *model.User {
	u, _ := ctx.Value(ctxKey{}).(*model.User)
	return u
}

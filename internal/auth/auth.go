// Package auth establishes who is calling: from the signed assertion of
// Pomerium, or from a session cookie paindash issues itself after an OpenID
// Connect login (oidc) or a password check against local accounts (local).
package auth

import (
	"context"

	"github.com/n0cl0ud/paindash/internal/access"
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

// Policy decides from groups who gets in. What each may read and do there is
// for the API to tell, from the same access policy.
type Policy struct {
	Allowed []string // groups allowed in; empty: any authenticated user
	Editors []string // groups that may record and revoke exceptions; empty: anyone allowed in
	// Access, when there is a policy file, replaces the two lists.
	Access access.Provider
	// Principals, when set, notes the groups of the users as they are read,
	// for their API tokens.
	Principals *Principals
}

// Policy is the access policy in force.
func (p Policy) Policy() *access.Policy {
	if p.Access != nil {
		return p.Access.Policy()
	}
	return access.FromGroups(p.Allowed, p.Editors)
}

func (p Policy) allows(groups []string) bool { return p.Policy().For(groups, nil).Enters() }

// relevant keeps the groups the policy looks at: a session cookie stays small
// whatever the number of groups the identity provider returns.
func (p Policy) relevant(groups []string) []string { return p.Policy().Relevant(groups) }

func (p Policy) user(email, subject string, groups []string) *model.User {
	if groups == nil {
		groups = []string{}
	}
	return &model.User{Email: email, Subject: subject, Groups: groups, CanEdit: p.Policy().For(groups, nil).Max() >= access.Editor}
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

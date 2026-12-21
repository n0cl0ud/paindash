package auth

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// DefaultGroupsMaxAge is how old the groups of a user can be for their API
// tokens to work with them.
const DefaultGroupsMaxAge = 7 * 24 * time.Hour

// PrincipalStore keeps the groups of each user as they were last read.
type PrincipalStore interface {
	SeePrincipal(ctx context.Context, subject string, groups []string, at time.Time) error
	// UpdatePrincipal does the same for a user that is already there, and
	// nothing for another one.
	UpdatePrincipal(ctx context.Context, subject string, groups []string, at time.Time) error
}

// Principals notes the groups of the users whenever they are read: at each
// sign-in with OpenID Connect, along the requests with Pomerium. Their API
// tokens have these groups, not the ones of the day they were made: somebody
// who leaves a group takes their tokens along, at their next sign-in, and the
// tokens of somebody who does not come back sleep (Tokens.GroupsMaxAge).
type Principals struct {
	store PrincipalStore
	log   *slog.Logger

	mu   sync.Mutex
	last map[string]reading // what was written, by subject
}

type reading struct {
	at     time.Time
	groups string
}

// maxReadings bounds what is remembered of the writes: past it, everything is
// written once again.
const maxReadings = 50000

func NewPrincipals(store PrincipalStore, log *slog.Logger) *Principals {
	return &Principals{store: store, log: log, last: map[string]reading{}}
}

// Seen notes that the groups of a user were read at a time. It writes at most
// once a minute for the same groups, and never for an older reading than the
// last one: a second session of the same user does not undo the first.
func (p *Principals) Seen(ctx context.Context, subject string, groups []string, at time.Time) {
	p.note(ctx, subject, groups, at, p.storeSee)
}

// Refused notes the groups of somebody who is not let in, if they were once:
// their API tokens learn it. Who never got in leaves no trace.
func (p *Principals) Refused(ctx context.Context, subject string, groups []string, at time.Time) {
	p.note(ctx, subject, groups, at, p.storeUpdate)
}

func (p *Principals) storeSee(ctx context.Context, subject string, groups []string, at time.Time) error {
	return p.store.SeePrincipal(ctx, subject, groups, at)
}

func (p *Principals) storeUpdate(ctx context.Context, subject string, groups []string, at time.Time) error {
	return p.store.UpdatePrincipal(ctx, subject, groups, at)
}

func (p *Principals) note(ctx context.Context, subject string, groups []string, at time.Time, write func(context.Context, string, []string, time.Time) error) {
	if p == nil || subject == "" {
		return
	}
	now := reading{at, strings.Join(groups, "\x00")}
	p.mu.Lock()
	was, known := p.last[subject]
	if known && (!at.After(was.at) || was.groups == now.groups && at.Sub(was.at) < time.Minute) {
		p.mu.Unlock()
		return
	}
	if len(p.last) >= maxReadings {
		clear(p.last)
	}
	p.last[subject] = now
	p.mu.Unlock()
	// The request of the user is served whatever happens to the note.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := write(ctx, subject, groups, at); err != nil {
		p.log.Warn("the groups of a user were not noted: their API tokens keep the ones of before", "err", err)
		p.mu.Lock()
		if p.last[subject] == now {
			delete(p.last, subject) // to try again
		}
		p.mu.Unlock()
	}
}

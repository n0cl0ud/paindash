package auth

import (
	"context"
	"maps"
	"sync"
	"time"
)

// Revocations keeps the sessions ended before their expiry across restarts.
type Revocations interface {
	RevokeSession(ctx context.Context, id string, expires time.Time) error
	// RevokedSessions returns the ones that would not have expired yet.
	RevokedSessions(ctx context.Context) (map[string]time.Time, error)
}

// revoked is the list, in memory: it is read on every request. One pod serves
// them all.
type revoked struct {
	store Revocations // nil: memory only
	mu    sync.RWMutex
	until map[string]time.Time
}

func newRevoked(store Revocations) (*revoked, error) {
	r := &revoked{store: store, until: map[string]time.Time{}}
	if store == nil {
		return r, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ids, err := store.RevokedSessions(ctx)
	if err != nil {
		return nil, err
	}
	maps.Copy(r.until, ids)
	return r, nil
}

func (r *revoked) has(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.until[id]
	return ok
}

// add ends a session, at once in this process. An error means that a restart
// would forget it.
func (r *revoked) add(ctx context.Context, id string, expires, now time.Time) error {
	r.mu.Lock()
	maps.DeleteFunc(r.until, func(_ string, t time.Time) bool { return !t.After(now) })
	r.until[id] = expires
	r.mu.Unlock()
	if r.store == nil {
		return nil
	}
	return r.store.RevokeSession(ctx, id, expires)
}

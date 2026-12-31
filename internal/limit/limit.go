// Package limit shares what a few places are for among those who ask for them,
// so that nobody takes them all.
package limit

import (
	"context"
	"sync"
)

// Each gives so many places at once to each key: a user, an address. Those of a
// key change nothing for the others. Kept in memory: one replica.
type Each[K comparable] struct {
	places int
	mu     sync.Mutex
	keys   map[K]*key
}

// key is there as long as somebody has one of its places, or waits for one.
type key struct {
	places chan struct{}
	users  int
}

func NewEach[K comparable](places int) *Each[K] {
	return &Each[K]{places: places, keys: map[K]*key{}}
}

// Take waits for a place of k until ctx is done, and tells whether it has it.
// release gives it back, once whatever the number of calls.
func (e *Each[K]) Take(ctx context.Context, k K) (release func(), ok bool) {
	x := e.join(k)
	select {
	case x.places <- struct{}{}:
		return e.releaser(k, x), true
	default:
	}
	select {
	case x.places <- struct{}{}:
		return e.releaser(k, x), true
	case <-ctx.Done():
		e.leave(k, x)
		return func() {}, false
	}
}

// Try is Take without waiting.
func (e *Each[K]) Try(k K) (release func(), ok bool) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	return e.Take(gone, k)
}

func (e *Each[K]) join(k K) *key {
	e.mu.Lock()
	defer e.mu.Unlock()
	x := e.keys[k]
	if x == nil {
		x = &key{places: make(chan struct{}, e.places)}
		e.keys[k] = x
	}
	x.users++
	return x
}

func (e *Each[K]) leave(k K, x *key) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if x.users--; x.users == 0 {
		delete(e.keys, k)
	}
}

func (e *Each[K]) releaser(k K, x *key) func() {
	return sync.OnceFunc(func() {
		<-x.places
		e.leave(k, x)
	})
}

package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/n0cl0ud/paindash/internal/enrich"
	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/store"
)

// Enricher keeps KEV flags and EPSS scores up to date. A vuln entering the
// KEV catalog is the most urgent signal there is, so it is announced live.
type Enricher struct {
	Client    *enrich.Client
	Store     *store.Store
	Hub       *live.Hub
	Emit      *Emitter
	KEVEvery  time.Duration
	EPSSEvery time.Duration // all the scores
	// BatchEvery is how long new vulnerabilities wait, to ask for their scores
	// together (default 1 min).
	BatchEvery time.Duration
	Log        *slog.Logger

	mu         sync.Mutex
	kev        map[string]time.Time
	queue      map[string]bool // CVEs to ask the score of
	refreshing bool            // every CVE was queued, for the refresh of all the scores
}

func (e *Enricher) Run(ctx context.Context) {
	go e.epssLoop(ctx)
	for {
		wait := e.KEVEvery
		if err := e.refreshKEV(ctx); err != nil && ctx.Err() == nil {
			wait = min(wait, 10*time.Minute)
			e.Log.Warn("KEV refresh failed", "retry", wait.String(), "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// The KEV catalog has 1,828 entries in December 2026, and hardly ever loses
// one. A catalog that lost more than 5% since the last time (of minKEV, the
// first time) is taken for a broken feed: what it lists counts, what it lacks
// does not.
const (
	minKEV     = 1500
	minKEVKept = 95 // %
)

func (e *Enricher) refreshKEV(ctx context.Context) error {
	catalog, err := e.Client.KEV(ctx)
	if err != nil {
		return err
	}
	last, err := e.Store.State(ctx, store.StateKEVSize)
	if err != nil {
		return err
	}
	size, _ := strconv.Atoi(last)
	if size == 0 {
		size = minKEV
	}
	whole := len(catalog)*100 >= size*minKEVKept

	e.mu.Lock()
	if whole || e.kev == nil {
		e.kev = catalog
	} else {
		maps.Copy(e.kev, catalog)
	}
	e.mu.Unlock()

	newly, err := e.Store.MarkKEV(ctx, catalog)
	if err != nil {
		return err
	}
	var cleared []string
	if whole {
		if cleared, err = e.Store.ClearKEV(ctx, catalog); err != nil {
			return err
		}
		if err := e.Store.SetState(ctx, store.StateKEVSize, strconv.Itoa(len(catalog))); err != nil {
			return err
		}
	} else {
		e.Log.Warn("the KEV catalog shrank: removals ignored", "entries", len(catalog), "before", size)
	}
	if len(cleared) > 0 {
		e.Log.Info("no longer in the KEV catalog", "vulns", cleared)
	}
	if len(newly)+len(cleared) > 0 {
		e.Hub.Invalidate(model.AllEnvs)
	}

	loaded, err := e.Store.State(ctx, store.StateKEVLoaded)
	if err != nil {
		return err
	}
	if loaded == "" {
		// First load flags every known vuln at once: not news.
		return e.Store.SetStateTime(ctx, store.StateKEVLoaded, time.Now())
	}
	for _, id := range newly {
		announceKEV(ctx, e.Store, e.Emit, id)
	}
	return nil
}

// epssLoop asks for the scores in the queue: the new vulnerabilities every
// BatchEvery, all of them every EPSSEvery. After a failure it waits longer and
// longer, and starts again from the batch that failed.
func (e *Enricher) epssLoop(ctx context.Context) {
	failures := 0
	for {
		if err := e.queueAll(ctx); err != nil && ctx.Err() == nil {
			e.Log.Warn("EPSS refresh", "err", err)
		}
		wait := e.BatchEvery
		if wait <= 0 {
			wait = time.Minute
		}
		if err := e.flushEPSS(ctx); err != nil && ctx.Err() == nil {
			wait = backoff(wait, failures, err)
			failures++
			e.Log.Warn("EPSS scores not updated", "retry", wait.String(), "err", err)
		} else {
			failures = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// backoff doubles the wait at each failure in a row, up to an hour, or follows
// what the server asks for, up to a day.
func backoff(wait time.Duration, failures int, err error) time.Duration {
	wait = min(wait<<min(failures, 10), time.Hour)
	var se *enrich.StatusError
	if errors.As(err, &se) {
		wait = max(wait, min(se.RetryAfter, 24*time.Hour))
	}
	return wait
}

// queueAll queues every vulnerability when the scores are due for a refresh.
func (e *Enricher) queueAll(ctx context.Context) error {
	last, err := e.Store.StateTime(ctx, store.StateEPSSRefreshed)
	if err != nil || time.Since(last) < e.EPSSEvery || e.refreshing {
		return err
	}
	ids, err := e.Store.CVEIDs(ctx)
	if err != nil {
		return err
	}
	e.enqueue(ids)
	e.refreshing = true
	return nil
}

func (e *Enricher) enqueue(ids []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.queue == nil {
		e.queue = map[string]bool{}
	}
	for _, id := range ids {
		e.queue[id] = true
	}
}

// flushEPSS empties the queue, a batch at a time. The batch that fails and the
// next ones stay in it.
func (e *Enricher) flushEPSS(ctx context.Context) error {
	e.mu.Lock()
	ids := slices.Sorted(maps.Keys(e.queue))
	e.mu.Unlock()
	stored := 0
	defer func() {
		if stored > 0 {
			e.Hub.Invalidate(model.AllEnvs)
		}
	}()
	for batch := range slices.Chunk(ids, enrich.EPSSBatch) {
		scores, err := e.Client.EPSS(ctx, batch)
		if err != nil {
			return err
		}
		if err := e.Store.SetEPSS(ctx, scores); err != nil {
			return err
		}
		stored += len(scores)
		e.mu.Lock()
		for _, id := range batch {
			delete(e.queue, id)
		}
		e.mu.Unlock()
	}
	if !e.refreshing {
		return nil
	}
	e.refreshing = false
	return e.Store.SetStateTime(ctx, store.StateEPSSRefreshed, time.Now())
}

// Apply flags the vulns just discovered by a scan that are in the KEV catalog,
// and queues the ones that have no EPSS score.
func (e *Enricher) Apply(ctx context.Context, ids []string) {
	var cves []string
	kev := map[string]time.Time{}
	e.mu.Lock()
	for _, id := range ids {
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		cves = append(cves, id)
		if t, ok := e.kev[id]; ok {
			kev[id] = t
		}
	}
	e.mu.Unlock()
	if len(cves) == 0 {
		return
	}
	if _, err := e.Store.MarkKEV(ctx, kev); err != nil {
		e.Log.Warn("apply KEV", "err", err)
	}
	missing, err := e.Store.WithoutEPSS(ctx, cves)
	if err != nil {
		e.Log.Warn("apply EPSS", "err", err)
		return
	}
	e.enqueue(missing)
}

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/n0cl0ud/paindash/internal/inventory"
	"github.com/n0cl0ud/paindash/internal/live"
	"github.com/n0cl0ud/paindash/internal/model"
	"github.com/n0cl0ud/paindash/internal/scan"
	"github.com/n0cl0ud/paindash/internal/store"
)

// Worker scans new images and rematches every stored SBOM when the
// vulnerability DB is refreshed, so new CVEs show up without any redeploy.
type Worker struct {
	Scanner      scan.Scanner
	Rules        string // the matching rules in use: when they change, every image is rematched
	Store        *store.Store
	Hub          *live.Hub
	Emit         *Emitter
	Enricher     *Enricher // nil when enrichment is disabled (demo)
	Concurrency  int
	RematchEvery time.Duration
	PriorityEnv  string
	MaxAttempts  int
	// ProgressEvery: during the (silent) initial scan, how often each env gets
	// a progress event in its live feed.
	ProgressEvery time.Duration
	Log           *slog.Logger

	once    sync.Once
	wake    chan struct{}
	initial sync.Mutex

	claims   sync.Mutex
	scanning map[string]bool // digests claimed and not done with

	// The images scanned again because their SBOM lacked something.
	refreshing int // how many now
	refreshed  map[string]store.ScanChange

	// Why the scans wait, if they do.
	noDB      atomic.Bool // no vulnerability DB yet
	noScanner atomic.Bool // no scanner to ask
}

// OnHold tells whether the scans wait for the vulnerability DB or for a
// scanner that is away: nothing fails meanwhile, and nothing is scanned.
func (w *Worker) OnHold() bool { return w.noDB.Load() || w.noScanner.Load() }

// holdEvery is how long the scans wait before they ask again. A variable for
// the tests.
var holdEvery = 30 * time.Second

func (w *Worker) wakeCh() chan struct{} {
	w.once.Do(func() { w.wake = make(chan struct{}, 1) })
	return w.wake
}

// Wake makes idle scan loops look for pending images right away.
func (w *Worker) Wake() {
	select {
	case w.wakeCh() <- struct{}{}:
	default:
	}
}

func (w *Worker) Run(ctx context.Context) {
	w.requeueLost(ctx)
	// Other matching rules than the ones that produced the stored findings
	// (e.g. false positives fixed in this release): the first refresh rematches
	// every image.
	rules, err := w.Store.SetMatchRules(ctx, w.Rules)
	if err != nil {
		w.Log.Warn("matching rules", "err", err)
	}
	// Matching needs a vulnerability DB: on a fresh pod it must be downloaded
	// before any scan, otherwise every image would fail.
	for {
		err := w.refreshDB(ctx, rules)
		if err == nil {
			break
		}
		w.Log.Warn("vulnerability DB not ready, scans on hold", "err", err)
		w.noDB.Store(true)
		select {
		case <-ctx.Done():
			return
		case <-time.After(holdEvery):
		}
	}
	w.noDB.Store(false)
	w.retryFailed(ctx)
	var wg sync.WaitGroup
	for range max(w.Concurrency, 1) {
		wg.Add(1)
		go func() { defer wg.Done(); w.scanLoop(ctx) }()
	}
	wg.Add(4)
	go func() { defer wg.Done(); w.rematchLoop(ctx) }()
	go func() { defer wg.Done(); w.initialProgressLoop(ctx) }()
	go func() { defer wg.Done(); w.backfillProvenance(ctx) }()
	go func() { defer wg.Done(); w.packagesLoop(ctx) }()
	wg.Wait()
}

// backfillProvenance reads the labels of the images scanned before they were
// recorded, from their stored SBOM.
func (w *Worker) backfillProvenance(ctx context.Context) {
	digests, err := w.Store.ProvenanceMissing(ctx)
	if err != nil {
		w.Log.Warn("provenance backfill", "err", err)
		return
	}
	provs := map[string]store.Provenance{}
	for _, d := range digests {
		sbom, err := w.Store.SBOM(ctx, d)
		if err != nil {
			w.Log.Warn("provenance backfill: load sbom", "digest", d, "err", err)
			continue
		}
		src, rev := scan.Provenance(sbom)
		provs[d] = store.Provenance{Source: src, Revision: rev}
	}
	if len(provs) == 0 {
		return
	}
	if err := w.Store.SetProvenance(ctx, provs); err != nil {
		w.Log.Warn("provenance backfill", "err", err)
		return
	}
	w.Log.Info("provenance backfilled", "images", len(provs))
	w.Hub.Invalidate(model.AllEnvs)
}

// packagesLoop lists the packages of the images that were scanned before they
// were recorded, from their stored SBOM, then of the ones that a scan could not
// save.
func (w *Worker) packagesLoop(ctx context.Context) {
	for {
		w.backfillPackages(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func (w *Worker) backfillPackages(ctx context.Context) {
	digests, err := w.Store.PackagesMissing(ctx, scan.PackagesVersion)
	if err != nil {
		if ctx.Err() == nil {
			w.Log.Warn("packages backfill", "err", err)
		}
		return
	}
	done := 0
	for _, d := range digests {
		if ctx.Err() != nil {
			return
		}
		// A scan of that image lists them itself, from a newer SBOM.
		w.claims.Lock()
		mine := w.hold(d)
		w.claims.Unlock()
		if !mine {
			continue
		}
		sbom, err := w.Store.SBOM(ctx, d)
		if err == nil {
			err = w.savePackages(ctx, d, sbom)
		}
		w.unclaim(d)
		if err != nil {
			if ctx.Err() == nil {
				w.Log.Warn("packages backfill", "digest", d, "err", err)
			}
			continue
		}
		done++
	}
	if done > 0 {
		w.Log.Info("packages listed from the stored sboms", "images", done)
	}
}

func (w *Worker) savePackages(ctx context.Context, digest string, sbom []byte) error {
	pkgs, partial, err := scan.Packages(sbom)
	if err != nil {
		return err
	}
	if partial {
		w.Log.Warn("more packages than paindash lists: the search does not have them all", "digest", digest, "listed", len(pkgs))
	}
	return w.Store.SetPackages(ctx, digest, scan.PackagesVersion, pkgs, partial)
}

// claim takes the next image of the queue, if any.
func (w *Worker) claim(ctx context.Context) (digest, ref string, quiet, ok bool) {
	w.claims.Lock()
	defer w.claims.Unlock()
	digest, ref, quiet, ok, err := w.Store.ClaimImage(ctx, w.PriorityEnv)
	if err != nil {
		w.Log.Error("claim image", "err", err)
	}
	if ok {
		w.hold(digest)
	}
	return digest, ref, quiet, ok
}

// hold reserves an image: one scan or rematch at a time. Call it with claims
// locked.
func (w *Worker) hold(digest string) bool {
	if w.scanning[digest] {
		return false
	}
	if w.scanning == nil {
		w.scanning = map[string]bool{}
	}
	w.scanning[digest] = true
	return true
}

func (w *Worker) unclaim(digest string) {
	w.claims.Lock()
	defer w.claims.Unlock()
	delete(w.scanning, digest)
}

// requeueLost puts back in the queue the images marked as being scanned that
// no loop is scanning: left by a previous pod, or whose outcome could not be
// recorded (database unavailable).
func (w *Worker) requeueLost(ctx context.Context) {
	w.claims.Lock()
	defer w.claims.Unlock()
	n, err := w.Store.ResetScanning(ctx, slices.Collect(maps.Keys(w.scanning)), w.MaxAttempts, retryEvery)
	switch {
	case err != nil:
		w.Log.Warn("requeue lost scans", "err", err)
	case n > 0:
		w.Log.Info("lost scans back in the queue", "images", n)
	}
}

func (w *Worker) scanLoop(ctx context.Context) {
	for ctx.Err() == nil {
		digest, ref, quiet, ok := w.claim(ctx)
		if !ok {
			w.requeueLost(ctx)
			if w.refreshSBOM(ctx) {
				continue
			}
			select {
			case <-ctx.Done():
			case <-w.wakeCh():
			case <-time.After(30 * time.Second):
			}
			continue
		}
		w.scanImage(ctx, digest, ref, quiet)
		w.unclaim(digest)
	}
}

func (w *Worker) scanImage(ctx context.Context, digest, ref string, quiet bool) {
	_, err := w.scan(ctx, digest, ref)
	if w.away(err) {
		w.wait(ctx, digest, ref, err)
		return
	}
	if err != nil {
		w.Log.Warn("scan failed", "ref", ref, "err", err)
		w.failScan(ctx, digest, ref, err.Error(), quiet)
		return
	}
	if quiet {
		w.checkInitialDone(ctx)
		return
	}
	w.announceScan(ctx, digest)
}

// away tells whether err is the one of a scanner that could not be asked, and
// remembers it: the scans are on hold until it answers again.
func (w *Worker) away(err error) bool {
	away := errors.Is(err, scan.ErrUnavailable)
	w.noScanner.Store(away)
	return away
}

// wait puts back in the queue an image that nothing scanned, for want of a
// scanner to ask: that is no failure of the image, and the scans wait.
func (w *Worker) wait(ctx context.Context, digest, ref string, cause error) {
	if ctx.Err() != nil {
		return // shutting down: requeueLost picks it up on restart
	}
	w.Log.Warn("scanner not available, scans on hold", "ref", ref, "err", cause)
	if err := w.Store.Requeue(ctx, digest, holdEvery); err != nil {
		w.Log.Error("requeue", "ref", ref, "err", err)
	}
	w.Hub.Invalidate(model.AllEnvs)
	select {
	case <-ctx.Done():
	case <-time.After(holdEvery):
	}
}

// errNotSaved is what readers see: the cause stays in the log.
var errNotSaved = errors.New("the results could not be saved (see paindash's log)")

// scan makes the SBOM of an image, matches it and saves the results.
func (w *Worker) scan(ctx context.Context, digest, ref string) (ch store.ScanChange, err error) {
	start := time.Now()
	log := w.Log.With("ref", ref)
	sbom, err := w.Scanner.SBOM(ctx, ref)
	if err != nil {
		return ch, err
	}
	res, err := w.Scanner.Match(ctx, sbom)
	if err != nil {
		return ch, err
	}
	if res.DBBuilt.IsZero() { // not in grype's output: the DB in use
		res.DBBuilt, _ = w.Store.StateTime(ctx, store.StateVulnDBBuilt)
	}
	src, rev := scan.Provenance(sbom)
	if err := w.Store.SetProvenance(ctx, map[string]store.Provenance{digest: {Source: src, Revision: rev}}); err != nil {
		log.Warn("save provenance", "err", err)
	}
	if ch, err = w.Store.SaveMatches(ctx, digest, sbom, res); err != nil {
		log.Error("save scan", "err", err)
		return ch, errNotSaved
	}
	if err := w.Store.SetSBOMVersion(ctx, digest, scan.SBOMVersion); err != nil {
		log.Warn("save sbom version", "err", err)
	}
	if err := w.savePackages(ctx, digest, sbom); err != nil {
		log.Warn("save packages: tried again within an hour", "err", err)
	}
	if w.Enricher != nil {
		w.Enricher.Apply(ctx, vulnIDs(res.Matches))
	}
	log.Info("image scanned", "matches", len(res.Matches), "took", time.Since(start).Round(time.Millisecond).String())
	w.Hub.Invalidate(model.AllEnvs)
	return ch, nil
}

// refreshSBOM scans again an image whose stored SBOM lacks something the
// matching uses (scan.SBOMVersion), when none is waiting for its first scan.
// It is quiet: the image stays scanned meanwhile, with what it has if the scan
// fails, and one event tells what changed when the last one is done. It
// returns false when there is nothing left to do for now.
func (w *Worker) refreshSBOM(ctx context.Context) bool {
	w.claims.Lock()
	digest, ref, ok, err := w.Store.OutdatedSBOM(ctx, scan.SBOMVersion, w.PriorityEnv, slices.Collect(maps.Keys(w.scanning)))
	if err != nil && ctx.Err() == nil {
		w.Log.Warn("outdated sboms", "err", err)
	}
	if !ok {
		var done map[string]store.ScanChange
		if w.refreshing == 0 {
			done, w.refreshed = w.refreshed, nil
		}
		w.claims.Unlock()
		if len(done) > 0 {
			w.announceRefresh(ctx, done)
		}
		return false
	}
	w.hold(digest)
	w.refreshing++
	w.claims.Unlock()

	// Before the scan: should it kill the pod, the next one starts with another.
	if err := w.Store.DelaySBOM(ctx, digest, retryEvery); err != nil {
		w.Log.Warn("delay sbom", "err", err)
	}
	ch, again, err := w.refresh(ctx, digest, ref)
	if err != nil && ctx.Err() == nil {
		w.Log.Warn("scan again: kept the previous results", "ref", ref, "err", err)
	}
	away := again && w.away(err)
	if away { // not in six hours: once the scanner is back
		if err := w.Store.DelaySBOM(ctx, digest, holdEvery); err != nil {
			w.Log.Warn("delay sbom", "err", err)
		}
	}

	w.claims.Lock()
	defer w.claims.Unlock()
	delete(w.scanning, digest)
	w.refreshing--
	if again && err == nil {
		if w.refreshed == nil {
			w.refreshed = map[string]store.ScanChange{}
		}
		w.refreshed[digest] = ch
	}
	return !away // no scanner to ask: the others wait too
}

// refresh scans an image again if its SBOM is one that lacks something.
func (w *Worker) refresh(ctx context.Context, digest, ref string) (ch store.ScanChange, again bool, err error) {
	sbom, err := w.Store.SBOM(ctx, digest)
	if err != nil {
		return ch, false, err
	}
	if !scan.Outdated(sbom) {
		return ch, false, w.Store.SetSBOMVersion(ctx, digest, scan.SBOMVersion)
	}
	ch, err = w.scan(ctx, digest, ref)
	return ch, true, err
}

func (w *Worker) announceRefresh(ctx context.Context, changes map[string]store.ScanChange) {
	const title = "Go binaries scanned again for the functions they link"
	if err := w.announceChanges(ctx, changes, title, title); err != nil {
		w.Log.Warn("announce the images scanned again", "err", err)
	}
	w.Emit.Emit(ctx, model.LiveEvent{Env: model.AllEnvs, Type: model.EventScanCompleted,
		Title: fmt.Sprintf("%s: %s", title, plural(len(changes), "image", "images"))})
	w.Log.Info("outdated sboms done", "images", len(changes))
}

// failScan records a failed attempt: the image goes back in the queue, or is
// given up on after MaxAttempts.
func (w *Worker) failScan(ctx context.Context, digest, ref, msg string, quiet bool) {
	if ctx.Err() != nil {
		return // shutting down: requeueLost picks it up on restart
	}
	final, err := w.Store.FailScan(ctx, digest, msg, w.MaxAttempts)
	if err != nil {
		w.Log.Error("record scan failure", "ref", ref, "err", err)
	}
	if final && !quiet {
		w.announceFailure(ctx, digest, ref)
	}
	w.Hub.Invalidate(model.AllEnvs)
}

func (w *Worker) announceScan(ctx context.Context, digest string) {
	containers, err := w.Store.ContainersForDigest(ctx, digest)
	if err != nil {
		return
	}
	vulns, err := w.Store.ImageVulns(ctx, digest)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, c := range containers {
		if seen[c.Env+c.WorkloadRef.Key()] {
			continue
		}
		seen[c.Env+c.WorkloadRef.Key()] = true
		ref, image := c.WorkloadRef, c.Image
		ev := model.LiveEvent{Env: c.Env, Cluster: c.Cluster, Type: model.EventScanCompleted, Workload: &ref, Image: &image}
		name := fmt.Sprintf("%s/%s (%s)", c.Namespace, c.Name, inventory.Tag(c.Image))
		oldDigest, _, hadPrevious, _ := w.Store.PreviousImage(ctx, c)
		add, rem, compared := []model.VulnRef(nil), []model.VulnRef(nil), false
		if hadPrevious {
			add, rem, compared, _ = w.Store.CompareImages(ctx, oldDigest, digest)
		}
		if compared {
			ev.Title = fmt.Sprintf("%s scanned: +%d / −%d vulnerabilities vs previous version", name, len(add), len(rem))
			ev.Severity = maxSeverity(add)
			ev.Delta = &model.Delta{Added: len(add), Removed: len(rem), KEV: countKEV(add)}
		} else {
			ev.Title = fmt.Sprintf("%s scanned: %s", name, severityPhrase(vulns))
			ev.Severity = maxSeverity(vulns)
			ev.Delta = &model.Delta{Added: len(vulns), KEV: countKEV(vulns)}
		}
		w.Emit.Emit(ctx, ev)
	}
}

func (w *Worker) announceFailure(ctx context.Context, digest, ref string) {
	containers, err := w.Store.ContainersForDigest(ctx, digest)
	if err != nil {
		return
	}
	for env, cs := range byEnv(containers) {
		image := cs[0].Image
		w.Emit.Emit(ctx, model.LiveEvent{
			Env: env, Cluster: cs[0].Cluster, Type: model.EventScanFailed, Image: &image,
			Workload: workloadIfSingle(workloads(cs)),
			Title:    fmt.Sprintf("Scan of %s failed after %d attempts", inventory.Tag(ref), w.MaxAttempts),
		})
	}
}

// checkInitialDone announces once that the images of the initial inventory
// are all scanned.
func (w *Worker) checkInitialDone(ctx context.Context) {
	w.initial.Lock()
	defer w.initial.Unlock()
	if done, _ := w.Store.State(ctx, store.StateInitialScan); done != "" {
		return
	}
	if n, err := w.Store.PendingQuiet(ctx); err != nil || n > 0 {
		return
	}
	if err := w.Store.SetStateTime(ctx, store.StateInitialScan, time.Now()); err != nil {
		return
	}
	w.Emit.Emit(ctx, model.LiveEvent{Env: model.AllEnvs, Type: model.EventScanCompleted, Title: "Initial scan complete: every running image is scanned"})
}

// retryEvery spaces the retries of failed scans, whatever the DB check
// cadence: an image that keeps failing would otherwise be announced each check.
const retryEvery = 6 * time.Hour

func (w *Worker) rematchLoop(ctx context.Context) {
	retried := time.Now() // Run retried at startup
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(w.checkEvery()):
		}
		if err := w.refreshDB(ctx, false); err != nil && ctx.Err() == nil {
			w.Log.Warn("vulnerability DB refresh failed", "err", err)
		}
		if time.Since(retried) >= retryEvery {
			w.retryFailed(ctx)
			retried = time.Now()
		}
	}
}

// checkEvery is how long the rematch loop waits before its next check: less
// when the last one found no scanner to ask, as it is still to do.
func (w *Worker) checkEvery() time.Duration {
	if w.noScanner.Load() {
		return min(w.RematchEvery, holdEvery)
	}
	return w.RematchEvery
}

// retryFailed gives failed images another chance (at startup and every
// retryEvery), so that fixed causes heal on their own.
func (w *Worker) retryFailed(ctx context.Context) {
	n, err := w.Store.RetryFailed(ctx)
	switch {
	case err != nil:
		w.Log.Warn("retry failed images", "err", err)
	case n > 0:
		w.Log.Info("retrying failed images", "images", n)
		w.Wake()
	}
}

// refreshDB checks for a new vulnerability DB, then rematches the images last
// matched against another one: every image after an update, or with other
// matching rules (rules), and at any check the ones whose rematch failed or
// that came back after a while.
func (w *Worker) refreshDB(ctx context.Context, rules bool) error {
	built, err := w.Scanner.UpdateDB(ctx)
	if err != nil {
		// An update that fails for another reason does not tell that scans work:
		// a scanner without a DB refuses them, and tries to update it all the same.
		if errors.Is(err, scan.ErrUnavailable) {
			w.noScanner.Store(true)
		}
		return err
	}
	w.noScanner.Store(false)
	if err := w.Store.SetStateTime(ctx, store.StateVulnDBChecked, time.Now()); err != nil {
		return err
	}
	last, err := w.Store.StateTime(ctx, store.StateVulnDBBuilt)
	if err != nil || built.IsZero() {
		return err
	}
	if !built.Equal(last) {
		if err := w.Store.SetStateTime(ctx, store.StateVulnDBBuilt, built); err != nil {
			return err
		}
		w.Hub.Invalidate(model.AllEnvs)
	}
	return w.rematch(ctx, built, rules, !built.Equal(last))
}

// rematch matches the stored SBOMs of the candidates again, and announces what
// changed. rules: because the matching rules did; updated: because the DB did.
func (w *Worker) rematch(ctx context.Context, built time.Time, rules, updated bool) error {
	start := time.Now()
	digests, err := w.Store.RematchCandidates(ctx, built)
	if err != nil || len(digests) == 0 {
		return err
	}
	var mu sync.Mutex
	changes := map[string]store.ScanChange{}
	sem := make(chan struct{}, max(w.Concurrency, 1))
	var wg sync.WaitGroup
	var away atomic.Bool // no scanner to ask: the images left are for the next check
	for _, d := range digests {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			if away.Load() {
				return
			}
			w.claims.Lock()
			ok := w.hold(d)
			w.claims.Unlock()
			if !ok {
				return // being scanned again: the next check takes it if it was matched too early
			}
			defer w.unclaim(d)
			sbom, err := w.Store.SBOM(ctx, d)
			if err != nil {
				w.Log.Warn("rematch: load sbom", "digest", d, "err", err)
				return
			}
			res, err := w.Scanner.Match(ctx, sbom)
			if err != nil {
				w.Log.Warn("rematch", "digest", d, "err", err)
				if w.away(err) {
					away.Store(true)
				}
				return
			}
			res.DBBuilt = built
			ch, err := w.Store.SaveMatches(ctx, d, nil, res)
			if err != nil {
				w.Log.Warn("rematch: save", "digest", d, "err", err)
				return
			}
			mu.Lock()
			changes[d] = ch
			mu.Unlock()
		}()
	}
	wg.Wait()

	err = w.announceChanges(ctx, changes,
		cond(rules, "Matching rules updated", "New CVEs published"),
		cond(rules, "Matching rules updated (false positives removed)", "CVE DB updated"))
	if err != nil {
		return err
	}
	switch {
	case rules:
		w.Emit.Emit(ctx, model.LiveEvent{
			Env: model.AllEnvs, Type: model.EventScanCompleted,
			Title: fmt.Sprintf("Matching rules updated: %s rematched", plural(len(changes), "image", "images")),
		})
	case updated:
		w.Emit.Emit(ctx, model.LiveEvent{
			Env: model.AllEnvs, Type: model.EventDBUpdated,
			Title: fmt.Sprintf("Vulnerability DB updated (built %s UTC), %s rematched", built.UTC().Format("Jan 2 15:04"), plural(len(changes), "image", "images")),
		})
	}
	w.Log.Info("rematch done", "images", len(changes), "failed", len(digests)-len(changes), "took", time.Since(start).Round(time.Second).String())
	return nil
}

// announceChanges tells, for each env, what matching its images again changed:
// the vulnerabilities that appeared (after the title added), else the ones
// that are gone (after removed).
func (w *Worker) announceChanges(ctx context.Context, changes map[string]store.ScanChange, addedTitle, removedTitle string) error {
	var newIDs, notLinked []string
	newKEV := map[string]bool{}
	for _, ch := range changes {
		for _, v := range ch.Added {
			newIDs = append(newIDs, v.ID)
		}
		for _, id := range ch.NewKEV {
			newKEV[id] = true
		}
		notLinked = append(notLinked, ch.NotLinked...)
	}
	if w.Enricher != nil {
		// The ones that no image links too: listed on request with what is known of them.
		w.Enricher.Apply(ctx, slices.Concat(newIDs, notLinked))
	}
	refs, _ := w.Store.VulnRefs(ctx, newIDs) // KEV flags after enrichment

	containers, err := w.Store.Containers(ctx)
	if err != nil {
		return err
	}
	for env, cs := range byEnv(containers) {
		added, removed := map[string]model.VulnRef{}, map[string]model.VulnRef{}
		touched := map[string]bool{}
		for _, c := range cs {
			ch := changes[c.Digest]
			for _, v := range ch.Added {
				v.KEV = v.KEV || refs[v.ID].KEV
				if o, ok := added[v.ID]; !ok || v.Severity.Rank() > o.Severity.Rank() {
					added[v.ID] = v
				}
				touched[c.WorkloadRef.Key()] = true
			}
			for _, v := range ch.Removed {
				removed[v.ID] = v
			}
		}
		if len(removed) > 0 { // gone from an image, maybe not from the env
			var digests []string
			for _, c := range cs {
				digests = append(digests, c.Digest)
			}
			left, err := w.Store.FoundIn(ctx, digests, slices.Collect(maps.Keys(removed)))
			if err != nil {
				return err
			}
			for _, id := range left {
				delete(removed, id)
			}
		}
		addList := make([]model.VulnRef, 0, len(added))
		for _, v := range added {
			addList = append(addList, v)
		}
		switch {
		case len(added) > 0:
			w.Emit.Emit(ctx, model.LiveEvent{
				Env: env, Cluster: cs[0].Cluster, Type: model.EventVulnsNew,
				Title: fmt.Sprintf("%s: %s on %s (%s)", addedTitle,
					plural(len(added), "vulnerability", "vulnerabilities"), plural(len(touched), "workload", "workloads"), severityPhrase(addList)),
				Severity: maxSeverity(addList),
				Delta:    &model.Delta{Added: len(added), Removed: len(removed), KEV: countKEV(addList)},
			})
		case len(removed) > 0:
			w.Emit.Emit(ctx, model.LiveEvent{
				Env: env, Cluster: cs[0].Cluster, Type: model.EventVulnsFixed,
				Title: fmt.Sprintf("%s: %s no longer apply", removedTitle, plural(len(removed), "vulnerability", "vulnerabilities")),
				Delta: &model.Delta{Removed: len(removed)},
			})
		}
	}
	for id := range newKEV {
		announceKEV(ctx, w.Store, w.Emit, id)
	}
	return nil
}

func vulnIDs(matches []model.Match) []string {
	seen := map[string]bool{}
	var ids []string
	for _, m := range matches {
		if !seen[m.Vuln.ID] {
			seen[m.Vuln.ID] = true
			ids = append(ids, m.Vuln.ID)
		}
	}
	return ids
}

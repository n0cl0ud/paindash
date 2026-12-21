package access

import (
	"sync"

	"github.com/n0cl0ud/paindash/internal/model"
)

// Root holds everything that runs. What somebody reads of it comes from For:
// the containers that their access reaches, and what goes with them. The views
// never see the rest, whichever of them is asked.
type Root struct {
	all *model.Dataset

	mu    sync.Mutex
	parts map[partKey]*part
	uses  int64
	held  int // containers of the parts kept
}

type partKey struct {
	access string
	level  Level
}

type part struct {
	ds   *model.Dataset
	used int64
}

// NewRoot wraps a dataset loaded from the store.
func NewRoot(ds *model.Dataset) *Root {
	return &Root{all: ds, parts: map[partKey]*part{}}
}

// Unrestricted is the complete dataset, for what is no reader: the metrics,
// the history that is recorded for everybody, and the like. Its callers are
// listed in a test.
func (r *Root) Unrestricted() *model.Dataset { return r.all }

// maxHeld bounds the parts kept, in times the containers of the whole: teams
// that share an instance make about one of it together, and each of them is
// computed again when it was dropped.
const maxHeld = 8

// maxParts bounds their number: a part without a container, for a scope that
// reaches nothing, still holds the exceptions for all workloads.
const maxParts = 256

// For is the dataset of an access: the containers on which it has that level
// at least, their findings, the status of their images, and the exceptions
// that can concern them. The whole itself when nothing is left out.
func (r *Root) For(a Access, level Level) *model.Dataset {
	if a.Everything(level) {
		return r.all
	}
	k := partKey{a.Key(), level}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.uses++
	if p, ok := r.parts[k]; ok {
		p.used = r.uses
		return p.ds
	}
	ds := r.restrict(a, level)
	// What an access reads is often all that it counts: one part for both. The
	// part of a level is within the one of the level below: as many containers
	// and exceptions are the same ones.
	for other := Summary; other <= Editor; other++ {
		if p, ok := r.parts[partKey{a.Key(), other}]; ok && len(p.ds.Containers) == len(ds.Containers) && len(p.ds.Exceptions) == len(ds.Exceptions) {
			ds = p.ds
			break
		}
	}
	r.parts[k] = &part{ds: ds, used: r.uses}
	r.held += len(ds.Containers)
	for (r.held > maxHeld*max(len(r.all.Containers), 1) || len(r.parts) > maxParts) && len(r.parts) > 1 {
		var oldest partKey
		for key, p := range r.parts {
			if o, ok := r.parts[oldest]; !ok || p.used < o.used {
				oldest = key
			}
		}
		r.held -= len(r.parts[oldest].ds.Containers)
		delete(r.parts, oldest)
	}
	return ds
}

func (r *Root) restrict(a Access, level Level) *model.Dataset {
	all := r.all
	ds := &model.Dataset{
		Findings:    map[string][]model.FindingRow{},
		NotLinked:   map[string][]model.FindingRow{},
		Vulns:       all.Vulns, // what a vulnerability is, is public: which ones run is not, and nothing lists them
		ImageStatus: map[string]string{},
		ImageErrors: map[string]model.ImageError{},
		State:       all.State,
	}
	for i := range all.Containers {
		c := &all.Containers[i]
		if a.Of(c) < level {
			continue
		}
		ds.Containers = append(ds.Containers, *c)
		if _, seen := ds.ImageStatus[c.Digest]; seen {
			continue
		}
		ds.ImageStatus[c.Digest] = all.ImageStatus[c.Digest]
		if rows, ok := all.Findings[c.Digest]; ok {
			ds.Findings[c.Digest] = rows
		}
		if rows, ok := all.NotLinked[c.Digest]; ok {
			ds.NotLinked[c.Digest] = rows
		}
		if e, ok := all.ImageErrors[c.Digest]; ok {
			ds.ImageErrors[c.Digest] = e
		}
	}
	for _, e := range all.Exceptions {
		if a.concerns(e, level) {
			ds.Exceptions = append(ds.Exceptions, e)
		}
	}
	return ds
}

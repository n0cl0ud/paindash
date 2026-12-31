package limit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEach(t *testing.T) {
	e := NewEach[string](2)
	one, ok1 := e.Try("a")
	two, ok2 := e.Try("a")
	if _, ok := e.Try("a"); !ok1 || !ok2 || ok {
		t.Fatalf("places of a: %t %t, a third one: %t", ok1, ok2, ok)
	}
	other, ok := e.Try("b")
	if !ok {
		t.Error("b waits for a")
	}
	other()
	one()
	one() // gives nothing else back
	three, ok := e.Try("a")
	if _, more := e.Try("a"); !ok || more {
		t.Errorf("after one is back: %t, and another one: %t", ok, more)
	}

	// One that waits has the next place, or gives up.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, ok := e.Take(ctx, "a"); ok {
		t.Error("a place that nobody gave back")
	}
	got := make(chan func())
	go func() {
		release, _ := e.Take(context.Background(), "a")
		got <- release
	}()
	two()
	select {
	case release := <-got:
		release()
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for a place that is free")
	}
	three()
	if len(e.keys) != 0 {
		t.Errorf("%d keys kept for nobody", len(e.keys))
	}
}

func TestEachAtOnce(t *testing.T) {
	e := NewEach[int](3)
	var held [2]atomic.Int32
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			k := i % 2
			release, ok := e.Take(context.Background(), k)
			if n := held[k].Add(1); !ok || n > 3 {
				t.Errorf("%d places at once", n)
			}
			time.Sleep(time.Millisecond)
			held[k].Add(-1)
			release()
		})
	}
	wg.Wait()
	if len(e.keys) != 0 {
		t.Errorf("%d keys kept for nobody", len(e.keys))
	}
}

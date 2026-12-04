package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
)

// hold starts a write that keeps the connection until release is closed,
// and returns once it has the connection.
func hold(t *testing.T, s *Store, release <-chan struct{}) {
	t.Helper()
	held := make(chan struct{})
	go func() {
		err := s.Write(t.Context(), func(*sql.Tx) error {
			close(held)
			<-release
			return nil
		})
		if err != nil {
			t.Error(err)
		}
	}()
	<-held
}

// Callers waiting for the connection get it in arrival order, reads and
// writes alike. database/sql alone hands a freed connection to a random
// waiter, which gave some /token requests many times the median wait under
// load (PRD §9: p95 /token < 50 ms on 2 vCPU).
func TestTurnFirstComeFirstServed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openTest(t, filepath.Join(t.TempDir(), "iam.db"), twoMigrations)
		release := make(chan struct{})
		hold(t, s, release)

		const waiters = 8 // 8! orders: a random hand-off is never in order by luck
		var mu sync.Mutex
		var order []int
		var wg sync.WaitGroup
		for i := range waiters {
			wg.Go(func() {
				fn := func(*sql.Tx) error {
					mu.Lock()
					order = append(order, i)
					mu.Unlock()
					return nil
				}
				var err error
				if i%2 == 0 {
					err = s.Write(t.Context(), fn)
				} else {
					err = s.Read(t.Context(), fn)
				}
				if err != nil {
					t.Error(err)
				}
			})
			synctest.Wait() // waiter i is queued before waiter i+1 arrives
		}
		close(release)
		wg.Wait()
		want := []int{0, 1, 2, 3, 4, 5, 6, 7}
		if !slices.Equal(order, want) {
			t.Errorf("connection handed out in order %v, want %v", order, want)
		}
	})
}

// A caller whose ctx ends while it waits for the connection returns the
// ctx error without running fn, and doesn't keep a place in the queue: the
// connection is free for the next caller once the holder is done.
func TestTurnWaitCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openTest(t, filepath.Join(t.TempDir(), "iam.db"), twoMigrations)
		release := make(chan struct{})
		hold(t, s, release)

		for _, tc := range []struct {
			name string
			call func(context.Context, func(*sql.Tx) error) error
		}{
			{"Write", s.Write},
			{"Read", s.Read},
		} {
			ctx, cancel := context.WithCancel(t.Context())
			ran := false
			errc := make(chan error, 1)
			go func() {
				errc <- tc.call(ctx, func(*sql.Tx) error { ran = true; return nil })
			}()
			synctest.Wait() // queued behind the holder
			cancel()
			if err := <-errc; !errors.Is(err, context.Canceled) {
				t.Errorf("%s: err = %v, want context.Canceled", tc.name, err)
			}
			if ran {
				t.Errorf("%s: fn ran without the connection", tc.name)
			}
		}

		close(release)
		if err := s.Write(t.Context(), func(*sql.Tx) error { return nil }); err != nil {
			t.Errorf("write after cancelled waiters: %v", err)
		}
		if err := s.Backup(t.Context(), filepath.Join(t.TempDir(), "copy.db")); err != nil {
			t.Errorf("backup after cancelled waiters: %v", err)
		}
	})
}

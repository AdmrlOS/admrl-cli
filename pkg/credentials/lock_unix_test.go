//go:build unix

package credentials

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestLockExcludesAndReleases(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "credentials.json")}
	unlock, err := s.Lock(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	got := make(chan func(), 1)
	go func() {
		u, err := s.Lock(context.Background(), func() { close(waited) })
		if err != nil {
			t.Error(err)
			return
		}
		got <- u
	}()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("second locker did not report waiting")
	}
	select {
	case <-got:
		t.Fatal("lock was not exclusive")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case u := <-got:
		u()
	case <-time.After(5 * time.Second):
		t.Fatal("lock not handed over")
	}
}

func TestLockHonoursContext(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "credentials.json")}
	unlock, _ := s.Lock(context.Background(), nil)
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := s.Lock(ctx, nil); err == nil {
		t.Fatal("expected context error")
	}
}

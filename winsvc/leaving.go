// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"sync"
	"time"
)

// leaving counts what the support service started in our folder, workers and notices, until each is really gone:
// "it was told to end" is not enough, because the support tool deletes that folder when the service has ended.
type leaving struct {
	mu   sync.Mutex
	n    int
	none chan struct{} // closed when n is 0 again
}

// one more. The returned function, called once: it is gone.
func (l *leaving) one() (gone func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n++; l.n == 1 {
		l.none = make(chan struct{})
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.n--; l.n == 0 {
			close(l.none)
		}
	}
}

// wait until nothing is left, never longer than most. false: something is.
func (l *leaving) wait(most time.Duration) bool {
	l.mu.Lock()
	n, none := l.n, l.none
	l.mu.Unlock()
	if n == 0 {
		return true
	}
	t := time.NewTimer(most)
	defer t.Stop()
	select {
	case <-none:
		return true
	case <-t.C:
		return false
	}
}

// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"fmt"
)

// ErrDesktopChanged: the input desktop is no longer the one the applier
// approved, so the call sent nothing more (a lock or a UAC prompt
// coming up mid-call must never receive the rest of a keystroke or a "Type
// text" burst).
var ErrDesktopChanged = errors.New("input: the input desktop changed; the rest was not sent")

// InsertError: Windows inserted N of the M events of one call and the rest
// was not inserted either. Changed: because the input desktop changed.
// Nothing was ever sent twice.
type InsertError struct {
	N, M    int
	Changed bool
}

func (e *InsertError) Error() string {
	if e.Changed {
		return fmt.Sprintf("input: %d of %d events inserted, then the input desktop changed", e.N, e.M)
	}
	return fmt.Sprintf("input: partial insert, %d of %d events", e.N, e.M)
}

func (e *InsertError) Unwrap() error {
	if e.Changed {
		return ErrDesktopChanged
	}
	return nil
}

// Deliver is the injector's one way to send a call's events (package inject's
// insert call on Windows, a fake in the tests). send inserts what it can and
// says how many.
// A short insert is followed by a look at the input desktop (current, which
// READS the name and never attaches):
//
//   - another desktop than approved: stop at once, InsertError{Changed}.
//   - still approved: reattach and send ONLY what was not inserted, once.
//     Still short: InsertError with the total inserted.
//
// So no event reaches a desktop the applier did not approve, and no event is
// inserted twice.
func Deliver[T any](in []T, approved string, send func([]T) int, current func() string, reattach func() error) error {
	m := len(in)
	if m == 0 {
		return nil
	}
	done := 0
	for try := 0; try < 2; try++ {
		n := send(in[done:])
		if n < 0 || n > m-done {
			n = 0
		}
		done += n
		if done == m {
			return nil
		}
		if current() != approved {
			return &InsertError{N: done, M: m, Changed: true}
		}
		if try == 1 || reattach() != nil {
			break
		}
		if current() != approved { // reattach must not have moved it
			return &InsertError{N: done, M: m, Changed: true}
		}
	}
	return &InsertError{N: done, M: m}
}

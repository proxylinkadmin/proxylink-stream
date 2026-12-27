// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import "time"

const (
	reopenTries = 8
	reopenSleep = 50 * time.Millisecond
)

// reopen tries to open a broken path again, reopenTries times at most, and not once more after ending says
// so: a session whose console went away has no display any more, and every try there takes Windows a while.
func reopen(ending func() bool, try func() error) (err error) {
	for i := 0; i < reopenTries; i++ {
		if ending() {
			return ErrEnding
		}
		if err = try(); err == nil {
			return nil
		}
		time.Sleep(reopenSleep)
	}
	return err
}

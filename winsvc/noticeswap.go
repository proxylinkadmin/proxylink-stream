// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import "errors"

// noticeShown: so long a new notice may take until it stands on the screen, in ms. The worker waits AnswerWait (8 s)
// for the service. Measured: a process that finds no room for its names ends after 290 to 780 ms.
const noticeShown = 3000

// stood: what the wait for a new notice gave: 0, its event (its window stands; a bare event, nothing a user's process
// wrote is read here); 1, its process ended before that; anything else: neither came in time.
func stood(first uint32) error {
	switch first {
	case 0:
		return nil
	case 1:
		return errors.New("the new notice ended before it was shown: it did not start, or not every name fits this screen")
	}
	return errors.New("the new notice was not shown in time")
}

// swapNotice puts a new notice in the place of the one that stands: the new one is started, it has to stay,
// then it is the current one, and only then the old one goes. When it does not start or does not stay, the old
// one is left as it is.
func swapNotice(start func() (stays func() error, drop, stand func(), err error), endOld func()) error {
	stays, drop, stand, err := start()
	if err != nil {
		return err
	}
	if err := stays(); err != nil {
		drop()
		return err
	}
	stand()
	endOld()
	return nil
}

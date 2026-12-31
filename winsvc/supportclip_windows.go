// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winsvc

import (
	"errors"
	"io"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// The clipboard helper of a Remote Support session: the managed PC's (platform.StartHelper), started and ended
// as the files processes are (SupportFiles): never elevated, always the person who was signed in when the
// service started, in the Windows session this worker shows, and known until it is really gone, because it runs from the folder the tool deletes.

// Clipboard: this session may have the clipboard. Called once, before the first worker starts. An error:
// Windows did not say who is signed in, and then no helper ever starts.
func (h *SupportHost) Clipboard(sid uint32) error {
	h.clip = h.persons(sid, "clipboard")
	_, err := h.clip.Person()
	return err
}

func (p *supportPlatform) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	if p.h.clip == nil {
		return nil, nil, nil, errors.New("this support session has no clipboard")
	}
	out, in, end, err := p.h.clip.start(p.sid, (*platform).StartHelper, nil)
	if errors.Is(err, xfer.ErrNoUser) || errors.Is(err, xfer.ErrOtherUser) { // somebody else is nobody of ours
		err = svcpipe.ErrNoUser
	}
	return out, in, end, err
}

// endClip ends a helper that runs, and does not wait.
func (h *SupportHost) endClip() {
	if h.clip != nil {
		h.clip.end()
	}
}

// clipGone ends the helper for good. What it gives says, within most, whether the helper is gone.
func (h *SupportHost) clipGone(most time.Duration) <-chan bool {
	gone := make(chan bool, 1)
	if h.clip == nil {
		gone <- true
		return gone
	}
	go func() {
		ok := h.clip.Close(most)
		if !ok {
			h.Logf("support: the clipboard helper was still there after %s", most)
		}
		gone <- ok
	}()
	return gone
}

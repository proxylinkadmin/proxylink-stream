// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"errors"
	"fmt"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// Whether a session end deletes an upload's part is a TYPED cause,
// never the text of an error.
func TestRevokeCauseIsTyped(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("renew refused: grant: expired"), false}, // text alone is nothing
		{errors.New(grant.RightsChangedWord + ": x"), false},
		{errors.New("stopped by the server: rights_changed"), false},
		{asRevoke(fmt.Errorf("renew refused: %w", errors.New("x"))), true},
		{fmt.Errorf("wrapped: %w", asRevoke(errors.New("stopped by the server: terminated"))), true},
		{fmt.Errorf("x: %w", grant.ErrRightsChanged), true},
	} {
		if got := revokeCause(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
	// the server's Stop: the revoke byte decides, and text never starts with it
	for _, c := range []struct {
		rev bool
		why string
	}{{true, "terminated"}, {false, "terminated"}, {false, ""}, {true, ""}} {
		r, w := pcctl.ParseStop(pcctl.StopPayload(c.rev, c.why))
		if r != c.rev || w != c.why {
			t.Errorf("stop %v %q came back %v %q", c.rev, c.why, r, w)
		}
	}
}

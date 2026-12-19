// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The view-only build is VIEW ONLY: the binary must hold no code that injects
// input, reads the clipboard, installs a hook or raises Ctrl+Alt+Del. This
// test reads every Go file of the Windows half and fails on the name of any
// such API. It is a tripwire for a mistake, not a proof about the binary.
func TestNoInputClipboardHookOrSASCode(t *testing.T) {
	// Split so that this file does not trip over itself.
	forbidden := []string{
		"Send" + "Input", "keybd" + "_event", "mouse" + "_event", "SetWindows" + "Hook", "Open" + "Clipboard",
		"GetClipboard" + "Data", "SetClipboard" + "Data", "Send" + "SAS", "SetCursor" + "Pos", "Post" + "Message",
		"Send" + "Message", "Block" + "Input", "RegisterRawInput" + "Devices", "GetAsyncKey" + "State", "sas" + ".dll",
	}
	n := 0
	for _, dir := range []string{".", "../mfh264", "../media", "../tools/vtblcheck", "../tools/vtblcheck/winabi"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			n++
			for _, w := range forbidden {
				if strings.Contains(string(b), w) {
					t.Errorf("%s names %q: the view-only build is view only", f, w)
				}
			}
		}
	}
	if n < 10 {
		t.Fatalf("only %d files were read: the scan is looking in the wrong place", n)
	}
}

func TestOpenRefusesUnknownPath(t *testing.T) {
	if _, err := Open("magnifier"); err == nil {
		t.Fatal("an unknown path was accepted")
	}
}

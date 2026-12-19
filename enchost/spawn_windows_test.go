// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package enchost

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Run on Windows only (it cannot run where it was written):
//   - a worker (a re-executed test binary) starts the encoder host through
//     HostSpawn; the host never reads its input again (stuck, as in a
//     driver's teardown); the WORKER is killed; the host must be gone
//     within 1 s.
//   - the host reports its own token (the token line): integrity
//     low, no privilege but SeChangeNotify; the DEFAULT ("") is low:
//     no deny-only SID, no restricting SID; low-deny and low-deny-desk have
//     SYSTEM and Administrators deny-only; low-wr is write-restricted to
//     RESTRICTED (S-1-5-12).
//   - at low-deny-desk and low-desk the host reaches main (it prints at
//     all) and its thread is on a desktop named plenc-<32 hex>, not Default;
//     every other level is on its worker's desktop. low-desk has A's token.
//   - the host cannot start a process: the job's own refusal,
//     ERROR_NOT_ENOUGH_QUOTA (0x718), not any other failure.
const winRoleEnv = "ENCHOST_TEST_WIN_ROLE"

func winRoles() {
	switch os.Getenv(winRoleEnv) {
	case "worker":
		lvl, _ := ParseTokenLevel(os.Getenv("ENCHOST_TEST_LEVEL"))
		os.Setenv(winRoleEnv, "stuck-host")
		exe, _ := os.Executable()
		p, err := HostSpawn(exe, []string{"-test.run=^$"}, Launch{Level: lvl}, func(f string, a ...any) {
			fmt.Printf(f+"\n", a...)
		})()
		if err != nil {
			fmt.Println("SPAWN-ERROR", err)
			os.Exit(1)
		}
		fmt.Printf("HOST-PID %d\n", p.Pid())
		time.Sleep(time.Hour)
		os.Exit(0)
	case "stuck-host":
		fmt.Fprintf(os.Stderr, "TOKEN %s\n", TokenReport())
		fmt.Fprintf(os.Stderr, "DESKTOP %s\n", testDesktopName())
		if err := exec.Command(os.Getenv("ComSpec"), "/c", "exit 0").Run(); errors.Is(err, windows.ERROR_NOT_ENOUGH_QUOTA) {
			fmt.Fprintf(os.Stderr, "NO-CHILD quota %v\n", err)
		} else if err != nil {
			fmt.Fprintf(os.Stderr, "CHILD-REFUSED-OTHER %v\n", err)
		} else {
			fmt.Fprintln(os.Stderr, "CHILD-STARTED")
		}
		fmt.Fprintln(os.Stderr, "STUCK")
		select {} // never reads stdin again
	}
}

func init() {
	if os.Getenv(winRoleEnv) != "" {
		winRoles()
	}
}

func TestWindowsHostDiesWithItsWorker(t *testing.T) {
	for _, lvl := range []string{"", "low-desk", "low-deny-desk", "low-deny", "low-wr", "low"} {
		name := lvl
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			exe, _ := os.Executable()
			w := exec.Command(exe, "-test.run=^$")
			w.Env = append(os.Environ(), winRoleEnv+"=worker", "ENCHOST_TEST_LEVEL="+lvl)
			out, _ := w.StdoutPipe()
			if err := w.Start(); err != nil {
				t.Fatal(err)
			}
			defer w.Process.Kill()
			sc := bufio.NewScanner(out)
			lines := make(chan string, 64)
			go func() {
				for sc.Scan() {
					lines <- sc.Text()
				}
				close(lines)
			}()
			var pid int
			var seen []string
			deadline := time.After(20 * time.Second)
			for pid == 0 || !strings.Contains(strings.Join(seen, "\n"), "STUCK") {
				select {
				case l, ok := <-lines:
					if !ok {
						t.Fatalf("worker ended:\n%s", strings.Join(seen, "\n"))
					}
					seen = append(seen, l)
					if f := strings.Fields(l); len(f) == 2 && f[0] == "HOST-PID" {
						pid, _ = strconv.Atoi(f[1])
					}
				case <-deadline:
					t.Fatalf("no host:\n%s", strings.Join(seen, "\n"))
				}
			}
			all := strings.Join(seen, "\n")
			if !strings.Contains(all, "TOKEN integrity low") || !strings.Contains(all, "other than SeChangeNotify: 0") {
				t.Fatalf("the host's token is not the restricted one:\n%s", all)
			}
			if err := desktopFits(lvl, all); err != nil {
				t.Fatalf("%v:\n%s", err, all)
			}
			if err := tokenLineFits(lvl, all); err != nil {
				t.Fatalf("%v:\n%s", err, all)
			}
			if strings.Contains(all, "CHILD-STARTED") || !strings.Contains(all, "NO-CHILD quota") {
				t.Fatalf("the host started a process, or was refused by something other than its job:\n%s", all)
			}
			h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
			if err != nil {
				t.Fatalf("open host %d: %v", pid, err)
			}
			defer windows.CloseHandle(h)
			if err := w.Process.Kill(); err != nil { // TerminateProcess on the worker only
				t.Fatal(err)
			}
			ev, err := windows.WaitForSingleObject(h, 1000)
			if err != nil || ev != windows.WAIT_OBJECT_0 {
				t.Fatalf("the host outlived its worker by more than 1 s (%v, %#x)", err, ev)
			}
		})
	}
}

// tokenLineFits checks the host's own token line for one level.
// Run as SYSTEM (psexec -s) to see SYSTEM itself deny-only at B; as a user
// SYSTEM is absent from the token, and at B neither SID may be enabled.
func tokenLineFits(lvl, all string) error {
	has := func(s string) bool { return strings.Contains(all, s) }
	switch lvl {
	case "low-deny", "low-deny-desk":
		if has("SYSTEM enabled") || has("Administrators enabled") {
			return errors.New("level B (the default) without deny-only SIDs")
		}
		if !has("restricting none") || !has("write-restricted no") {
			return errors.New("level B with restricting SIDs")
		}
	case "low-wr":
		if !has("restricting S-1-5-12,") || !has("write-restricted yes") {
			return errors.New("level low-wr is not write-restricted to RESTRICTED (S-1-5-12) alone")
		}
	case "", "low", "low-desk":
		if has("deny-only") {
			return errors.New("level A (the default) with deny-only SIDs")
		}
		if !has("restricting none") || !has("write-restricted no") {
			return errors.New("level A with restricting SIDs")
		}
	default:
		return fmt.Errorf("level %q unknown", lvl)
	}
	return nil
}

// desktopFits: low-deny-desk and low-desk run on their own plenc-
// desktop; the others on the worker's.
func desktopFits(lvl, all string) error {
	priv := strings.Contains(all, `DESKTOP plenc-`)
	want := lvl == "low-deny-desk" || lvl == "low-desk"
	if want && !priv {
		return fmt.Errorf("%s is not on its private desktop", lvl)
	}
	if !want && priv {
		return fmt.Errorf("level %q is on a private desktop", lvl)
	}
	return nil
}

func testDesktopName() string {
	u := windows.NewLazySystemDLL("user32.dll")
	r, _, e := u.NewProc("GetThreadDesktop").Call(uintptr(windows.GetCurrentThreadId()))
	if r == 0 {
		return "unknown (" + e.Error() + ")"
	}
	var buf [256]uint16
	var n uint32
	ok, _, e := u.NewProc("GetUserObjectInformationW").Call(r, 2, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return "unknown (" + e.Error() + ")"
	}
	return windows.UTF16ToString(buf[:])
}

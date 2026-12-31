// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/crashlog"
	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/inject"
	"github.com/proxylinkadmin/proxylink-stream/notice"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/supportsvc"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/winsvc"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

const supportBuild = true

// supportMarker is in every support build and in nothing else. Our release check refuses a file that holds
// it, so a support build can never be registered as a managed PC's release.
const supportMarker = "PROXYLINK SUPPORT BUILD"

// supportMain: every verb of a support build.
//
//	support-service   started by the service manager: the service of ONE Remote Support session
//	worker            started by the service, in the session the tool was started in, as SYSTEM
//	notice TEXT MARK LANG   started by the service with the USER's token: the bar with "End session"
//	encoder-host      started by the worker: a hardware encoder in its own process
//	clipboard         started by the service, as the USER and never elevated: reads or sets the clipboard's text
//	files             started by the service, as the USER and never elevated: lists, reads and writes files
//	files-action      the same, for ONE rename or delete
//	files-recycle ITEM MARK   started by files-action: the one call that moves ITEM to the Recycle Bin
//
// The last three run only in a session whose config says files, clipboard only where it says clipboard. There
// is no verb that installs, updates or removes anything, and none that reads or writes a managed PC's store.
func supportMain(cmd string, args []string) {
	switch cmd {
	case supportsvc.Verb:
		if len(args) != 0 {
			supportUsage()
		}
		// Nothing is written before the service checked who started it: the log opens after that.
		err := supportsvc.RunService(func(l *supportsvc.Log) {
			l.Printf("%s %s", supportMarker, supportsvc.Version)
			armCrashLine(l)
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "support-service:", err)
			os.Exit(1)
		}
	case "worker":
		supportWorker(args)
	case winsvc.LetGoVerb:
		if len(args) != 0 {
			supportUsage()
		}
		n, err := inject.LetGo()
		if err != nil {
			n = winsvc.LetGoFailed
		}
		os.Exit(n)
	case "notice":
		// the USER's process: the text is on its command line, and its exit code is all it says
		if len(args) != 3 {
			os.Exit(2)
		}
		_ = supportsvc.EndsLast()
		_ = notice.ShowSupport(args[0], args[1], args[2])
		os.Exit(1)
	case "encoder-host":
		encoderHost(args)
	case "clipboard":
		if len(args) != 0 {
			supportUsage()
		}
		// as on a managed PC, with two things of its own: what is pasted is marked as not to be kept, and a text
		// that is too long is said to be. An open clipboard belongs to the Windows thread that opened it and only that
		// one can close it, so all of it stays on this thread: ServeHelper calls both from this goroutine.
		runtime.LockOSThread()
		_ = svcpipe.ServeHelper(os.Stdin, os.Stdout, inject.ClipPutMarked, func() ([]uint16, error) {
			u, err := inject.ClipGet()
			if errors.Is(err, inject.ErrTooLong) {
				err = svcpipe.ErrClipTooLong
			}
			return u, err
		})
		os.Exit(0)
	case "files":
		fs := xfer.PlatformFS()
		if !fullRights(args) || fs == nil {
			supportUsage()
		}
		_ = xfer.ServeHelper(os.Stdin, os.Stdout, fs) // requests on stdin, answers on stdout, nothing else
		os.Exit(0)
	case "files-action":
		fs := xfer.PlatformActFS()
		if !fullRights(args) || fs == nil {
			supportUsage()
		}
		if xfer.ServeAction(os.Stdin, os.Stdout, fs) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case xfer.RecycleVerb:
		os.Exit(xfer.RecycleCaller(args)) // its exit code is what Windows said
	default:
		supportUsage()
	}
}

// fullRights: with "-plain H" the process has the person's full rights and H is the token of their plain ones
// (winsvc/fulltoken_windows.go). Without it nothing is said; false: this is not how our service starts it.
func fullRights(args []string) bool {
	if len(args) == 0 {
		return true
	}
	if len(args) != 2 || args[0] != "-plain" {
		return false
	}
	h, err := strconv.ParseUint(args[1], 10, 64)
	return err == nil && h != 0 && xfer.FullRights(uintptr(h)) == nil
}

func supportUsage() {
	fmt.Fprintf(os.Stderr, "%s %s: ProxyLink's support tool starts this program for one support session. It does nothing by itself.\n", supportMarker, supportsvc.Version)
	os.Exit(2)
}

func armCrashLine(l *supportsvc.Log) {
	if l.File == nil {
		return
	}
	if err := crashlog.Install(l.File); err != nil {
		l.Printf("crash line: NOT armed: %v", err)
	}
}

// supportWorker: who it is comes through the pipe from the service and from nowhere else.
func supportWorker(args []string) {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	in := fs.Uint64("svc-in", 0, "pipe handle from the service (read)")
	out := fs.Uint64("svc-out", 0, "pipe handle to the service (write)")
	fin := fs.Uint64("files-in", 0, "files pipe handle from the service (read); only in a session with files")
	fout := fs.Uint64("files-out", 0, "files pipe handle to the service (write)")
	locked := fs.Bool("files-while-locked", false, "files go on while the PC is locked")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *in == 0 || *out == 0 || (*fin == 0) != (*fout == 0) {
		supportUsage()
	}
	l := supportsvc.OpenLog(supportsvc.WorkerLog)
	armCrashLine(l)
	// The token first, before a byte from the network is read. This is not a boundary: the worker is
	// still SYSTEM.
	if err := winsvc.WorkerTokenCheck(l.Printf); err != nil {
		l.Fatalf("worker: token: %v", err)
	}
	if err := supportsvc.EndsLast(); err != nil {
		l.Printf("worker: at a sign-out Windows may end it before our server is told: %v", err)
	}
	svc := svcpipe.NewClient(os.NewFile(uintptr(*in), "svc-in"), os.NewFile(uintptr(*out), "svc-out"))
	id, err := svc.SupportIdentity()
	if err != nil {
		l.Fatalf("worker: %v", err)
	}
	if *fin != 0 {
		filesClient = xfer.NewClient(os.NewFile(uintptr(*fin), "files-in"), os.NewFile(uintptr(*fout), "files-out"))
		filesWhileLocked = *locked
	}
	if id.Pin == svcpipe.PinRemote {
		who := capture.SignIn(id.SignIn)
		remoteReady = func() error { return capture.SignInReady(id.Session, who) }
		l.Printf("worker: pinned to one sign-in at Windows session %d, which is not the console", id.Session)
	}
	// Before the capture, as agent does it: without it Windows tells the capture's thread the size and the place of a
	// screen divided by that screen's scaling. A second screen with another scaling than the main one was then
	// smaller than its own picture: no list for the page and no click on it (seen on Windows with 150 %).
	if inject.Available {
		if err := inject.Prepare(); err != nil {
			l.Printf("input: per-monitor DPI awareness: %v (pointer input will be refused)", err)
		}
	}
	st := devkey.Store{Dir: supportsvc.Folder} // named for the test options only, which are off: nothing is read or written there
	runAgent(context.Background(), st, l.Logger, nil, svc, supportsvc.WorkerOptions, func(c *streamer.Config) {
		supportsvc.TuneWorker(c, svc, id, supportsvc.ActiveConsole)
	})
}

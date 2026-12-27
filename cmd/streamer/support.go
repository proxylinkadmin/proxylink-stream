// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/proxylinkadmin/proxylink-stream/crashlog"
	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/notice"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/supportsvc"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/winsvc"
)

const supportBuild = true

// supportMarker is in every support build and in nothing else. Our release check refuses a file that holds
// it, so a support build can never be registered as a managed PC's release.
const supportMarker = "PROXYLINK SUPPORT BUILD"

// supportMain: every verb of a support build.
//
//	support-service   started by the service manager: the service of ONE Remote Support session
//	worker            started by the service, in the console session, as SYSTEM
//	notice TEXT MARK LANG   started by the service with the USER's token: the bar with "End session"
//	encoder-host      started by the worker: a hardware encoder in its own process
//
// There is no verb that installs, updates or removes anything, none that reads or writes a managed PC's
// store, and no helper for files or the clipboard.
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
	case "notice":
		// the USER's process: the text is on its command line, and its exit code is all it says
		if len(args) != 3 {
			os.Exit(2)
		}
		_ = notice.ShowSupport(args[0], args[1], args[2])
		os.Exit(1)
	case "encoder-host":
		encoderHost(args)
	default:
		supportUsage()
	}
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
	if fs.Parse(args) != nil || fs.NArg() != 0 || *in == 0 || *out == 0 {
		supportUsage()
	}
	l := supportsvc.OpenLog(supportsvc.WorkerLog)
	armCrashLine(l)
	// The token first, before a byte from the network is read. This is not a boundary: the worker is
	// still SYSTEM.
	if err := winsvc.WorkerTokenCheck(l.Printf); err != nil {
		l.Fatalf("worker: token: %v", err)
	}
	svc := svcpipe.NewClient(os.NewFile(uintptr(*in), "svc-in"), os.NewFile(uintptr(*out), "svc-out"))
	id, err := svc.SupportIdentity()
	if err != nil {
		l.Fatalf("worker: %v", err)
	}
	st := devkey.Store{Dir: supportsvc.Folder} // named for the test options only, which are off: nothing is read or written there
	runAgent(context.Background(), st, l.Logger, nil, svc, supportsvc.WorkerOptions, func(c *streamer.Config) {
		supportsvc.TuneWorker(c, svc, id, supportsvc.ActiveConsole)
	})
}

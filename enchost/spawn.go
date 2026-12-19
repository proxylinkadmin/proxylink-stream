// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package enchost

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
)

// MaxLogLines: lines of one child's stderr copied to the worker's log. A
// crash line comes last, so the cap is high for a healthy child (it logs a
// line per teardown step) and stops a broken one from filling the log.
const MaxLogLines = 400

// ExecSpawn starts `exe args...` as the child. Its stdin and stdout are two
// anonymous pipes; its stderr a third, copied line by line to logf. os/exec
// passes the child exactly these three handles (on Windows it starts the
// process with an explicit list of handles to inherit), so the child shares
// nothing else with the worker, and no other process can reach the pipes: an
// anonymous pipe has no name. On Windows the child also gets no console
// window (exec_windows.go) and stays in the worker's job object, which the
// service closes to end everything it started.
func ExecSpawn(exe string, args []string, logf func(string, ...any)) Spawn {
	return func() (Proc, error) {
		cmd := exec.Command(exe, args...)
		hideWindow(cmd)
		in, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		er, ew, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		cmd.Stderr = ew
		if err := cmd.Start(); err != nil {
			er.Close()
			ew.Close()
			return nil, err
		}
		ew.Close()
		p := &execProc{cmd: cmd, in: in, out: out}
		pid := cmd.Process.Pid
		p.logDone = make(chan struct{})
		go func() {
			defer close(p.logDone)
			defer er.Close()
			copyLines(er, func(line string) { logf("encoder host %d: %s", pid, line) })
		}()
		return p, nil
	}
}

// copyLines sends each line of r (cut at 1 kB) to f, at most MaxLogLines,
// then reads the rest away so the child never blocks on a full pipe.
func copyLines(r io.Reader, f func(string)) {
	br := bufio.NewReaderSize(r, 4096)
	n := 0
	for {
		line, err := br.ReadSlice('\n')
		if len(line) > 0 {
			if n < MaxLogLines {
				s := string(line)
				for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
					s = s[:len(s)-1]
				}
				if len(s) > 1024 {
					s = s[:1024]
				}
				f(s)
			} else if n == MaxLogLines {
				f("(more lines not copied)")
			}
			n++
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			// a line longer than the buffer: the rest of it is read as
			// further "lines", counted against the cap
			continue
		}
		if err != nil {
			return
		}
	}
}

type execProc struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	out     io.Reader
	logDone chan struct{}
	once    sync.Once
}

func (p *execProc) Pid() int              { return p.cmd.Process.Pid }
func (p *execProc) Stdin() io.WriteCloser { return p.in }
func (p *execProc) Stdout() io.Reader     { return p.out }
func (p *execProc) Kill()                 { _ = p.cmd.Process.Kill() }

// Wait returns the exit code (an exception code such as 0xC0000005 on
// Windows when the child crashed). Its log lines are copied first, so the
// child's own crash line lands before the worker's line about its end.
func (p *execProc) Wait() (int, error) {
	<-p.logDone
	err := p.cmd.Wait()
	code := -1
	if p.cmd.ProcessState != nil {
		code = p.cmd.ProcessState.ExitCode()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		err = nil // a non-zero code is said by the code
	}
	return code, err
}

// desktopFallbacks counts children the default started at A because the
// private desktop could not be made.
var desktopFallbacks atomic.Uint64

// DesktopFallbacks: how many encoder host children of this process started
// at A instead of low-desk because the private desktop could not be made.
func DesktopFallbacks() uint64 { return desktopFallbacks.Load() }

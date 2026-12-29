// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package xfer

import (
	"io"
	"time"
)

// What a managed PC does where the support program has a rule of its own: nothing.
// rules_support.go and ends_support.go are the other half. Each program holds one of
// the two, and neither can be switched to the other.
const supportRules = false

// noWindow: the word when no session is registered.
const noWindow = NoRight

// ends: what the support program remembers for its deleting ends.
type ends struct{}

func (s *Service) holdEnds() func()                                       { return func() {} }
func (s *Service) oldWindow([16]byte)                                     {}
func (s *Service) newWindowLocked()                                       {}
func (s *Service) endWindow()                                             {}
func (s *Service) closed() Result                                         { return OK }
func (s *Service) boundTo(now string) string                              { return now }
func (s *Service) personNow() Result                                      { return OK }
func (s *Service) personStays(*active) Result                             { return OK }
func (s *Service) named() Result                                          { return OK }
func (s *Service) windowOf(Transfer) Result                               { return OK }
func (s *Service) wordOf(_ SessionView, r Result) Result                  { return r }
func (s *Service) sweep()                                                 {}
func (s *Service) still(*active) func() Result                            { return func() Result { return OK } }
func (s *Service) givenUp(*active)                                        {}
func (s *Service) finished(*active)                                       {}
func (s *Service) over() bool                                             { return false }
func (s *Service) acting() func()                                         { return func() {} }
func (s *Service) lastCall() <-chan struct{}                              { return nil }
func (s *Service) launch() (io.ReadCloser, io.WriteCloser, func(), error) { return s.StartHelper() }

func (s *Service) opening(SessionView, Transfer) (look func() Result, opened func(Result), r Result) {
	return func() Result { return OK }, func(Result) {}, OK
}

// EndWindow, Shut, Close: only the support program's service asks for these (package supportsvc, which
// is compiled into both). ends_support.go has them.
func (s *Service) EndWindow()               {}
func (s *Service) Shut()                    {}
func (s *Service) Close(time.Duration) bool { return false }

type lastProfiles struct{}

type pipeWindow struct{}

func (s *Service) pipeBegins() *servedPipe { return &servedPipe{s: s} }
func (p *servedPipe) serves([16]byte)      {}
func (p *servedPipe) end()                 { p.s.End(false) }

func refusedHere(Transfer) Result { return OK }
func downloadName(string) Result  { return OK }

func (h *helperState) profilesRead() Result       { return OK }
func (h *helperState) foreign(string) Result      { return OK }
func (h *helperState) holdsForeign(string) Result { return OK }
func (h *helperState) foreignDir(Dir) Result      { return OK }
func (h *helperState) ownShare(string) Result     { return OK }

func (h *helperState) notOpened(_ string, err error) Result  { return mapErr(err) }
func (h *helperState) doMore(byte, *reader) (Result, []byte) { return BadFrame, nil }

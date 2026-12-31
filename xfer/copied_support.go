// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// The support program gives nothing of what is copied on the PC but a short text: it does not know the word for it
// (copied.go), and refuses it like any other folder that is none.

type (
	copies   struct{}
	copyTurn struct{}
	fetches  struct{}
	keptCopy struct{}
)

func CopiedItem(string) (what byte, n uint32, ok bool)                        { return 0, 0, false }
func CheckCopiedDownload(string, string, uint64) string                       { return RefFolder }
func isCopied(Transfer) bool                                                  { return false }
func copiedAllowed(Transfer, grant.Rights) Result                             { return OK }
func (w *Worker) askedCopied(uint64, string, func(Result, bool, []byte)) bool { return false }
func (w *Worker) mayFetch(Transfer) Result                                    { return OK }
func (w *Worker) fetches(Transfer) fetches                                    { return fetches{} }
func (fetches) may() Result                                                   { return OK }
func (s *Service) endCopies()                                                 {}
func (s *Service) copied(SessionView, []byte, time.Time) (Result, []byte)     { return s.refuse(BadFrame) }
func (s *Service) openCopy(SessionView, Transfer) (*keptCopy, Result)         { return nil, NotFound }
func (*keptCopy) read(*Service, uint64, uint32) (Result, []byte)              { return NotActive, nil }
func (h *helperState) doCopied(byte, *reader) (Result, []byte, bool)          { return 0, nil, false }

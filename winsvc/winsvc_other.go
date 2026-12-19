// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package winsvc

import (
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

const Name = "ProxyLinkStream"

var errNo = errors.New("winsvc: Windows only")

func IsService() bool                                         { return false }
func Install(string, []string) (string, error)                { return "", errNo }
func InstallInPlace(string, []string) (string, error)         { return "", errNo }
func Uninstall(string) ([]Check, error)                       { return nil, errNo }
func State() string                                           { return "absent" }
func Run([]string, func(string, ...any), ServiceConfig) error { return errNo }

// WorkerTokenCheck: the worker's look at its own token is Windows only.
func WorkerTokenCheck(func(string, ...any)) error { return nil }

type ServiceConfig struct {
	GrantPub ed25519.PublicKey
	Device   string
	Skew     time.Duration
	// Product: set on a PC the product's install job installed (the service then checks
	// the server's PLSG grants itself, svcpipe/product.go).
	Product *svcpipe.Product
}

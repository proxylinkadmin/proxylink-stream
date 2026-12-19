// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package enchost

// HostSpawn off Windows is ExecSpawn: there is no hardware encoder to host,
// and the tests run the real child this way. the launch is Windows only.
func HostSpawn(exe string, args []string, _ Launch, logf func(string, ...any)) Spawn {
	return ExecSpawn(exe, args, logf)
}

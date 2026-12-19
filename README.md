# ProxyLink Stream: the PC-side screen streamer

Repository: https://github.com/proxylinkadmin/proxylink-stream
(Go module `github.com/proxylinkadmin/proxylink-stream`).

This is the source of `streamer.exe`, the program ProxyLink installs on a
Windows PC so that a technician can see that PC's screen (and, in the input
build, use its mouse and keyboard) from a browser, through ProxyLink.

It is published under the GNU General Public License, version 3 only
(`GPL-3.0-only`, see `LICENSE`). The licenses of the Go modules compiled into
the binary are in `THIRD_PARTY_NOTICES`.

## What it does, and what it does not

- **It only connects out, over the ProxyLink WireGuard tunnel.** The PC must
  already be a ProxyLink device with its WireGuard tunnel up. The streamer
  dials one host on the tunnel, the ProxyLink server at `10.100.0.1`: a TCP
  control connection to port 47901 (the address is set at install), and
  connected UDP for the picture to a port of that same host named by the
  server. It never contacts anything on the internet or on the local network.
- **It listens on nothing.** The program opens no listening socket in any
  mode. Its parts talk to each other through anonymous pipes, handed to each
  child process when it is created, and standard input and output. None of
  these has a name and none is reachable from the network.
- **It needs enrolment.** On install the PC makes its own Ed25519 device key
  (the private half is readable by SYSTEM only) and proves it to the server
  with a one-time enrolment token. Without a successful enrolment the server
  does not talk to it.
- **Nothing starts without a server-signed grant.** A session (capture and
  sending of the screen) starts only after the server sends a grant signed
  with the server's grant key, bound to this PC's key, to one session, to a
  nonce the PC made, and to an expiry. The grant names the rights of the
  session (view, input). A grant that does not verify, has expired, names
  another PC or repeats an old nonce is refused.
- **The person at the PC is told.** While a session is open a notice in the
  corner of the screen says that a technician is connected and what they can
  do.

## Two builds

```
GOOS=windows go build ./cmd/streamer                 view only: the binary holds no input code
GOOS=windows go build -tags input ./cmd/streamer     view plus mouse, keyboard, Ctrl+Alt+Del, clipboard
```

`inject/builds_test.go` checks that the input calls of Windows are named only
in files built with `-tags input`.

## Layout

- `cmd/streamer`: the program (install, uninstall, status, the Windows service,
  the worker, the notice and clipboard helpers, the encoder host).
- `streamer`: the session loop: control connection, grants, capture, encoding,
  packetising, retransmission.
- `capture`, `screen`: screen capture on Windows (DXGI desktop duplication,
  GDI fallback).
- `vp8enc`, `mfh264`, `enchost`: video encoders (a VP8 encoder written in Go,
  H.264 through Windows Media Foundation, the hardware encoder in its own
  restricted child process).
- `pcctl`, `pcleg`, `pacer`, `packetize`, `media`: the wire protocol and the
  media path to the server.
- `grant`, `plsg`, `devkey`, `pcenrol`, `pcready`, `pcstatus`: keys, grants,
  enrolment and the readiness word.
- `input`, `inject`, `keyfield`, `keyprobe`, `inputkey`: input (only linked
  with `-tags input`) and the key log rules.
- `winsvc`, `svcpipe`, `winproc`, `notice`, `crashlog`, `logcap`, `framelog`,
  `xfer`, `synth`, `tools/vtblcheck/winabi`: the service, its pipe, process
  and desktop handling, the notice, logs, file transfer, a synthetic source
  for tests, and COM vtable definitions.

## Build it reproducibly

The release binaries are built with Go 1.22.2 (linux/amd64 as the build
host) and these two commands, from a clean checkout of the release tag:

```
git clone https://github.com/proxylinkadmin/proxylink-stream.git
cd proxylink-stream
git checkout v0.1.0
go version     # go version go1.22.2 linux/amd64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -o streamer.exe ./cmd/streamer
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags input -o streamer-input.exe ./cmd/streamer
sha256sum streamer.exe streamer-input.exe
```

No `-ldflags` are needed: the release version (`0.1.0` for tag `v0.1.0`) is
written in `pcenrol/pcenrol.go` in the tagged commit. `-trimpath` keeps local
paths out of the binary, `-buildvcs=false` keeps the checkout's git state out
of it, and nothing in the build records a time, so with the same Go version,
the same source and these flags the output is the same bytes on any machine.
Dependencies are pinned by `go.mod` and `go.sum`.

The release notes of each tag give two sha256 values:

- **view only**: the sha256 of `streamer.exe`, the build without `-tags input`
  (screen only, no input code in the binary);
- **input**: the sha256 of `streamer-input.exe`, the build with `-tags input`
  (screen plus mouse, keyboard, Ctrl+Alt+Del and clipboard).

Your `sha256sum` must equal the value for the build you made. The file
ProxyLink installs on a PC is renamed to `streamer.exe` whichever build it is,
so compare the hash of the installed file with both values. A released binary
may also carry an Authenticode signature; the signature is added after the
build and changes the file's hash, so the release notes say which hash a
signed file was made from.

## Tests

```
go vet ./...
go test ./...
```

Most tests run on Linux. Tests of Windows-only code are in `*_windows_test.go`
files and run on Windows.

## Where the source of a release binary is

Every released `streamer.exe` is built from a tagged commit of this
repository with the commands above. The release notes give the tag and the
sha256 of both builds. If you received a `streamer.exe` from ProxyLink and
want its source, it is the tagged commit whose build gives the same sha256.

## License

Copyright (C) 2026 Filippos Iliadis (ProxyLink)

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, version 3.

This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

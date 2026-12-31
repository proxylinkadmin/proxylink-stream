# ProxyLink Stream: the PC-side screen streamer

Repository: https://github.com/proxylinkadmin/proxylink-stream
(Go module `github.com/proxylinkadmin/proxylink-stream`).

This is the source of `streamer.exe`, the program ProxyLink installs on a
Windows PC so that a technician can see that PC's screen (and, in the input
build, use its mouse and keyboard, the clipboard and files) from a browser,
through ProxyLink.

It is published under the GNU General Public License, version 3 only
(`GPL-3.0-only`, see `LICENSE`). The licenses of the Go modules compiled into
the binary, and of the code that parts of the VP8 encoder follow, are in
`THIRD_PARTY_NOTICES`.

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
  session (screen, input, clipboard, files). A grant that does not verify, has expired, names
  another PC or repeats an old nonce is refused.
- **Files are done as the person at the PC.** With the files right a
  technician can list folders, copy files and folders to and from the PC,
  rename and delete. Every transfer carries its own server signature, and the
  work is done by a helper that runs with the signed-in user's own token, so
  it reaches nothing that user could not. A delete asks for the Recycle Bin
  unless a permanent one was chosen, and the answer says so if Windows did
  not put it there. Some places and
  file names are always refused (see `xfer/names.go`).
- **The person at the PC is told.** While a session is open a notice in the
  corner of the screen says that a technician is connected and what they can
  do.

## Three builds

```
GOOS=windows go build ./cmd/streamer                 view only: the binary holds no input code
GOOS=windows go build -tags input ./cmd/streamer     view plus mouse, keyboard, Ctrl+Alt+Del, clipboard
GOOS=windows go build -tags "support input" ./cmd/streamer     one support session (below)
```

`inject/builds_test.go` checks that the input calls of Windows are named only
in files built with `-tags input`.

## The support build

`-tags "support input"` gives another program: the one that ProxyLink's
support tool (https://github.com/proxylinkadmin/proxylink-support-tool)
downloads, checks and starts for ONE support session. The PC may be a ProxyLink
device or not. Where ProxyLink's managed screen service is installed, both can be
open at the same time: this program changes nothing of it, never asks whether it is
there, and has its own notice, bottom left instead of bottom right (top left where the
screen is narrow).

- It cannot install itself, has no device key and no store, and does nothing
  when it is started by hand. The tool starts it as a temporary Windows
  service before it installs anything else, tells it once what the session is,
  and deletes it when the session ends. Until it is told, the service only
  watches the tool. When the tool is gone, the service ends by itself, except
  after a sign-out (below).
- When it ends without the tool, it first removes everything the tool brought, by
  names that are compiled in: the setting that allows Ctrl+Alt+Del and
  WireGuard, both only when the tool's own note in the registry says that the
  tool made them, the session's tunnel and what Windows keeps of its network and
  its adapter, the tool's files and its own service entry. It writes nothing
  else in the registry itself. The service starts with Windows while a session
  lasts, so that the same happens after a power cut. Its own file
  cannot go while it runs: it gets another name, and Windows is asked to delete
  it and the two empty folders at its next start. Opening the tool again deletes
  them too.
- It connects only to the ProxyLink server inside the tunnel that the tool
  opened for the session, and shows the screen only for a grant that the
  server signed for this one session.
- The person who asked for help agrees first, in the tool's window. Files, and
  copy and paste, exist only if that person agreed to them as well AND the
  grant names them. The corner of the screen shows who is connected and a
  button that ends the session. While the person moves the mouse, the
  technician's pointer movements and turns of the wheel are dropped, so that
  the button is easier to reach. A technician who clicks without a stop still
  takes the pointer away.
- When the part that types ends without letting go, by a crash or a kill, the
  service lets go of the mouse buttons and of Ctrl, Shift, Alt and Win that are
  down. Windows does not say who holds a key, so one that the person holds in
  that moment is let go of too.
- The session follows the screen of the PC. When another person takes it, by
  "Switch user" or after a sign-out, the picture stops at once and a new one
  begins, each with a notice and a button of its own; Windows' sign-in screen is
  shown as well. Files, and copy and paste, belong to the Windows account that agreed:
  they are shut for everybody else, and open again when that account signs in again.
  When Windows does not say who has the screen, nothing is shown.
- A tool that was started inside Remote Desktop shows that session and never the
  screen of the PC itself. Ctrl+Alt+Del is off there: Windows would give it to
  the other one.
- When the first person signs out, the tool ends with them and the session goes
  on until somebody presses End session, the technician ends it, or its time is
  up. A PC that is switched off or sleeps after that ends it.
- Where the PC has more than one screen, the technician chooses which one is shown.
- Files are done as the person signed in, in every folder and of every kind that
  Windows lets that person change, and also while the PC is locked. When that
  person is an administrator, their full rights are used where the plain ones are
  not enough, so other people's folders open too; a change through a link is then
  made only where the plain rights allow it as well. Always refused are changes in
  the Startup folders and PowerShell's own and in a Recycle Bin's own folder, network
  drives, and any look into the folders with ProxyLink's own keys, WireGuard's and
  UltraVNC's password. There is no
  permanent delete: a delete asks for the Recycle Bin, and the answer says so if
  Windows did not put it there.
- What a technician pastes is marked so that Windows does not keep it in the
  clipboard's history or send it to the person's other devices.

`cmd/streamer/support_build_test.go` checks what each of the two Windows
programs holds: no install and no permanent delete in the support build, no
support service in the build for managed PCs.

## Which video encoder a session gets

The PC chooses by itself when a session starts (`cmd/streamer/choose.go`):

- H.264 where a graphics chip draws the screen;
- the built-in VP8 encoder where there is none, as on most virtual machines.
  It sends a scrolling page as movement, treats a film as a film, and makes
  the text beside it sharp while the film plays;
- VP8 also where H.264 failed before, or took too much of the processor. The
  program for managed PCs remembers that for some days in a small file,
  `encoder.json`, in its own protected folder; uninstalling removes it. The
  support program remembers it only while it runs.

## Layout

- `cmd/streamer`: the program (install, uninstall, status, the Windows service,
  the worker, the notice and clipboard helpers, the encoder host).
- `streamer`: the session loop: control connection, grants, capture, encoding,
  packetising, retransmission.
- `capture`, `screen`: screen capture on Windows (DXGI desktop duplication,
  GDI fallback).
- `vp8enc`, `mfh264`, `enchost`: video encoders (a VP8 encoder written in Go,
  H.264 through Windows Media Foundation, the hardware encoder in its own
  restricted child process). `cputime`: the processor time the program uses.
- `pcctl`, `pcleg`, `pacer`, `packetize`, `media`: the wire protocol and the
  media path to the server.
- `grant`, `plsg`, `plss`, `devkey`, `pcenrol`, `pcready`, `pcstatus`: keys, grants,
  enrolment and the readiness word.
- `input`, `inject`, `keyfield`, `keyprobe`, `inputkey`: input (only linked
  with `-tags input`) and the key log rules.
- `supportsvc`: the temporary service of a support session.
- `winsvc`, `svcpipe`, `winproc`, `notice`, `crashlog`, `logcap`, `framelog`,
  `xfer`, `screens`, `awake`, `doing`, `synth`, `tools/vtblcheck/winabi`: the
  service, its pipe, process and desktop handling, the notice, logs, files,
  the choice of screen, waking the display, what a thread is doing (for the
  watchdog), a synthetic source for tests, and COM vtable definitions.

## Build it reproducibly

The release binaries are built with Go 1.22.2 (linux/amd64 as the build
host), from a clean clone of the release commit. The program for managed PCs:

```
git clone https://github.com/proxylinkadmin/proxylink-stream.git
cd proxylink-stream
git checkout v0.1.2
go version     # go version go1.22.2 linux/amd64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags input -o streamer-input.exe ./cmd/streamer
sha256sum streamer-input.exe
```

The support build, from its own tag:

```
git checkout support-v0.2.2
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags "support input" -o support-streamer.exe ./cmd/streamer
sha256sum support-streamer.exe
```

No `-ldflags` are needed: the release version (`0.1.2` for tag `v0.1.2`) is
written in `pcenrol/pcenrol.go` in the tagged commit, and that of a support
build in `supportsvc/version.go`. `-trimpath` keeps local
paths out of the binary, and nothing in the build records the time of the
build, so with the same Go version, the same commit and these flags the output
is the same bytes on any machine. Dependencies are pinned by `go.mod` and
`go.sum`.

The binary names the commit it was made from. `go version -m streamer.exe`
prints it as `vcs.revision`, and `vcs.modified=false` says that nothing in the
clone had been changed. (0.1.0 was built with `-buildvcs=false` and does not
name its commit.)

ProxyLink installs the input build; the installed file is renamed to
`streamer.exe`. A released binary may also carry an Authenticode signature;
the signature is added after the build and changes the file's hash, so the
release notes give the sha256 of the file before and after signing.

## Tests

```
go vet ./...
go test ./...
```

Most tests run on Linux. The tests of the VP8 encoder compare its pictures with
what `ffmpeg` decodes, and skip that where `ffmpeg` is not installed. Tests of Windows-only code are in `*_windows_test.go`
files and run on Windows.

## Where the source of a release binary is

Every released `streamer.exe` is built from a tagged commit of this
repository with the command above. The release notes give the tag and the
sha256. If you received a `streamer.exe` from ProxyLink and
want its source, `go version -m` names the commit.

## License

Copyright (C) 2026 Filippos Iliadis (ProxyLink)

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, version 3.

This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

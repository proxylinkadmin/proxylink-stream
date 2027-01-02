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
  not put it there. On a managed PC a file or folder may go wherever Windows
  lets that user write, except where Windows or PowerShell would run it as
  somebody who did not choose it: the Startup and PowerShell folders of every
  person on the PC (`xfer/rules_managed.go`). A program for one support session
  has a stricter table (`xfer/rules_support.go`). A file that arrives is marked
  as coming from the internet; a USB stick, memory card or USB disk with FAT or
  exFAT cannot keep that mark and takes files without it.
- **Files and pictures can be pasted** onto the PC's clipboard, by a technician
  with the files and clipboard rights, never by a guest. What was pasted lies
  in a folder of the signed-in user and is taken away after the session, when
  the service stops, or at the uninstall. The uninstall is the one place where
  the program deletes in a user's folder as SYSTEM, and only what it put there
  (`xfer/clipleft.go`).
- **What is copied on the PC can be brought to the technician**: files, a
  picture or a long text, as short text could before. It needs the files and
  the clipboard rights. The PC answers for a copy that the technician made,
  with the keys (Ctrl with C, X or Insert, Shift with Delete), with the mouse
  or in a menu, or when they press the button "Copy from PC". For a copy it
  looks at Windows' own number of the clipboard before every such press, and
  when that number did not change within 3 seconds after the press, or
  somebody else who is connected pressed something around a click, nothing is
  read. A picture or a text is read by a process that runs as the signed-in
  user and is kept only in its memory, for 2 minutes at most; of files only
  the names are read, and each file is then an ordinary download. Nothing is
  read while Windows is locked, and a lock ends a picture or a text on its way
  (`xfer/copied.go`, `streamer/copied.go`).
- **Text that a technician puts on the PC's clipboard** carries Windows' own
  marks that keep it out of the clipboard history (Win+V) and out of the cloud
  clipboard, as files and pictures did already (`inject/clipmarked_windows.go`).
- **The person at the PC is told.** While a session is open a notice in the
  corner of the screen says that a technician is connected and what they can
  do. With several people, or a guest, one notice names them all, and somebody
  whom it has no room to name is not let in. Who came in while nobody was signed
  in is named after the sign-in, when the server next renews their grant.
- **Several people can be connected at once**, up to five, on one picture. Each
  has their own signed grant, checked on the PC, and nobody gets a right
  from another person's grant. The PC decides whose input goes in when two work
  at the same time (`input/seats.go`).
- **A guest** (somebody who came in with a share link) can see the screen. If
  the grant also names input, a guest can use the mouse and keyboard, also on
  Windows' lock and sign-in screen and its permission prompts, and can send
  Ctrl+Alt+Del. If the grant also names files and the clipboard, a guest can
  copy files and text to and from the PC as the person signed in there. A
  grant that names only one of the two for a guest is refused. ProxyLink
  gives each of these only where the person who made the link allowed it. The
  clipboard is never used on Windows' secure screen, by anybody.
- **Of the PC's clipboard a guest gets only what they copied themselves**, with
  their own Ctrl+C or Ctrl+X. If somebody else who is connected did something
  just before or since, or the guest did anything else since, they get nothing.
  The program does not see what the person sitting at the PC does: what that
  person, or a program on the PC, puts on the clipboard in the 3 seconds after
  a guest's Ctrl+C can reach that guest (`streamer/guestclip.go`).

## Two builds

```
GOOS=windows go build ./cmd/streamer                 view only: the binary holds no input code
GOOS=windows go build -tags input ./cmd/streamer     view plus mouse, keyboard, Ctrl+Alt+Del, clipboard
```

`inject/builds_test.go` checks that the input calls of Windows are named only
in files built with `-tags input`.

This branch, `stream-0.1`, is the line of the program for managed PCs. The
program for one support session, which ProxyLink's support tool downloads, is
released from the branch `main` (tag `support-v0.2.1`). An older state of its
source is here too, because the two programs share most of their code, but no
support program is released from this branch: one built from it has no version
and serves no session.

## Which video encoder a session gets

The PC chooses by itself when a session starts (`cmd/streamer/choose.go`):

- H.264 where a graphics chip draws the screen;
- the built-in VP8 encoder where there is none, as on most virtual machines.
  It sends a scrolling page as movement, treats a film as a film, and makes
  the text beside it sharp while the film plays;
- VP8 also where H.264 failed before, or took too much of the processor. The
  PC remembers that for some days in a small file, `encoder.json`, in its own
  protected folder; uninstalling removes it.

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
- `winsvc`, `svcpipe`, `winproc`, `notice`, `crashlog`, `logcap`, `framelog`,
  `xfer`, `clipdata`, `diskbus`, `screens`, `awake`, `doing`, `synth`, `tools/vtblcheck/winabi`: the
  service, its pipe, process and desktop handling, the notice, logs, files,
  what is pasted, whether a disk is on USB,
  the choice of screen, waking the display, what a thread is doing (for the
  watchdog), a synthetic source for tests, and COM vtable definitions.

## Build it reproducibly

The release binaries are built with Go 1.22.2 (linux/amd64 as the build
host) and this command, from a clean clone of the release commit:

```
git clone https://github.com/proxylinkadmin/proxylink-stream.git
cd proxylink-stream
git checkout v0.1.6
go version     # go version go1.22.2 linux/amd64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags input -o streamer-input.exe ./cmd/streamer
sha256sum streamer-input.exe
```

No `-ldflags` are needed: the release version (`0.1.6` for tag `v0.1.6`) is
written in `pcenrol/pcenrol.go` in the tagged commit. `-trimpath` keeps local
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

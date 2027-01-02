// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// streamer is the PC side of ProxyLink's screen stream (shape B: the PC dials out).
//
// Three builds from this one source; the third, -tags "support input", is in support.go:
//
//	GOOS=windows go build -tags input ./cmd/streamer   input: mouse, keyboard, Ctrl+Alt+Del, clipboard
//	GOOS=windows go build ./cmd/streamer               view only: no input code in the binary
//
// In these two, the being-viewed notice and the service pipe exist.
//
//	streamer install -server 10.100.0.1:P -device ID -grant-pub HEX -token-file F [-opt k=v ...]
//	                 (as an administrator: writes the store, copies the exe to
//	                 Program Files, creates and starts the service; the token
//	                 file is read and DELETED: secrets never on a command line)
//	streamer uninstall          the service, its exe, its store; reads back and
//	                            prints CLEAN or NOT CLEAN (run it from a copy
//	                            OUTSIDE the install folder)
//	streamer options k=v ...    change worker options (the service must be restarted)
//	streamer status             what is installed, never a secret
//	streamer service            started by the service manager only
//	streamer worker             started by the service, in the console session, as SYSTEM
//	streamer notice EN EL       started by the service with the USER's token: the notice bar
//	streamer clipboard          started by the service with the USER's token: the clipboard helper
//	streamer encoder-host       started by the worker: a hardware encoder in its own
//	                            process, spoken to over its stdin and stdout only
//	streamer encoder-probe [-levels=all|L,L] [-dll=strict|policy]
//	                            One probe child per token level, from a shell
//	                            or an agent job (worker option enc_host_probe=all
//	                            runs the same in the console session at start)
//	streamer run -store DIR ... the same agent in the foreground (tests, Linux, synthetic source)
//
// The PC opens NO listening socket, in any mode.
package main

import (
	"github.com/proxylinkadmin/proxylink-stream/awake"
	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/framelog"
	"github.com/proxylinkadmin/proxylink-stream/xfer"

	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/crashlog"
	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/enchost"
	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/inject"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyprobe"
	"github.com/proxylinkadmin/proxylink-stream/logcap"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/mfh264"
	"github.com/proxylinkadmin/proxylink-stream/notice"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcenrol"
	"github.com/proxylinkadmin/proxylink-stream/pcready"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/screen"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/synth"
	"github.com/proxylinkadmin/proxylink-stream/vp8enc"
	"github.com/proxylinkadmin/proxylink-stream/winsvc"
)

func defaultStore() string {
	if runtime.GOOS == "windows" {
		return devkey.DefaultDir // inside the install root, never ProgramData
	}
	return "./stream-store"
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	if supportBuild { // the program of one Remote Support session: its own few verbs, none of these
		supportMain(cmd, args)
		return
	}
	switch cmd {
	case "install":
		install(args)
	case "uninstall":
		uninstall()
	case "options":
		options(args)
	case "status":
		status()
	case "service":
		st := devkey.Store{Dir: defaultStore()}
		lg := openLog(st, "service.log")
		sc := winsvc.ServiceConfig{Skew: streamer.DefaultGrantSkew} // the worker's own
		if cfg, err := st.Config(); err == nil {
			sc.Device = cfg.Device
			if cfg.Protocol == devkey.ProtocolProduct {
				// the service checks the ProxyLink server's PLSG grants itself, against this tunnel and this
				// device key (its fingerprint; the service never holds the key longer than this)
				priv, _, kerr := st.DeviceKey(false)
				if kerr != nil {
					lg.Fatalf("service: product install without a device key: %v", kerr)
				}
				sc.Product = &svcpipe.Product{Tunnel: cfg.Tunnel, KeySHA: plsg.KeySHA(priv.Public().(ed25519.PublicKey))}
				clear(priv) // the service needs only the fingerprint
				sc.Skew = streamer.ProductSkew
			}
		}
		if gp, err := st.ReadKey(devkey.FileGrant); err == nil {
			sc.GrantPub = gp
		} else {
			lg.Printf("service: grant key: %v (no notice, no Ctrl+Alt+Del, no clipboard until it is there)", err)
		}
		lg.Printf("service: input in this build: %v", inject.Available)
		if err := winsvc.Run([]string{"worker"}, lg.Printf, sc); err != nil {
			lg.Fatal(err)
		}
	case "notice":
		// the USER's process: the text is on its command line, it has no channel
		if len(args) == 7 { // several people, or a guest (svcpipe.Notice); the last: the event that says it is shown
			open, err := strconv.Atoi(args[4])
			again, err2 := strconv.Atoi(args[5])
			shown, err3 := strconv.ParseUint(args[6], 10, 64)
			if err != nil || err2 != nil || err3 != nil {
				os.Exit(2)
			}
			i := 0
			if notice.Language() == "el" {
				i = 1
			}
			_ = notice.ShowPeople(args[i], args[2+i], time.Duration(open)*time.Millisecond, time.Duration(again)*time.Millisecond, uintptr(shown))
			os.Exit(1)
		}
		if len(args) != 3 {
			os.Exit(2)
		}
		text := args[0]
		if notice.Language() == "el" {
			text = args[1]
		}
		_ = notice.Show(text, args[2])
		os.Exit(1)
	case "clipboard":
		// the USER's process: requests on stdin, answers on stdout, nothing else
		_ = svcpipe.ServeUser(os.Stdin, os.Stdout, inject.ClipPutMarked, clipGet, inject.Lock)
		os.Exit(0)
	case "files":
		// The USER's process (the console user's own token): the files
		// verbs the SERVICE asks on stdin, answers on stdout, nothing else; it
		// opens no socket and decides nothing the service did not check
		fs := xfer.PlatformFS()
		if fs == nil {
			os.Exit(2)
		}
		_ = xfer.ServeHelperClip(os.Stdin, os.Stdout, fs, inject.Clip()) // nil: this build puts no files on the clipboard
		os.Exit(0)
	case "files-action":
		// Files: ONE rename or delete, as the USER, asked by the SERVICE
		// on stdin and answered on stdout (xfer/act.go)
		fs := xfer.PlatformActFS()
		if fs == nil {
			os.Exit(2)
		}
		if xfer.ServeAction(os.Stdin, os.Stdout, fs) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case xfer.RecycleVerb:
		// started by files-action only: the one call to the shell; the exit code
		// is what the shell said
		os.Exit(xfer.RecycleCaller(os.Args[2:]))
	case "worker":
		st := devkey.Store{Dir: defaultStore()}
		lg, lf := openLogFile(st, "worker.log")
		if lf != nil {
			// A native crash leaves one line here, and Go's own
			// crash output (stderr) comes here instead of nowhere.
			if err := crashlog.Install(lf.OSFile()); err != nil {
				lg.Printf("crash line: NOT armed: %v", err)
			} else {
				lg.Printf("crash line: armed (pid %d)", os.Getpid())
			}
		}
		// The token first. The service deleted every privilege but
		// winsvc.WorkerKeep; this line says what is really here, and anything
		// extra is removed before a byte from the network is read. Not a
		// boundary: the worker is still SYSTEM at System integrity (privs.go).
		if err := winsvc.WorkerTokenCheck(lg.Printf); err != nil {
			lg.Fatalf("worker: token: %v", err)
		}
		fs := flag.NewFlagSet("worker", flag.ExitOnError)
		in := fs.Uint64("svc-in", 0, "pipe handle from the service (read)")
		out := fs.Uint64("svc-out", 0, "pipe handle to the service (write)")
		fin := fs.Uint64("files-in", 0, "files pipe handle from the service (read)")
		fout := fs.Uint64("files-out", 0, "files pipe handle to the service (write)")
		_ = fs.Parse(args)
		if *fin != 0 && *fout != 0 {
			filesClient = xfer.NewClient(os.NewFile(uintptr(*fin), "files-in"), os.NewFile(uintptr(*fout), "files-out"))
		}
		var svc streamer.PCService
		if *in != 0 && *out != 0 {
			svc = svcpipe.NewClient(os.NewFile(uintptr(*in), "svc-in"), os.NewFile(uintptr(*out), "svc-out"))
		} else {
			lg.Printf("worker: no pipe to the service: no notice, so no session will start")
			svc = noService{}
		}
		agent(context.Background(), st, lg, nil, svc)
	case "encoder-host":
		encoderHost(args)
	case "encoder-probe":
		// The probe from a shell or an agent job (as SYSTEM in
		// session 0 it meets Service-0x0-3e7$\Default, not winsta0).
		fs := flag.NewFlagSet("encoder-probe", flag.ExitOnError)
		lv := fs.String("levels", "all", "all or a comma list of token levels, each optionally +detached")
		dl := fs.String("dll", "strict", "loader rule: strict or policy")
		_ = fs.Parse(args)
		pl, err := enchost.ParseProbeLevels(*lv)
		dll, derr := enchost.ParseDLLMode(*dl)
		if err = errors.Join(err, derr); err != nil || len(pl) == 0 {
			fmt.Fprintln(os.Stderr, "encoder-probe:", err)
			os.Exit(2)
		}
		runProbes(dll, defaultStore(), pl, log.New(os.Stdout, "", log.Lmicroseconds).Printf)
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		dir := fs.String("store", defaultStore(), "the store folder")
		_ = fs.Parse(args)
		st := devkey.Store{Dir: *dir}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		agent(ctx, st, log.Default(), nil, nil)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: streamer install|uninstall|options|status|run  (service and worker are started by Windows)")
	os.Exit(2)
}

// openLog: service.log or worker.log in the store, never past logcap.Max
// (5 MB).
func openLog(st devkey.Store, name string) *log.Logger {
	lg, _ := openLogFile(st, name)
	return lg
}

func openLogFile(st devkey.Store, name string) (*log.Logger, *logcap.File) {
	f, err := logcap.Open(filepath.Join(st.Dir, name), logcap.Max)
	if err != nil {
		return log.New(os.Stderr, "", log.LstdFlags|log.Lmicroseconds), nil
	}
	return log.New(f, "", log.LstdFlags|log.Lmicroseconds), f
}

// frameLog: the per-frame diagnostic log, frames.log in the store (off by default).
// Appended to, never truncated: a worker that starts after a crash
// keeps the crashed session's lines. Each worker begins with an "S" line
// (Unix us, "worker-start", pid); past framelog.MaxFile the file is moved to
// frames.old.log first.
func frameLog(st devkey.Store, on bool, lg *log.Logger) *framelog.Log {
	if !on {
		return nil
	}
	f, rotated, err := framelog.OpenAppend(filepath.Join(st.Dir, "frames.log"), framelog.MaxFile)
	if err != nil {
		lg.Printf("frame log: %v", err)
		return nil
	}
	lg.Printf("frame log on: %s (appended; moved the old one aside: %v)", f.Name(), rotated)
	l := framelog.New(f)
	l.Line("S", framelog.Us(time.Now()), "worker-start", os.Getpid())
	return l
}

type kv []string

func (k *kv) String() string     { return strings.Join(*k, ",") }
func (k *kv) Set(v string) error { *k = append(*k, v); return nil }

func install(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	server := fs.String("server", "", "REQUIRED. our control address, e.g. 10.100.0.1:17839")
	device := fs.String("device", "", "REQUIRED. this device's id")
	gp := fs.String("grant-pub", "", "REQUIRED. the authorise step's public key (hex)")
	tf := fs.String("token-file", "", "REQUIRED. file holding the one-time enrol token (hex); deleted after reading")
	rp := fs.String("relay-pub", "", "the PRODUCT's install job: ingest's pinned key (hex). With it, -device is the tunnel id, the token file holds the job's enrol nonce, and the line PLSTREAM pub=... is printed")
	// No -store here: the service reads only the default
	// store, and uninstall removes only that one.
	dir := defaultStore()
	var opts kv
	fs.Var(&opts, "opt", "worker option k=v (repeatable)")
	_ = fs.Parse(args)
	if *rp != "" {
		installProduct(*server, *device, *gp, *rp, *tf, opts)
		return
	}
	if _, err := netip.ParseAddrPort(*server); err != nil || *device == "" || *tf == "" {
		log.Fatal("install: -server, -device, -grant-pub and -token-file are required")
	}
	if _, err := grant.ParseHex(*gp, 32); err != nil {
		log.Fatalf("install: -grant-pub: %v", err)
	}
	tb, err := os.ReadFile(*tf)
	if err != nil {
		log.Fatal(err)
	}
	_ = os.Remove(*tf)
	if _, err := grant.ParseHex(string(tb), pcctl.TokenLen); err != nil {
		log.Fatalf("install: the token file: %v", err)
	}
	if runtime.GOOS == "windows" {
		// The install root first, made the safe way (born with its
		// ACL, owner Administrators, in a closed parent); the store inside it.
		if err := devkey.PrepareRoot(); err != nil {
			log.Fatal(err)
		}
	}
	st := devkey.Store{Dir: dir}
	if err := st.Prepare(); err != nil {
		log.Fatal(err)
	}
	cfg := devkey.Config{Server: *server, Device: *device, Options: parseOpts(opts)}
	b, _ := json.MarshalIndent(cfg, "", " ")
	for name, data := range map[string][]byte{devkey.FileConfig: b, devkey.FileGrant: []byte(strings.TrimSpace(*gp) + "\n"), devkey.FileToken: tb} {
		if err := st.WritePublic(name, data); err != nil {
			log.Fatalf("install: %s: %v", name, err)
		}
	}
	exe, _ := os.Executable()
	dst, err := winsvc.Install(exe, []string{"service"})
	if err != nil {
		log.Fatalf("install: service: %v", err)
	}
	fmt.Printf("installed: service %s running %s; store %s. The service makes the device key itself and enrols with the token.\n", winsvc.Name, dst, dir)
	if _, err := os.Lstat(devkey.LegacyDir); err == nil {
		fmt.Printf("note: an older version's store is at %s; this build never reads it. \"streamer.exe uninstall\" removes it when it is provably ours.\n", devkey.LegacyDir)
	}
}

func parseOpts(in []string) map[string]string {
	m := map[string]string{}
	for _, o := range in {
		if k, v, ok := strings.Cut(o, "="); ok {
			m[k] = v
		}
	}
	return m
}

func options(args []string) {
	st := devkey.Store{Dir: defaultStore()}
	cfg, err := st.Config()
	if err != nil {
		log.Fatal(err)
	}
	if cfg.Options == nil {
		cfg.Options = map[string]string{}
	}
	for k, v := range parseOpts(args) {
		if v == "" {
			delete(cfg.Options, k)
		} else {
			cfg.Options[k] = v
		}
	}
	b, _ := json.MarshalIndent(cfg, "", " ")
	if err := st.WritePublic(devkey.FileConfig, b); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("options: %v (restart the service to use them)\n", cfg.Options)
}

func status() {
	st := devkey.Store{Dir: defaultStore()}
	state := winsvc.State()
	fmt.Printf("service: %s\n", state)
	// The product's update job swaps the exe only after this line says none (it never cuts a
	// session): "none" only when the service is not running, or the worker's own file says none.
	ss := "unknown"
	if b, err := st.Read(devkey.FileSession); state == "stopped" || state == "absent" {
		ss = "none"
	} else if err == nil {
		switch strings.TrimSpace(string(b)) {
		case "none":
			ss = "none"
		case "running":
			ss = "running"
		}
	}
	fmt.Printf("session: %s\n", ss)
	for _, f := range []string{devkey.FileKey, devkey.FileRelay, devkey.FileGrant, devkey.FileConfig, devkey.FileToken} {
		_, err := os.Stat(filepath.Join(st.Dir, f))
		fmt.Printf("%s: present=%v\n", f, err == nil)
	}
}

// uninstall: refuses to run from the installed copy, waits for the
// worker to be gone, removes, then READS BACK and prints one verdict line.
// Exit 0 only for CLEAN; 2 when only files Windows deletes at the next
// restart are left; 1 for anything else.
func uninstall() {
	checks, err := winsvc.Uninstall(defaultStore())
	if err != nil {
		fmt.Printf("uninstall refused or failed: %v\nNOT CLEAN: nothing was read back\n", err)
		os.Exit(1)
	}
	for _, c := range checks {
		fmt.Printf("  %s: %s\n", c.What, c.State)
	}
	code, line := winsvc.Verdict(checks)
	fmt.Println(line)
	os.Exit(code)
}

// agent: the worker's body. Make the key if there is none (SYSTEM-only), enrol
// once if no server key is pinned, then keep the control connection.
// sliceOpt: the h264_slices option. Absent = "one": ask the
// H.264 encoder for one slice per frame (one NAL unit, so a still frame is
// one packet, not ~15). "encoder" = leave the encoder's choice, as before
// this change; A/B measurements use it.
func sliceOpt(v string) string {
	if v == "encoder" {
		return ""
	}
	return "one"
}

// filesClient: the worker's files pipe to the service, nil without one.
var filesClient *xfer.Client

func agent(ctx context.Context, st devkey.Store, lg *log.Logger, dial func(context.Context, string) (net.Conn, error), svc streamer.PCService) {
	if inject.Available {
		// before the capture: per-monitor DPI awareness for the whole process;
		// without it the injector refuses pointer input
		if err := inject.Prepare(); err != nil {
			lg.Printf("input: per-monitor DPI awareness: %v (pointer input will be refused)", err)
		}
	}
	if err := st.Prepare(); err != nil {
		lg.Fatalf("store: %v", err)
	}
	cfg, err := st.Config()
	if err != nil {
		lg.Fatalf("config: %v", err)
	}
	server, err := netip.ParseAddrPort(cfg.Server)
	if err != nil {
		lg.Fatalf("config: server: %v", err)
	}
	priv, made, err := st.DeviceKey(true)
	if err != nil {
		lg.Fatalf("device key: %v", err)
	}
	if made {
		lg.Printf("device key made (public half %s)", hex.EncodeToString(priv.Public().(ed25519.PublicKey))[:16]+"...")
	}
	grantPub, err := st.ReadKey(devkey.FileGrant)
	if err != nil {
		lg.Fatalf("grant key: %v", err)
	}
	relayPub, err := st.ReadKey(devkey.FileRelay)
	var product *streamer.Product
	if cfg.Protocol == devkey.ProtocolProduct {
		// the product's install pinned the relay key and enrolled the device key through the job;
		// there is no network enrolment, and the made key is never replaced here
		if err != nil || made {
			lg.Fatalf("product install: no pinned relay key or no device key (%v); reinstall through ProxyLink", err)
		}
		product = &streamer.Product{Tunnel: cfg.Tunnel}
		if err := writeSessionState(st, false); err != nil { // a worker that crashed mid-session left "running"
			lg.Printf("session state: %v (status says running until a write succeeds: the update job waits)", err)
		}
	} else if err != nil {
		relayPub = enrol(ctx, st, lg, server, cfg.Device, priv)
	}
	runAgent(ctx, st, lg, dial, svc, cfg.Options, func(c *streamer.Config) {
		c.Server, c.Device, c.Priv, c.RelayPub, c.GrantPub, c.Product = server, cfg.Device, priv, relayPub, grantPub, product
		if cl, ok := svc.(*svcpipe.Client); ok && product != nil {
			cl.Apart = true
			c.SeatService = func(n uint16) streamer.SeatService { return cl.Seat(n) } // several people on one picture
		}
		c.OnSession = func(on bool) error { return writeSessionState(st, on) }
	})
}

// newMFH264: Windows' H.264 in this process. A variable for the tests: only Windows has one.
var newMFH264 = func(c media.EncoderConfig, o mfh264.Options) (media.Encoder, error) { return mfh264.New(c, o) }

// runAgent: the worker's body once it knows who it is. o: the worker options. who: sets the server, the
// device, the keys and the mode; the screen, the encoders and the input are the same for every mode.
func runAgent(ctx context.Context, st devkey.Store, lg *log.Logger, dial func(context.Context, string) (net.Conn, error), svc streamer.PCService,
	o map[string]string, who func(*streamer.Config)) {
	n := func(k string, def int) int {
		if v, err := strconv.Atoi(o[k]); err == nil {
			return v
		}
		return def
	}
	sw, sh := 1920, 1080
	if s := o["size"]; s != "" {
		fmt.Sscanf(s, "%dx%d", &sw, &sh)
	}
	capt := o["capture"]
	if capt == "" {
		capt = "auto"
	}
	fps := n("fps", 30)
	//	still_fps=N  a picture that does not change is sent again N times a second once it is sharp, without being
	//	             encoded (streamer/still.go). 0: it is encoded again at every turn, as up to 0.1.1
	stillFPS := max(0, n("still_fps", 15))
	// For a PC that encodes in software and is slow at it. Off unless the option is there.
	//	max_kpx=N    a screen with more than N thousand pixels is shown smaller (screen.Open, media.FitPixels)
	maxKpx := max(0, n("max_kpx", 0))
	if maxKpx > 0 {
		lg.Printf("slow PC option: max_kpx=%d", maxKpx)
	}
	mfo := mfh264.Options{SoftwareOnly: o["h264"] != "mf", BufferMs: n("h264_buffer_ms", 0), MinQP: uint32(n("h264_min_qp", 0)),
		MaxQP: uint32(n("h264_max_qp", 0)), RateMode: o["h264_rate_mode"], KeyAtKbps: n("h264_key_kbps", 0),
		OwnRC: o["h264_own_rc"] == "1", RCRiskPct: n("h264_rc_risk", 0), RCStartPct: n("h264_rc_start", 0), CutCapMs: n("h264_cap_ms", 0), CutMAD: float64(n("h264_cut_mad", 0)),
		Slices: sliceOpt(o["h264_slices"]), Threads: uint32(n("h264_threads", 0)),
		Logf: lg.Printf}
	// The hardware H.264 encoder runs in a child process
	// (enchost); a crash of NVIDIA's transform can then end only the child,
	// and the session goes on with the software encoder in the worker.
	// Off with enc_host=0 (the encoder in the worker, as before).
	useHost := runtime.GOOS == "windows" && !mfo.SoftwareOnly && o["enc_host"] != "0"
	hostBreaker := &enchost.Breaker{}
	var hostSpawn enchost.Spawn
	if useHost {
		exe, err := os.Executable()
		if err != nil {
			lg.Printf("encoder host: off (%v)", err)
			useHost = false
		} else {
			// Its own job, a restricted Low token,
			// its loader rule and the install folder.
			dll, derr := enchost.ParseDLLMode(o["enc_host_dll"])
			det, cerr := enchost.ParseConsole(o["enc_host_console"])
			// The default is low-desk, with A as its fallback when the
			// private desktop cannot be made (enchost.DefaultLaunch)
			launch, lerr := enchost.DefaultLaunch(o["enc_host_token"], det)
			if err := errors.Join(lerr, derr, cerr); err != nil {
				lg.Printf("encoder host: off (%v)", err)
				useHost = false
			} else {
				hostSpawn = enchost.HostSpawn(exe, []string{"encoder-host", "-dll=" + dll}, launch, lg.Printf)
				lg.Printf("encoder host: on (the hardware encoder runs in its own process: own job, token %s, dll %s)", launch, dll)
				// enc_host_probe=all (or a list of levels) runs one
				// probe child per level at the worker's start, in THIS
				// session, before any session can start.
				if pl, perr := enchost.ParseProbeLevels(o["enc_host_probe"]); perr != nil {
					lg.Printf("encoder host probe: not run (%v)", perr)
				} else if len(pl) > 0 {
					runProbes(dll, st.Dir, pl, lg.Printf)
				}
			}
		}
	}
	openH264 := func(c media.EncoderConfig) (media.Encoder, error) {
		if !useHost {
			return newMFH264(c, mfo)
		}
		soft := mfo
		soft.SoftwareOnly = true
		return enchost.New(c, enchost.Config{Spawn: hostSpawn, Opt: mfo, Logf: lg.Printf, Breaker: hostBreaker,
			Fallback: func(c media.EncoderConfig) (media.Encoder, error) { return mfh264.New(c, soft) }, FallbackDoing: mfh264.Doing})
	}
	// vp8_keys=1, with motion: smaller key frames, sharp where the pointer is first (vp8enc/keyplan.go)
	vp8Keys := opt(o, "vp8_keys", vp8KeysDefault) == "1"
	mem := &memory{now: time.Now, logf: lg.Printf}
	if !supportBuild { // a support session leaves nothing on the PC
		mem.read = func() ([]byte, error) { return st.Read(devkey.FileEncoder) }
		mem.write = func(b []byte) error { return st.ReplacePublic(devkey.FileEncoder, b) }
	}
	mem.load()
	openVP8 := func(c media.EncoderConfig, motion bool) (media.Encoder, error) {
		e, err := vp8enc.New(c)
		if err != nil {
			return nil, err
		}
		if motion {
			e.SetMotion(lg.Printf)
			if o["vp8_key_log"] == "1" { // it measures each picture after a key frame: for tests
				e.LogKeys()
			}
			if vp8Keys {
				e.SetSharp()
			}
		}
		return e, nil
	}
	// move_fps=N: while the screen changes, so many pictures a second at most. Not there: with VP8 with motion what
	// the PC can afford (streamer/move.go), with H.264 no limit. 0: no limit.
	moveFPS := n("move_fps", 0)
	if _, ok := o["move_fps"]; ok && moveFPS <= 0 {
		moveFPS = -1
	}
	var lastEnc media.Encoder
	var lastScreen atomic.Pointer[screen.Source] // the newest session's; the readiness check asks for it too
	// The lines NewSource and NewEncoder write on the capture thread: the watchdog sees a blocked log as
	// a log, not as an open that hangs.
	var openAt doing.Mark
	openLogf := openAt.Log(lg.Printf)
	var nudge func() error
	if inject.Available {
		nudge = inject.Nudge
	}
	acfg := streamer.Config{
		FPS: fps, StartBps: n("start", 1500) * 1000, MinBps: n("min", 150) * 1000, MaxBps: n("max", 4000) * 1000,
		RefreshPeriod: n("refresh", 60), KeyMaxBytes: n("keymax", 30000), PacerBurst: n("burst", 3), StillFPS: stillFPS, MoveFPS: moveFPS,
		Repair: vp8Keys && opt(o, "vp8_repair", vp8RepairDefault) == "1", // needs a server that knows it: streamer.Config
		Logf:   lg.Printf, Dial: dial, Frames: frameLog(st, o["frame_log"] == "1", lg),
		Service: svc, FilesDesktop: capture.FilesDesktopName, // the session's lock state AND the input desktop
		EncoderUsed:  mem.used,
		SourceDoing:  doing.Latest(capture.Doing, openAt.Get),
		EncoderDoing: doing.Latest(enchost.Doing, mfh264.Doing, openAt.Get),
		NewSource: func() (streamer.FrameSource, error) {
			if m, ok := strings.CutPrefix(capt, "synth-"); ok {
				return synth.NewSource(sw, sh, fps, m), nil
			}
			// Only here, so only after a grant verified: the display is on while a technician is
			// connected, and Windows may switch it off again when the session closes the source.
			openAt.Set("waking the display")
			s, err := screen.Open(capt, 0, maxKpx*1000, func() func() { return awake.Hold(openLogf, lg.Printf, nudge) })
			if err != nil {
				return nil, err
			}
			lastScreen.Store(s)
			x := s.Stats()
			openLogf("capture: path %s, desktop %q, adapter %q, in system memory %v, last error %q", x.Path, x.Desktop, x.Adapter, x.InSystemMemory, x.LastError)
			if v := s.Screen(); v.OK {
				openLogf("capture: %d screens listed (Windows counts %d monitors), screen %d shown, the main one: %v", len(v.List), v.Monitors, v.Shown, v.Main)
			}
			return s, nil
		},
		NewEncoder: func(pref byte, c media.EncoderConfig) (media.Encoder, error) {
			var pic *capture.Stats
			if sc := lastScreen.Load(); sc != nil {
				st := sc.Stats()
				pic = &st
			}
			ch := chooseEncoder(o, pref, pic, mem.avoid())
			open := func(vp8 bool) (media.Encoder, error) {
				if vp8 {
					return openVP8(c, ch.motion)
				}
				mem.begins()
				e, err := openH264(c)
				if err != nil {
					mem.notOpened()
				}
				return e, err
			}
			e, err := open(ch.vp8)
			if err != nil && ch.other {
				ch.why += fmt.Sprintf("; the first choice did not open (%v)", err)
				e, err = open(!ch.vp8)
			}
			if err == nil {
				lastEnc = e
				openLogf("encoder: %s %dx%d@%d (server asked %d), because: %s", e.Name(), c.W, c.H, c.FPS, pref, ch.why)
			}
			return e, err
		},
	}
	who(&acfg)
	if acfg.Product != nil {
		acfg.HasConsole = capture.HasConsole // a support worker's is set by streamer.New
	}
	if inject.Available {
		acfg.NewInjector = inject.New
		acfg.ClipSeq = inject.ClipSequence // the proof that a Ctrl+C copied (never the clipboard's content)
		acfg.SecureDesktops = inject.SecureDesktops
	}
	if keyprobe.Available { // the key log's field: is the focused element a password field (20 ms)
		kp := keyprobe.New(keyprobe.Windows, keyprobe.Limit)
		defer kp.Close()
		acfg.KeyField = kp
	}
	if filesClient != nil { // never a typed nil in the interface
		acfg.Files = filesClient
	}
	// Device signals (packages pcready, pcstatus): what this PC says of itself in every
	// keep-alive. Product installs and support sessions; the three checks read no pixel of the screen.
	var ready *pcready.Tracker
	if acfg.Product != nil || acfg.Support != nil {
		ready = pcready.New(readyChecks(svc, acfg.NewEncoder, mem.used, fps, acfg.StartBps))
		ready.Logf = lg.Printf
		// A proved session also clears the service's count of hung workers
		if p, ok := svc.(interface{ SessionProved() }); ok {
			ready.Proved = p.SessionProved
		}
		acfg.Ready = ready
	}
	a, err := streamer.New(acfg)
	if err != nil {
		lg.Fatal(err)
	}
	// The console went to another session: what this worker holds is let go and its session ends in good
	// order, then the process ends. The service ends it if that takes longer (winsvc.LeaveWait).
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	if c, ok := svc.(interface{ Leave() <-chan struct{} }); ok {
		go func() {
			select {
			case <-ctx.Done():
				return
			case <-c.Leave():
			}
			lg.Printf("worker: the console went to another session: leaving")
			a.Leave(winsvc.LeaveWait)
			stop()
			// The end is said and the keys are up. What may still take seconds while Windows changes the
			// console is the graphics libraries' own shutdown, and nobody needs it: this process goes now.
			time.Sleep(leaveTidy)
			lg.Printf("worker: left (without waiting for the rest)")
			if p, err := os.FindProcess(os.Getpid()); err == nil {
				_ = p.Kill()
			}
		}()
	}
	if ready != nil {
		ready.Busy = a.InSession
		go ready.Run(ctx)
	}
	build := "view only"
	if inject.Available {
		build = "input"
	}
	lg.Printf("streamer (%s, shape B): dials %s as %q; listens on nothing", build, acfg.Server, acfg.Device)
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		var seen uint64
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			c := &a.C
			lg.Printf("agent: connected %v, dials %d, up %d, handshake failed %d, starts %d, grants refused %d, sessions %d",
				a.Connected(), c.Dials.Load(), c.Connected.Load(), c.HandshakeFailed.Load(), c.Starts.Load(), c.GrantRefused.Load(), c.Sessions.Load())
			if s := a.LastStats(); s != nil && s.Frames != seen {
				seen = s.Frames
				b, _ := json.Marshal(s)
				lg.Printf("session: %s", b)
				if sc := lastScreen.Load(); sc != nil {
					b, _ = json.Marshal(sc.Stats())
					lg.Printf("capture: %s", b)
				}
				switch m := lastEnc.(type) {
				case *mfh264.Encoder:
					b, _ = json.Marshal(m.Stats())
					lg.Printf("mf encoder: %s", b)
				case *enchost.Client:
					b, _ = json.Marshal(m.Stats())
					lg.Printf("encoder host: %s (after Close so far: clean %d, crashed %d, close error %d, other exit %d, killed %d)", b,
						enchost.Exits.Clean.Load(), enchost.Exits.Crashed.Load(), enchost.Exits.CloseErr.Load(),
						enchost.Exits.Other.Load(), enchost.Exits.Killed.Load())
				}
			}
		}
	}()
	_ = a.Run(ctx)
}

// opt: a worker option, or what the build says when it is not there.
func opt(o map[string]string, k, def string) string {
	if v, ok := o[k]; ok {
		return v
	}
	return def
}

// leaveTidy: what the agent gets to return by itself once Leave is through (the status file's last write).
const leaveTidy = 200 * time.Millisecond

// readyChecks: pcready's three questions on a real PC.
//   - Service: the service's own answer on the worker's pipe (how many times in a row the worker ended quickly, its
//     healthy mark). A worker with no pipe (`run`, or a service that did not hand one over) has
//     nobody to ask and is never ready.
//   - Console: capture.ConsoleReady (in the active console session, the input desktop opens).
//   - Encoder: the session's own NewEncoder on synthetic pictures (never the screen), one
//     encoded frame, thrown away.
func readyChecks(svc streamer.PCService, newEnc func(byte, media.EncoderConfig) (media.Encoder, error), used func(streamer.EncoderUse), fps, startBps int) pcready.Checks {
	c := pcready.Checks{Console: capture.ConsoleReady}
	if h, ok := svc.(interface {
		Health() (uint8, uint16, uint8, error)
	}); ok {
		c.Service = h.Health
	}
	src := synth.NewSource(pcready.ProbeW, pcready.ProbeH, fps, "video")
	var enc media.Encoder // the check's; one check runs at a time
	probe := pcready.EncoderProbe(
		func(ec media.EncoderConfig) (media.Encoder, error) {
			e, err := newEnc(0, ec)
			if err == nil {
				enc = e
			}
			return e, err
		},
		func() (*media.Frame, error) { return src.Next(0) },
		media.EncoderConfig{W: pcready.ProbeW, H: pcready.ProbeH, FPS: fps, BitrateBps: startBps * 9 / 10})
	c.Encoder = func() error {
		enc = nil
		err := probe()
		if enc == nil {
			return err
		}
		u := streamer.EncoderUse{Codec: enc.Codec(), Over: true}
		if err != nil {
			u.Fault = err.Error()
		}
		used(u)
		if err != nil && u.Codec == media.H264 {
			return probe() // a session would get VP8 now
		}
		return err
	}
	return c
}

// runProbes: one probe child per level through the encoder host's own
// spawner (enchost.HostSpawn), so it meets exactly what a real child meets.
func runProbes(dll, store string, levels []enchost.Launch, logf func(string, ...any)) {
	logf("encoder host probe: levels %v (each: token, window station and desktop, Media Foundation)", levels)
	enchost.RunProbes(levels, func(l enchost.Launch) enchost.Spawn {
		return enchost.ProbeSpawn(dll, store, l, logf)
	}, logf, 0)
}

// encoderHost is the child the worker starts for the hardware encoder
// (enchost). stdin and stdout carry the worker's messages and nothing else;
// stderr is its log, which the worker copies into worker.log. It opens no
// file, socket or pipe of its own. A native crash leaves one line (crashlog)
// and ends only this process.
func encoderHost(args []string) {
	lg := log.New(os.Stderr, "", log.Lmicroseconds)
	fs := flag.NewFlagSet("encoder-host", flag.ContinueOnError)
	dllArg := fs.String("dll", "strict", "loader rule: strict or policy")
	probe := fs.Bool("probe", false, "report each step, encode a few pictures, exit (enchost/probe.go)")
	probeStore := fs.String("probe-store", "", "the store folder whose key file the probe opens (never reads)")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	// Before anything loads a DLL by name. Fails closed.
	dll, err := enchost.ParseDLLMode(*dllArg)
	if err == nil {
		err = enchost.HardenLoader(dll)
	}
	if err != nil {
		lg.Printf("loader rule %q: NOT set: %v; not encoding", *dllArg, err)
		os.Exit(2)
	}
	lg.Printf("loader rule: %s; token: %s", dll, enchost.TokenReport())
	if *probe {
		os.Exit(probeChild(lg, *probeStore))
	}
	if err := crashlog.Install(os.Stderr); err != nil {
		lg.Printf("crash line: NOT armed: %v", err)
	}
	err = enchost.Serve(os.Stdin, os.Stdout, func(c media.EncoderConfig, raw json.RawMessage) (media.Encoder, func() any, error) {
		var o mfh264.Options
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, nil, err
		}
		o.Logf = lg.Printf
		e, err := mfh264.New(c, o)
		if err != nil {
			return nil, nil, err
		}
		lg.Printf("encoder: %s (%s)", e.Name(), e.Stats().FriendlyName)
		return e, func() any { return e.Stats() }, nil
	})
	if err != nil {
		lg.Printf("ended: %v", err)
		os.Exit(1)
	}
	lg.Printf("ended")
	os.Exit(0)
}

func enrol(ctx context.Context, st devkey.Store, lg *log.Logger, server netip.AddrPort, device string, priv ed25519.PrivateKey) ed25519.PublicKey {
	for ctx.Err() == nil {
		tb, err := st.Read(devkey.FileToken)
		if err != nil {
			lg.Fatalf("enrol: no server key is pinned and no enrol token is present: %v", err)
		}
		tok, err := grant.ParseHex(string(tb), pcctl.TokenLen)
		if err != nil {
			lg.Fatalf("enrol: token: %v", err)
		}
		c, err := net.DialTimeout("tcp4", server.String(), 5*time.Second)
		if err == nil {
			var rp ed25519.PublicKey
			rp, err = pcctl.Enrol(c, device, priv, tok)
			c.Close()
			if err == nil {
				if err := st.WritePublic(devkey.FileRelay, []byte(hex.EncodeToString(rp)+"\n")); err != nil {
					lg.Fatalf("enrol: pin: %v", err)
				}
				_ = st.Remove(devkey.FileToken)
				lg.Printf("enrolled with %s; server key pinned (%s...); token deleted", server, hex.EncodeToString(rp)[:16])
				return rp
			}
		}
		lg.Printf("enrol: %v (again in 10 s)", err)
		if errors.Is(err, pcctl.ErrHandshake) {
			time.Sleep(10 * time.Second)
		} else {
			time.Sleep(5 * time.Second)
		}
	}
	os.Exit(1)
	return nil
}

// noService: a worker without its pipe to the service. Its notice "fails",
// so no session starts; nothing else is possible either.
type noService struct{}

func (noService) SessionStart([grant.NonceLen]byte, [grant.BoxLen]byte, string, []byte) string {
	return "failed"
}
func (noService) SessionEnd(bool) {}
func (noService) Renew([grant.NonceLen]byte, [grant.BoxLen]byte, []byte) input.Result {
	return input.NotInThisBuild
}
func (noService) SAS() input.Result                           { return input.NotInThisBuild }
func (noService) SASPolicy() string                           { return "unknown" }
func (noService) Lock() input.Result                          { return input.NotInThisBuild }
func (noService) ClipPut([]uint16) input.Result               { return input.NotInThisBuild }
func (noService) ClipFiles(byte, uint32, uint32) input.Result { return input.NotInThisBuild }
func (noService) ClipGet() ([]uint16, uint32, input.Result)   { return nil, 0, input.NotInThisBuild }

// installProduct: `streamer.exe install` as the PRODUCT's install job runs it (StreamInstallPs,
// "THE BINARY'S CONTRACT"): -server A:P -device <tunnel id> -grant-pub HEX -relay-pub HEX
// -token-file F. Run as C:\Program Files\ProxyLink Stream\streamer.exe, in the folder the job made
// and locked; the service is created on THIS path (nothing is copied). F holds the job's enrol
// nonce: read and deleted first. The device key is made here, in the store (SYSTEM only), and the
// one line PLSTREAM pub=... sig=... (pcenrol) is printed only after the service exists: exit 0 with
// the line, anything else is a failure the job reports as install-failed.
func installProduct(server, device, gp, rp, tf string, opts kv) {
	nonce, nerr := pcenrol.ReadNonceFile(tf) // deleted whatever it holds
	if nerr != nil {
		log.Fatalf("install: %v", nerr)
	}
	if _, err := netip.ParseAddrPort(server); err != nil {
		log.Fatalf("install: -server: %v", err)
	}
	tunnel, err := pcenrol.ParseTunnel(device)
	if err != nil {
		log.Fatal(err)
	}
	gpk, err := grant.ParseHex(gp, ed25519.PublicKeySize)
	if err != nil {
		log.Fatalf("install: -grant-pub: %v", err)
	}
	rpk, err := grant.ParseHex(rp, ed25519.PublicKeySize)
	if err != nil {
		log.Fatalf("install: -relay-pub: %v", err)
	}
	if !pcenrol.VersionRE.MatchString(pcenrol.Version) {
		log.Fatalf("install: this build has no release version (%q): it cannot enrol", pcenrol.Version)
	}
	// The job made and locked the root; the store is made inside it, never the root re-permissioned.
	st := devkey.Store{Dir: defaultStore()}
	if err := st.Prepare(); err != nil {
		log.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(st.Dir, devkey.FileKey)); err == nil {
		log.Fatal("install: a device key is already in the store; a first install finds nothing (uninstall first)")
	}
	priv, _, err := st.DeviceKey(true)
	if err != nil {
		log.Fatalf("install: device key: %v", err)
	}
	defer clear(priv) // (log.Fatalf below exits: the process ends with it)
	// From here every failure deletes the key this install just made. It was
	// never enrolled (the line is printed last), so nothing points at it; a retry still meets the
	// job's own refused-present (the folder exists) and the uninstall job is the way back.
	fail := func(format string, a ...any) {
		_ = st.Remove(devkey.FileKey)
		log.Fatalf(format, a...)
	}
	cfg := devkey.Config{Server: server, Device: streamer.ProductDeviceID(tunnel), Tunnel: tunnel, Protocol: devkey.ProtocolProduct, Options: parseOpts(opts)}
	b, _ := json.MarshalIndent(cfg, "", " ")
	for name, data := range map[string][]byte{devkey.FileConfig: b, devkey.FileGrant: []byte(hex.EncodeToString(gpk) + "\n"),
		devkey.FileRelay: []byte(hex.EncodeToString(rpk) + "\n"), devkey.FileSession: []byte("none\n")} {
		if err := st.WritePublic(name, data); err != nil {
			fail("install: %s: %v", name, err)
		}
	}
	line, err := pcenrol.Line(priv, tunnel, nonce, pcenrol.Version, buildCaps())
	if err != nil {
		fail("install: %v", err)
	}
	exe, _ := os.Executable()
	if _, err := winsvc.InstallInPlace(exe, []string{"service"}); err != nil {
		fail("install: service: %v", err)
	}
	fmt.Println(line)
}

// buildCaps: what this build carries (never probed at install: no session exists yet).
func buildCaps() pcenrol.Caps {
	if runtime.GOOS == "windows" {
		return pcenrol.Caps{Encoders: []string{"h264-mf", "vp8"}, Capture: "dxgi"}
	}
	return pcenrol.Caps{Encoders: []string{"vp8"}}
}

// writeSessionState: the worker's word for `status` (product's update job), written atomically:
// an error on "running" refuses the session (streamer.Config.OnSession).
func writeSessionState(st devkey.Store, on bool) error {
	w := "none\n"
	if on {
		w = "running\n"
	}
	return st.ReplacePublic(devkey.FileSession, []byte(w))
}

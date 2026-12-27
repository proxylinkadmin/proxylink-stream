// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"context"
	"math"
	"sync"
	"time"
)

// The picture comes first, files take the rest, and files still
// PROGRESS.
//
// The objection to the first version was that its floors (files 256 kbit/s + the picture
// 1 Mbit/s) could add up past what the line carries, and then the picture
// froze. Its cure, "the file floor is 0 and files get the estimate minus the
// picture's WANT", starved files on a test PC: on a still
// screen the picture SENDS 100-300 kbit/s, so the controller's estimate
// fell to its floor (one queue spike, cut to 0.85 x what the picture alone
// delivered) and never rose again (app-limited), and floor 800k minus want
// 1.5M left files 0 for ten minutes. The rule now:
//
//   - the picture keeps its own floor, PictureFloor (never above its want);
//     files get a floor of their own, FileFloor, whenever a transfer runs;
//   - FLOORS NEVER ADD PAST THE LINE: the file floor is at most
//     estimate - the picture's floor. When the line cannot carry both floors,
//     THE PICTURE WINS ("the picture must not freeze";
//     only "Files first" lets files take the picture's share). With the
//     controller's own floor (800k) above PictureFloor + FileFloor (756k),
//     both floors fit on every estimate the controller can give, so files
//     only lose their floor to loss (next point) or a smaller floor setting;
//   - above the floors, files get what the picture does not USE: the picture
//     is reserved what it sent in the last moment x Headroom + Margin (never
//     under its floor, never over its want), files get the estimate minus that
//     reserve minus Margin, and the picture is told the estimate minus files.
//     A screen that starts to move grows its reserve by x Headroom per step
//     (100 ms), so files yield within about a second;
//   - on loss or rising delay the file rate is cut first (halved per lossy
//     step, below 1/64 to 0: a pause), the picture only once files are at 0;
//     after a pause files come back only once the line held for Hold, and
//     after a LOSSY pause additively from 0 (the cut does not rise while
//     paused; a lossy step inside the Hold restarts it);
//   - "Files first" (a toolbar choice for one transfer) is the only way files
//     take the picture's share: the picture's floor drops to FilesFirstFloor,
//     files get the rest;
//   - picture + files never exceed the estimate (Split's invariant, tested on
//     every input).
//
// The estimate is of the WHOLE wg0 flow (the WireGuard tunnel is one UDP flow
// through the site's shallow queue), so pointer shapes and file bytes are in
// the same budget as the picture, and the controller counts file bytes as
// sent (ratectl.UpdateShared): files waiting are not an idle line.

const (
	Margin          = 150_000 // bits/s kept free above the picture's reserve
	Hold            = 3 * time.Second
	FilesFirstFloor = 300_000
	MinFileRate     = 64_000  // below this, files pause rather than trickle
	PictureFloor    = 500_000 // the picture's floor while a transfer runs
	FileFloor       = 256_000 // the files' floor while a transfer runs (the first version's figure), under the line
	Headroom        = 1.5     // the picture's reserve over what it sent
	// PictureFirstRoom: while a transfer runs the picture's want
	// is the estimate minus this, between the configured want (1.5M) and
	// the picture's own ceiling (Max): on a line with room the picture keeps
	// what it needs to stay smooth (a test PC at 3440x1440 needs about 4.3M for
	// 28 fps, and told 1.5M it made 10 fps for a whole transfer beside a
	// 20M+ estimate), and files take what is left above the picture's actual
	// use. Under want + PictureFirstRoom (a tight line, a 3 Mbit/s line) the split
	// is as before.
	PictureFirstRoom = 2_000_000
)

// PictureCap (after a measurement on a 3 Mbit/s line): how far
// the picture's want may grow while a transfer runs, by the picture's OWN
// direction (PC -> relay -> viewer). The controller's estimate is of the
// whole flow, and an upload's measured bytes lift it on the OTHER
// direction's proof (relay -> PC): on a 3 Mbit/s line lines it read 4.9M, and
// estimate - PictureFirstRoom told the picture 2.9M on a 3M uplink. So the
// want also stays under this cap: it starts at what the picture's direction
// proved (ratectl PictureProven: what the picture ALONE held busy), falls to
// 0.85 x what the picture delivered when a leg reads congestion, and rises
// again only toward that proof, at most Rise a second (the picture's own
// IncreasePerSec, 0 = 8%). It never rises by itself: an earlier rule's 50% a second
// while the picture used 80% of the cap told 2.1-2.5M on a 3M uplink,
// and its stall froze the picture for 4 s. Never under the
// configured want (the older rule).
//
// FREE mode. When the picture's proof is
// NOT stopped by its own line (ratectl PictureLineStopped false: it was made
// on a still screen, or it reached Max), it says nothing about the line, and
// "never rise by itself" kept a screen that began to move mid-upload at the
// configured want (1.5M, 11 fps on a test PC) for the whole transfer although
// its legs read quiet. In free mode the cap PROBES the picture's own
// direction: it rises FreeRise a second (0 = 50%, the controller's probe)
// while the legs read quiet and the picture uses most of it (FreeUse), and
// falls to 0.85 x delivered on leg congestion, as before (the controller
// then marks the line, and the rule above takes over). Never over pictureMax.
//
// WHETHER free mode may run is the relay's freeGate
// (never the whole flow's estimate beside an upload). A free cap rises only
// on legs that were read (no reading is not quiet), and a reading in the
// LowMs..HighMs band, while the cap is above what the picture has proven,
// takes it to 0.85 x delivered like congestion does: the probe stops at its
// first reading that is not quiet (on proven ground the band holds).
type PictureCap struct {
	Rise     float64
	FreeRise float64

	mu   sync.Mutex
	on   bool
	cap  float64
	last time.Time
}

// Step: active = a transfer runs (the cap starts from proven when one
// begins); proven is the picture's own direction's proof; legsQuiet /
// legOver are the controller's last reading of the legs; used is what the
// picture delivered.
func (p *PictureCap) Step(now time.Time, active bool, proven, want, pictureMax, used int, legsQuiet, legOver bool) int {
	return p.StepFree(now, active, proven, want, pictureMax, used, legsQuiet, legOver, true, !legsQuiet, false)
}

// Reprobe: the picture's line, found in this transfer, was
// forgotten (ratectl PicReprobe): the probe starts again from the
// configured want, never from the old proof at once.
func (p *PictureCap) Reprobe(want int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.on {
		p.cap = float64(want)
	}
}

// FreeUse: the share of the cap the picture must send for a free
// cap to rise (an encoder held back by what it is told sends about all of
// it: the NVENC of a test PC 1.6-1.7M told 1.59M).
const FreeUse = 0.8

// StepFree: Step, with free = the picture's proof is not its
// line's (ratectl PictureLineStopped false): the cap probes (see the type).
//
// LegsRead = every leg had a reading in the last step.
// A free cap rises only on legs that were READ and not loud (under
// LowMs, or inside the leg's own level of jitter; with no level known that is
// "quiet"; legsQuiet alone is also true with no reading at all), and while it is above what the picture
// has proven any LOUD reading (legsLoud: in the LowMs..HighMs band or above
// and over the leg's own level, ratectl.PicOwnMargin) takes it to
// 0.85 x delivered: before, the probe held in the band and the picture could
// sit at its line for seconds.
func (p *PictureCap) StepFree(now time.Time, active bool, proven, want, pictureMax, used int, legsQuiet, legOver, legsRead, legsLoud, free bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !active {
		p.on = false
		return pictureMax
	}
	if !p.on {
		p.on, p.last = true, now
		p.cap = float64(min(max(proven, want), pictureMax))
	}
	dt := now.Sub(p.last).Seconds()
	p.last = now
	rise := p.Rise
	if rise <= 0 {
		rise = 0.08
	}
	freeRise := p.FreeRise
	if freeRise <= 0 {
		freeRise = 0.5
	}
	switch {
	case legOver:
		p.cap = min(p.cap, 0.85*float64(used))
	case free && legsRead && legsLoud && p.cap > float64(max(want, proven)):
		// the probe is past what the picture has proven: its first LOUD
		// reading stops it (a reading in the band that stands
		// out of the leg's own level, ratectl LastLegsLoud; a band reading
		// that does not is the line's own jitter and the probe goes on). On proven ground the band holds.
		p.cap = min(p.cap, 0.85*float64(used))
	case free && legsRead && !legsLoud && float64(used) >= FreeUse*p.cap:
		p.cap = min(float64(pictureMax), p.cap*math.Pow(1+freeRise, dt))
	}
	if free {
		// a free cap is the probe itself: no proof bounds it (it is not the line's)
		p.cap = max(min(p.cap, float64(pictureMax)), float64(want))
		return int(p.cap)
	}
	switch {
	case legsQuiet && p.cap < float64(proven):
		p.cap = min(float64(proven), p.cap*math.Pow(1+rise, dt))
	}
	p.cap = max(min(p.cap, float64(pictureMax), max(float64(proven), float64(want))), float64(want))
	return int(p.cap)
}

// PictureWantFor: the picture's want while a transfer runs, for an
// estimate: estimate - PictureFirstRoom, never under want, never over
// pictureMax (the PC is never told more than Max).
func PictureWantFor(estimate, want, pictureMax int) int {
	w := estimate - PictureFirstRoom
	if w > pictureMax {
		w = pictureMax
	}
	if w < want {
		w = want
	}
	return w
}

// Split shares one estimate between the picture and files.
type Split struct {
	FilesFirst bool

	mu        sync.Mutex
	init      bool
	cut       float64 // multiplicative cap on files after loss, 1 = none, 0 = paused
	heldSince time.Time
	paused    bool
	// floorLost: files may go under their floor only after the
	// controller said the whole flow cannot hold (starved); it is set by a
	// starved lossy step and cleared once files are back at their floor
	// with no loss (they come back additively).
	floorLost bool
	// ceil: the files' ceiling from a full upload path,
	// 0 = none.
	ceil int
}

// Allocate returns the picture's and the files' rate for this moment.
// pictureUsed: what the picture SENT in the last moment (bits/s; the PC leg's
// delivered rate), 0 when not known (then the picture is reserved its want,
// the rule above the floors). lossy: the controller saw loss or rising
// delay in the last interval.
func (s *Split) Allocate(now time.Time, estimate, pictureWant, pictureUsed int, lossy bool) (picture, files int) {
	return s.allocate(now, estimate, pictureWant, pictureUsed, lossy, true, false)
}

// AllocateFlow: as Allocate, and FILES NEVER GET LESS THAN THEIR
// FLOOR (FileFloor, itself never past the line: the picture's floor wins)
// unless the controller said the flow is starved (ratectl LastStarved:
// congestion with the target already at its floor, a
// line that carries less than the floors, or a severe upload queue). Loss
// and rising delay still cut the files' share ABOVE their floor first;
// a ramping upload's early readings (a test PC: files given 83-140
// kbit/s for 11 s) no longer take the floor away.
func (s *Split) AllocateFlow(now time.Time, estimate, pictureWant, pictureUsed int, lossy, starved bool) (picture, files int) {
	return s.allocate(now, estimate, pictureWant, pictureUsed, lossy, starved, true)
}

// AllocateFlowCeil: as AllocateFlow, with a ceiling on
// the files' share from a congested upload path (ratectl FilesCeil, 0 =
// none): files never get more than it, and never less than their floor
// unless starved (that is still `starved`'s alone).
func (s *Split) AllocateFlowCeil(now time.Time, estimate, pictureWant, pictureUsed int, lossy, starved bool, ceil int) (picture, files int) {
	s.mu.Lock()
	s.ceil = ceil
	s.mu.Unlock()
	return s.allocate(now, estimate, pictureWant, pictureUsed, lossy, starved, true)
}

func (s *Split) allocate(now time.Time, estimate, pictureWant, pictureUsed int, lossy, starved, keepFloor bool) (picture, files int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !keepFloor {
		s.floorLost = true // Allocate: the earlier rule
	} else if lossy && starved {
		s.floorLost = true
	}
	if !s.init {
		s.init, s.cut = true, 1
	}
	if estimate < 0 {
		estimate = 0
	}
	if pictureWant < 0 {
		pictureWant = 0
	}
	// One lossy step halves the cut; the halving is per controller step, and
	// the controller decides down at most once per HoldDecrease, so it is in
	// effect once per HoldDecrease. A lossy step while paused
	// restarts the Hold. The cut does NOT rise while paused (it rose 0.05 a step through the 3 s Hold and files came back at
	// the full rate); after a lossy pause it starts again from 0.05.
	if lossy {
		s.cut /= 2
		if s.cut < 1.0/64 {
			s.cut = 0
		}
		if s.paused {
			s.heldSince = time.Time{}
		}
	} else if s.cut < 1 && !s.paused {
		s.cut += 0.05 // additive return
		if s.cut > 1 {
			s.cut = 1
		}
	}
	if s.FilesFirst {
		picture = min(pictureWant, FilesFirstFloor, estimate)
		files = int(float64(estimate-picture) * s.cut)
		if files < MinFileRate {
			files = 0
		}
		return picture, files
	}
	floor := min(PictureFloor, pictureWant)
	reserve := pictureWant
	if pictureUsed > 0 {
		reserve = max(floor, min(pictureWant, int(float64(pictureUsed)*Headroom)+Margin))
	}
	rest := estimate - reserve - Margin
	fileFloor := min(FileFloor, estimate-floor) // floors never add past the line; the picture's wins
	avail := max(rest, fileFloor)
	if avail < MinFileRate {
		s.paused, s.heldSince = true, time.Time{}
		return min(pictureWant, estimate), 0
	}
	if s.cut == 0 && !s.paused && s.floorLost {
		s.paused, s.heldSince = true, time.Time{}
	}
	if s.paused {
		if s.heldSince.IsZero() || lossy {
			s.heldSince = now
		}
		if now.Sub(s.heldSince) < Hold {
			return min(pictureWant, estimate), 0
		}
		s.paused = false
		if s.cut == 0 {
			s.cut = 0.05 // additively from 0
		}
	}
	files = int(float64(avail) * s.cut)
	if keepFloor && s.ceil > 0 {
		files = min(files, s.ceil)
	}
	if keepFloor {
		if !s.floorLost {
			files = max(files, fileFloor)
		} else if !lossy && files >= fileFloor {
			s.floorLost = false // back at the floor additively: it holds again
		}
	}
	if files < MinFileRate {
		files = 0
	}
	picture = min(pictureWant, estimate-files)
	return picture, files
}

// Limiter paces bytes at a rate (bits/s) with a small burst, so TCP is app
// limited and never sends a large burst into a shallow queue (a measured lesson:
// one greedy TCP flow got about 2.6 Mbit/s, PACED UDP at 8 Mbit/s lost 0.5%).
// Rate 0 pauses.
type Limiter struct {
	mu     sync.Mutex
	rate   int // bits/s
	tokens float64
	last   time.Time
	burst  float64
	wake   chan struct{}
}

func NewLimiter(bps int) *Limiter {
	return &Limiter{rate: bps, burst: 2 * DataMsg, wake: make(chan struct{}, 1)}
}

func (l *Limiter) SetRate(bps int) {
	l.mu.Lock()
	l.rate = bps
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *Limiter) Rate() int { l.mu.Lock(); defer l.mu.Unlock(); return l.rate }

// Wait blocks until n bytes may be sent.
func (l *Limiter) Wait(ctx context.Context, n int) error {
	for {
		l.mu.Lock()
		now := time.Now()
		if l.last.IsZero() {
			l.last = now
		}
		l.tokens += now.Sub(l.last).Seconds() * float64(l.rate) / 8
		l.last = now
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		if l.rate > 0 && l.tokens >= float64(n) || l.rate > 0 && float64(n) > l.burst && l.tokens >= l.burst {
			l.tokens -= float64(n)
			l.mu.Unlock()
			return nil
		}
		var d time.Duration
		if l.rate > 0 {
			d = time.Duration((float64(n) - l.tokens) * 8 / float64(l.rate) * float64(time.Second))
			if d < time.Millisecond {
				d = time.Millisecond
			}
		} else {
			d = time.Second
		}
		l.mu.Unlock()
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-l.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

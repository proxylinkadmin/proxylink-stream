// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

func TestShortSilencesChangeNothing(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	var l line
	if l.silent(t0) {
		t.Fatal("a line that never began is silent")
	}
	l.begin(t0)
	now := t0.Add(InputQuiet - time.Millisecond)
	if l.silent(now) || !l.heard(now, false) {
		t.Fatal("off before InputQuiet")
	}
	if !l.silent(now.Add(InputQuiet)) {
		t.Fatal("on after InputQuiet")
	}
}

// The property that is needed: whatever the server's ticker phase, whatever the silence and however slowly
// what waited comes in, nothing typed in the silence is taken, and nothing older than InputFresh.
func TestNothingTypedInASilenceIsEverTaken(t *testing.T) {
	const ms = time.Millisecond
	t0 := time.Unix(1_800_000_000, 0)
	resumed := 0
	for phase := 50 * ms; phase <= 1000*ms; phase += 190 * ms { // the first keep-alive after the last word
		for quiet := 5 * time.Second; quiet < SessionQuiet; quiet += 700 * ms { // the line is dead this long
			for _, gap := range []time.Duration{0, 5 * ms, 40 * ms, 150 * ms} { // one message of the burst every gap
				var l line
				l.begin(t0)
				type msg struct {
					sent  time.Time
					alive bool
				}
				var q []msg
				next := t0.Add(phase)
				for at := t0.Add(20 * ms); at.Before(t0.Add(40 * time.Second)); at = at.Add(100 * ms) { // a key every 100 ms
					for !next.After(at) {
						q = append(q, msg{next, true})
						next = next.Add(pcctl.SessionAlive)
					}
					q = append(q, msg{at, false})
				}
				free, first := t0.Add(quiet), time.Time{}
				for _, m := range q {
					at := m.sent
					if at.Before(free) {
						at = free
					}
					free = at.Add(gap)
					if fresh := l.heard(at, m.alive); fresh && !m.alive {
						if age := at.Sub(m.sent); age > InputFresh || m.sent.Before(t0.Add(quiet)) {
							t.Fatalf("phase %s, silence %s, gap %s: a key %s old, typed at %s, was applied", phase, quiet, gap, age, m.sent.Sub(t0))
						}
						if first.IsZero() {
							first = at
						}
					}
				}
				if gap <= 5*ms { // a line that catches up at once: input is back soon
					if first.IsZero() || first.Sub(t0.Add(quiet)) > 3500*ms {
						t.Fatalf("phase %s, silence %s, gap %s: input came back at %s", phase, quiet, gap, first.Sub(t0))
					}
					resumed++
				}
			}
		}
	}
	if resumed == 0 {
		t.Fatal("nothing tested")
	}
}

// stalledLine: a server that writes keep-alives (but not the ones in drop: seconds) and a key every 100 ms, on
// a line that stalls for 4.95 s several times with ONE keep-alive let through after each, so that every
// word is later than the one before, and is then silent for quiet. Returns the oldest key applied that
// was typed before the line was back (0: none), and how long after that input was on again (0: never
// in the 30 s after).
func stalledLine(l *line, phase time.Duration, lead time.Duration, stalls int, quiet time.Duration, drop func(sec int) bool) (oldest, resumed time.Duration) {
	type msg struct {
		sent  time.Time
		alive bool
	}
	const ms = time.Millisecond
	t0 := time.Unix(1_800_000_000, 0)
	l.begin(t0)
	dead := t0.Add(lead) // the first stall
	back := dead.Add(time.Duration(stalls)*4950*ms + quiet)
	var q []msg
	sec, next := 0, t0.Add(phase)
	for at := t0.Add(20 * ms); at.Before(back.Add(30 * time.Second)); at = at.Add(100 * ms) {
		for ; !next.After(at); next = next.Add(pcctl.SessionAlive) {
			if !drop(sec) {
				q = append(q, msg{next, true})
			}
			sec++
		}
		q = append(q, msg{at, false})
	}
	open, left := dead.Add(4950*ms), stalls // when the line lets the next keep-alive through
	if stalls == 0 {
		open = back
	}
	for _, m := range q {
		at := m.sent
		if at.After(dead) && at.Before(back) || at.Before(open) && at.After(dead) {
			at = back
			if left > 0 {
				at = open
			}
		}
		if at.Before(m.sent) {
			at = m.sent
		}
		fresh := l.heard(at, m.alive)
		if left > 0 && m.alive && m.sent.After(dead) {
			left--
			open = open.Add(4950 * ms)
		}
		if m.alive || !fresh || at.Before(back) {
			continue
		}
		if age := back.Sub(m.sent); age > oldest {
			oldest = age
		}
		if resumed == 0 {
			resumed = max(at.Sub(back), ms)
		}
	}
	return oldest, resumed
}

// The last word before the silence was itself late, by more with every stall. Nothing
// typed blind is applied all the same, and input is back in 2 to 3 s. Keep-alives the server dropped long
// before do not keep input off.
func TestStallsBeforeASilenceLetNothingTypedBlindThrough(t *testing.T) {
	never := func(int) bool { return false }
	threeEarlier := func(sec int) bool { return sec == 10 || sec == 20 || sec == 30 }
	for _, c := range []struct {
		name string
		lead time.Duration
		drop func(int) bool
	}{
		{"a healthy minute before", time.Minute, never},
		{"3 keep-alives dropped five minutes before", 330 * time.Second, threeEarlier},
	} {
		for _, stalls := range []int{0, 1, 2, 5} {
			for phase := 50 * time.Millisecond; phase <= time.Second; phase += 190 * time.Millisecond {
				var l line
				oldest, resumed := stalledLine(&l, phase, c.lead, stalls, 7*time.Second, c.drop)
				if oldest != 0 {
					t.Errorf("%s, %d stalls, phase %s: a key typed %s before the line was back was applied", c.name, stalls, phase, oldest)
				}
				if resumed < 1900*time.Millisecond || resumed > 3200*time.Millisecond {
					t.Errorf("%s, %d stalls, phase %s: input was on again after %s", c.name, stalls, phase, resumed)
				}
			}
		}
	}
}

// What the memory costs: 3 keep-alives dropped shortly before the silence keep input off until they are out
// of lineMemory, and not longer.
func TestKeepAlivesDroppedJustBeforeKeepInputOffForLineMemoryOnly(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	var l line
	l.begin(t0)
	at := t0
	for i := 0; i < 60; i++ {
		at = at.Add(pcctl.SessionAlive)
		l.heard(at, true)
	}
	at = at.Add(3 * pcctl.SessionAlive) // dropped
	for i := 0; i < 10; i++ {
		at = at.Add(pcctl.SessionAlive)
		l.heard(at, true)
	}
	at = at.Add(7 * time.Second) // the silence; its keep-alives come in one burst
	back := at
	for i := 0; i < 7; i++ {
		l.heard(at, true)
	}
	for !l.heard(at, true) {
		at = at.Add(pcctl.SessionAlive)
		if at.Sub(back) > lineMemory {
			t.Fatal("input is still off after lineMemory")
		}
	}
	if at.Sub(back) < 30*time.Second {
		t.Fatalf("input was on after %s: the dropped ones were not remembered, so this tests nothing", at.Sub(back))
	}
	if len(l.zeros) > int(lineMemory/pcctl.SessionAlive)+2 {
		t.Fatalf("%d remembered", len(l.zeros))
	}
}

// A ticker that was held up gives two keep-alives close together: the bound still holds (n-2).
// And a server that wrote none for a while (it stood still) keeps input off until a renew verifies.
func TestMissingKeepAlivesKeepInputOffUntilARenew(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	var l line
	l.begin(t0)
	at := t0.Add(9 * time.Second) // nothing was written in the 9 s: nothing waited either
	for i := 0; i < 30; i++ {
		if l.heard(at, true) {
			t.Fatalf("taken as fresh after %d keep-alives, 9 s behind", i+1)
		}
		at = at.Add(pcctl.SessionAlive)
	}
	back := t0.Add(9 * time.Second) // the first word after the silence
	l.proved(back.Add(-time.Millisecond))
	if !l.silent(at) {
		t.Fatal("a renew over a nonce from the silence switched input on")
	}
	l.proved(back.Add(time.Second)) // a nonce made after the line came back
	if l.silent(at) || !l.heard(at, false) {
		t.Fatal("a verified renew did not end it")
	}
}

// The service was slow with the renew's nonce. Renew arrives at 0 s, the nonce is made at
// 2 s, the line is dead, and at 6.5 s the grant over it arrives in one burst with a key typed at 2.5 s.
// The grant is valid and young enough, but it proves only "not older than 2 s": the key is refused.
func TestARenewFromTheSilenceDoesNotLetTheSilencesInputThrough(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	var l line
	l.begin(t0)
	nonce, burst := t0.Add(2*time.Second), t0.Add(6500*time.Millisecond)
	if burst.Sub(nonce) > StepTimeout {
		t.Fatal("the grant would be refused for its age: this tests nothing")
	}
	if l.heard(burst, false) {
		t.Fatal("the grant itself was taken as fresh")
	}
	l.proved(nonce)
	if l.heard(burst, false) {
		t.Fatal("a key typed at 2.5 s, in the silence, was taken at 6.5 s")
	}
	// the next renew, asked and answered on the line that is back
	l.proved(burst.Add(300 * time.Millisecond))
	if !l.heard(burst.Add(400*time.Millisecond), false) {
		t.Fatal("a renew over a nonce made after the line came back did not end it")
	}
}

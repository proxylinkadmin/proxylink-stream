// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// One transfer id, one answer (gate.go): the
// fixture rows and the tests of the worker and the service.

// ---- batch.json: gate_order, deliveries, action_times -----------------------

type oneDelivery struct {
	Connection int    `json:"connection"` // of the PC's files connections in this session
	Finds      string `json:"finds"`      // what the checks that can change would say at this moment
	Answer     string `json:"answer"`
	HandedOver bool   `json:"handed_over"` // it goes on to the process that acts, whose answer is then sent
}

type deliveryRow struct {
	What       string        `json:"what"`
	Deliveries []oneDelivery `json:"deliveries"` // of the SAME bytes, in order
}

// buildDeliveryRows runs deliver itself.
func buildDeliveryRows() (rows []deliveryRow) {
	type d struct {
		conn  int
		finds Result
	}
	for _, c := range []struct {
		what string
		ds   []d
	}{
		{"the action was done, then the grant ran out", []d{{1, OK}, {1, Expired}}},
		{"refused by a grant that had run out, which is then renewed", []d{{1, Expired}, {1, OK}}},
		{"the action was done, then the right was taken away", []d{{1, OK}, {1, NoRight}}},
		{"refused while the PC was locked, then again on a new connection of the unlocked PC", []d{{1, Locked}, {2, OK}}},
		{"the action was done, then again on a new connection of a locked PC", []d{{1, OK}, {2, Locked}}},
		{"refused in the hold after a secure screen, then the click came", []d{{1, WaitingForClick}, {1, OK}}},
		{"refused by a taken slot, which is then free", []d{{1, Busy}, {1, OK}}},
		{"nobody was signed in, then somebody is", []d{{1, NoUser}, {1, OK}}},
		{"twice, and nothing changed", []d{{1, OK}, {1, OK}}},
		{"refused, and refused again for the same reason: still replayed", []d{{1, Expired}, {1, Expired}, {2, Expired}}},
	} {
		spent := &SpentIDs{}
		row := deliveryRow{What: c.what}
		for _, x := range c.ds {
			r := deliver(spent, aFile(Delete), OK, func() Result { return x.finds })
			row.Deliveries = append(row.Deliveries, oneDelivery{x.conn, x.finds.String(), r.String(), r == OK})
		}
		rows = append(rows, row)
	}
	return rows
}

type actionTimes struct {
	HoldMax    int `json:"pc_does_not_start_after"`
	RunMax     int `json:"pc_acting_process_answers_within"`
	EndWait    int `json:"ingest_ends_and_page_gives_up_after"`
	DoneTries  int `json:"done_tries"`
	DoneTry    int `json:"done_one_try_at_most"`
	DonePause  int `json:"done_pause_between_tries"`
	CloseAfter int `json:"server_closes_not_before"`
}

func buildActionTimes() *actionTimes {
	s := func(d time.Duration) int { return int(d / time.Second) }
	return &actionTimes{s(ActionHoldMax), s(ActionRunMax), s(ActionEndWait), ActionDoneTries, s(ActionDoneTry), s(ActionDonePause), s(ActionCloseAfter)}
}

// ---- the tests ---------------------------------------------------------------

// Each side waits longer than what it waits for.
func TestActionTimesFitInEachOther(t *testing.T) {
	if ActionHoldMax+ActionRunMax >= ActionEndWait {
		t.Error("the PC can still be acting when ingest and the page give up")
	}
	tries := ActionDoneTries*ActionDoneTry + (ActionDoneTries-1)*ActionDonePause
	if ActionEndWait+tries >= ActionCloseAfter {
		t.Error("the server closes the row before ingest's last try of done")
	}
}

func TestDeliveryRows(t *testing.T) {
	for _, row := range buildDeliveryRows() {
		for i, d := range row.Deliveries {
			want := d.Finds
			if i > 0 {
				want = "replayed"
			}
			if d.Answer != want || d.HandedOver != (want == "ok") {
				t.Errorf("%s: delivery %d: %+v, want %s", row.What, i+1, d, want)
			}
		}
	}
}

func makeFolder(rg *rig, id uint64, name string) Transfer {
	return Transfer{Device: device, Link: rg.link, Session: rg.sid, ID: id, Dir: MakeFolder, Folder: KnownDownloads, Name: name}
}

// The whole path: a make-folder delivered twice, the grant run out
// before the second or before the first. Through the worker, and straight to the
// service.
func TestASecondDeliveryNeverSaysExpiredNorActs(t *testing.T) {
	for _, direct := range []bool{false, true} {
		rg := newRig(t)
		ch := rg.hostile()
		send := func(wire []byte, want Result) {
			t.Helper()
			if direct {
				if r, _ := rg.svc.Handle(TTransfer, wire); r != want {
					t.Fatalf("the service: %v, want %v", r, want)
				}
				return
			}
			if err := rg.srvConn.Write(FTransfer, wire); err != nil {
				t.Fatal(err)
			}
			expectEnd(t, ch, want)
		}
		done := makeFolder(rg, 801, "made").Sign(rg.gpriv)
		send(done, OK)
		rg.setLive(false)
		send(done, Replayed) // was expired: "nothing happened", and it was made

		late := makeFolder(rg, 802, "late").Sign(rg.gpriv)
		send(late, Expired)
		rg.setLive(true)
		send(late, Replayed) // was ok: made, under a row that says it was not
		if !rg.fs.Has(dl+`\made`) || rg.fs.Has(dl+`\late`) {
			t.Fatalf("direct %v: made %v, late %v", direct, rg.fs.Has(dl+`\made`), rg.fs.Has(dl+`\late`))
		}
	}
}

// locked, then the same bytes on a NEW files connection of the unlocked PC: the
// session's ids outlive the worker, and the service never heard of this one.
func TestARefusedIDStaysSpentOnTheNextConnection(t *testing.T) {
	shared := &SpentIDs{}
	rg := newRig(t)
	rg.spent = shared
	rg.desk = "Winlogon"
	ch := rg.hostile()
	wire := makeFolder(rg, 810, "late").Sign(rg.gpriv)
	rg.srvConn.Write(FTransfer, wire)
	expectEnd(t, ch, Locked)
	rg.stop()
	rg2 := &rig{t: t, gpub: rg.gpub, gpriv: rg.gpriv, auth: rg.auth, fs: rg.fs, link: rg.link, sid: rg.sid,
		rights: rg.rights, live: true, desk: "Default", inputKey: rg.inputKey, spent: shared}
	ch2 := rg2.hostile()
	rg2.srvConn.Write(FTransfer, wire)
	expectEnd(t, ch2, Replayed)
	rg2.srvConn.Write(FTransfer, makeFolder(rg2, 811, "new").Sign(rg.gpriv)) // the connection does work
	expectEnd(t, ch2, OK)
	if rg.fs.Has(dl + `\late`) {
		t.Fatal("the folder of the refused transfer was made")
	}
}

// The service by itself: an id that acted is replayed after the session's end
// too, never no_right.
func TestTheServiceRemembersAfterTheSessionsEnd(t *testing.T) {
	rg := newRig(t)
	on := true
	svc := &Service{GrantPub: rg.gpub, Device: device, StartHelper: rg.startHelper,
		View: func() (SessionView, bool) {
			if !on {
				return SessionView{}, false
			}
			return rg.view()
		}}
	acted, fresh := makeFolder(rg, 820, "a").Sign(rg.gpriv), makeFolder(rg, 821, "b").Sign(rg.gpriv)
	if r, _ := svc.Handle(TTransfer, acted); r != OK {
		t.Fatal(r)
	}
	svc.End(true)
	// the session is still seen by a request that raced its end
	if r, _ := svc.Handle(TTransfer, acted); r != Replayed {
		t.Errorf("after End: %v", r)
	}
	svc.End(true)
	on = false
	if r, _ := svc.Handle(TTransfer, acted); r != Replayed {
		t.Errorf("without a session: %v", r)
	}
	if r, _ := svc.Handle(TTransfer, fresh); r != NoRight {
		t.Errorf("a new id without a session: %v", r)
	}
}

func TestSpentIDsBelongToTheirSession(t *testing.T) {
	var s SpentIDs
	a, b := [16]byte{1}, [16]byte{2}
	if !s.Take(a, 1) || s.Take(a, 1) || !s.Take(a, 2) || !s.Take(b, 1) || s.Take(b, 1) {
		t.Fatal("an id is spent once per session")
	}
	// another session's bytes spend nothing here
	if deliver(&s, Transfer{Session: a, ID: 9}, NotThis) != NotThis || !s.Take(b, 9) || s.Take(b, 1) {
		t.Fatal("not_this touched this session's ids")
	}
}

// endConn keeps the last end the worker wrote.
type endConn struct {
	nullConn
	last Result
}

func (c *endConn) Write(typ byte, p []byte) error {
	if typ == FEnd {
		c.last = Result(p[8])
	}
	return nil
}

// Every row of GateOrder that can change, on the worker and on the service that
// have it, in both orders: refused by it and then not, done and then refused by
// it. The second answer is replayed and nothing more is handed over. A row
// nobody drives fails here.
func TestEveryChangingCheckComesAfterTheID(t *testing.T) {
	rg := newRig(t)
	good := func() *gateState {
		return &gateState{rights: rg.rights, live: true, desk: "Default", shown: true, user: "S-1"}
	}
	sides := map[string]func(*gateState) (func([]byte) Result, func() int){
		"worker": func(st *gateState) (func([]byte) Result, func() int) {
			svc, conn := &recSvc{ans: map[byte]Result{TMkdir: OK}}, &endConn{}
			w := &Worker{Conn: conn, Svc: svc, GrantPub: rg.gpub, Device: device, Link: rg.link, Session: rg.sid, Spent: &SpentIDs{},
				Live: func() bool { return st.live }, Desktop: func() string { return st.desk },
				Shown: func() bool { return st.shown }, Held: func() bool { return st.held }}
			return func(wire []byte) Result {
				w.Rights, w.up = st.rights, nil
				if st.slot {
					w.up = &wUp{}
				}
				w.transfer(context.Background(), wire, time.Now().Add(-st.waited))
				return conn.last
			}, func() int { return len(svc.asked) }
		},
		"service": func(st *gateState) (func([]byte) Result, func() int) {
			acted := 0
			s := &Service{session: rg.sid, GrantPub: rg.gpub, Device: device, User: func() (string, error) { return st.user, nil },
				StartHelper: func() (io.ReadCloser, io.WriteCloser, func(), error) { acted++; return rg.startHelper() },
				View: func() (SessionView, bool) {
					return SessionView{Session: rg.sid, Link: rg.link, Rights: st.rights, Live: st.live}, true
				}}
			return func(wire []byte) Result {
				s.mu.Lock()
				s.up = nil
				if st.slot {
					s.up = &active{}
				}
				s.mu.Unlock()
				r, _ := s.Handle(TMkdir, withHeld(time.Now().Add(-st.waited), wire))
				return r
			}, func() int { return acted }
		},
	}
	breaks := map[string]struct {
		sides []string
		bad   func(*gateState)
	}{
		"rights":        {[]string{"worker", "service"}, func(s *gateState) { s.rights = grant.View | grant.Input }},
		"grant":         {[]string{"worker", "service"}, func(s *gateState) { s.live = false }},
		"slot":          {[]string{"worker", "service"}, func(s *gateState) { s.slot = true }},
		"desktop":       {[]string{"worker"}, func(s *gateState) { s.desk = "Winlogon" }},
		"first_picture": {[]string{"worker"}, func(s *gateState) { s.shown = false }},
		"hold":          {[]string{"worker"}, func(s *gateState) { s.held = true }},
		"user":          {[]string{"service"}, func(s *gateState) { s.user = "" }},
		"held_too_long": {[]string{"worker", "service"}, func(s *gateState) { s.waited = ActionHoldMax + time.Second }},
	}
	id := uint64(900)
	afterID := false
	for _, c := range GateOrder() {
		if c.Check == "id" {
			afterID = true
		}
		if c.CanChange != (afterID && c.Check != "id") {
			t.Errorf("%s: on the wrong side of the id", c.Check)
		}
		if !c.CanChange {
			continue
		}
		b, ok := breaks[c.Check]
		if !ok {
			t.Errorf("%s: no test drives it", c.Check)
			continue
		}
		for _, side := range b.sides {
			for _, badFirst := range []bool{true, false} {
				st := good()
				send, acted := sides[side](st)
				id++
				wire := makeFolder(rg, id, "f"+time.Now().Format("150405.000000000")).Sign(rg.gpriv)
				want := OK
				if badFirst {
					b.bad(st)
					want, _ = resultOf(c.Words[0])
				}
				if r := send(wire); r != want {
					t.Errorf("%s, %s, bad first %v: the first delivery: %v, want %v", side, c.Check, badFirst, r, want)
				}
				n := acted()
				*st = *good()
				if !badFirst {
					b.bad(st)
				}
				if r := send(wire); r != Replayed || acted() != n {
					t.Errorf("%s, %s, bad first %v: the second delivery: %v (handed over: %v)", side, c.Check, badFirst, r, acted() != n)
				}
			}
		}
	}
	// what stands in front of the id is the same at any time
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for side, mk := range sides {
		for want, wire := range map[Result][]byte{
			BadAuth:  makeFolder(rg, 990, "x").Sign(other),
			BadFrame: {9, 9, 9},
			NotThis:  with(makeFolder(rg, 991, "x"), func(t *Transfer) { t.Link++ }).Sign(rg.gpriv),
			Fields:   with(makeFolder(rg, 992, "x"), func(t *Transfer) { t.Size = 1 }).Sign(rg.gpriv),
		} {
			st := good()
			send, acted := mk(st)
			for i := 0; i < 4; i++ {
				st.live, st.desk = i%2 == 0, []string{"Default", "Winlogon"}[i/2]
				if r := send(wire); r != want || acted() != 0 {
					t.Errorf("%s, delivery %d: %v, want %v every time", side, i+1, r, want)
				}
			}
		}
	}
}

// gateState: everything about the PC that a check of GateOrder can find changed.
type gateState struct {
	rights                  grant.Rights
	live, shown, held, slot bool
	desk, user              string
	waited                  time.Duration // since its frame came off the connection
}

// The end of a refused second delivery still names its id, so ingest never
// takes it for another transfer's.
func TestReplayedNamesTheID(t *testing.T) {
	rg := newRig(t)
	ch := rg.hostile()
	wire := makeFolder(rg, 830, "a").Sign(rg.gpriv)
	rg.srvConn.Write(FTransfer, wire)
	expectEnd(t, ch, OK)
	rg.srvConn.Write(FTransfer, wire)
	if f := expectEnd(t, ch, Replayed); binary.BigEndian.Uint64(f.p) != 830 {
		t.Fatal("another id")
	}
}

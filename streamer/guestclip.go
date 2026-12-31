// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

// What a guest may have of the PC's clipboard, whatever it is (a short text here; a long one, a picture and files in
// copied.go). A member may ask for whatever is on it. A guest gets only what is certainly their own copy:
//
//   - the PC itself saw their own Ctrl down with the C or X, and the clipboard changed after it;
//   - nobody else on the picture did anything between that key and the read (input.Applier.OthersActs);
//   - nobody else pressed or let go of a key or a button, sent a text or left within copyProofAge BEFORE that key either
//     (OthersWithin): a slow program may put on the clipboard only after it what a member copied just before;
//   - they themselves pressed no other key, no button and no wheel since, let go of none, and sent no text (OwnActs), also
//     when it was their page or this PC that let go. A program may
//     put a promise on the clipboard and deliver it when somebody pastes or when it closes, and the clipboard's number
//     rises then too: what a member copied long ago would look new.
//
// The button gives them nothing. Everything else is answered as a copy key that copied nothing: no text, and the
// clipboard is not read.
// ⚠️ The person sitting at the PC is none of these others: their keys do not pass here, and what they copy within
// copyProofAge after a guest's Ctrl+C is given to that guest (said in /privacy). What a guest did BEFORE the key counts for
// nothing, because people click and then copy: X on a slow program and Ctrl+C at once may bring them its text. And a guest can still paste what a
// member copied, select it and copy it as their own: this stops us from handing it over, it makes nothing secret.

// guestActs: what must be the same at a guest's copy key and when the clipboard was read.
type guestActs struct{ others, own uint64 }

func (s *inSeat) actsNow() guestActs { return guestActs{s.app.OthersActs(), s.app.OwnActs()} }

// guestGet: may this get of a guest's be answered with text. proven: what a member's would be (copyChanged).
func (s *inSeat) guestGet(copyKey uint64, proven bool) bool {
	return copyKey != 0 && proven && s.mark.acts == s.actsNow()
}

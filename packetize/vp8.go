// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package packetize

// vp8Payloader: RFC 7741 with a picture id of 15 bits in EVERY packet. pion's leaves the id out of a picture whose
// id is 0: the first of a session, and again after 32768 pictures. A browser then stands until a new key frame: the
// next picture names one it never saw.
type vp8Payloader struct{ id uint16 }

func (p *vp8Payloader) Payload(mtu uint16, d []byte) [][]byte {
	const header = 4
	var out [][]byte
	for len(d) > 0 {
		n := min(len(d), int(mtu)-header)
		b := make([]byte, header+n)
		b[0] = 0x80
		if len(out) == 0 {
			b[0] |= 0x10 // the picture starts here
		}
		b[1], b[2], b[3] = 0x80, 0x80|byte(p.id>>8), byte(p.id)
		copy(b[header:], d[:n])
		out, d = append(out, b), d[n:]
	}
	p.id = (p.id + 1) & 0x7fff
	return out
}

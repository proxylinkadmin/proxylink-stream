// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// Portions Copyright (c) 2010, The WebM Project authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-only AND BSD-3-Clause
//
// Which portions, and from where: NOTICE. The license texts are in THIRD_PARTY_NOTICES.

package vp8enc

import "math/bits"

// boolEnc is the boolean entropy encoder of RFC 6386 section 7, in the form
// libvpx gives it (vp8_encode_bool): whole shifts instead of bit by bit.
type boolEnc struct {
	buf   []byte
	low   uint32
	rng   uint32
	count int32
	k     tokens
}

func (b *boolEnc) reset() {
	b.buf = b.buf[:0]
	b.low = 0
	b.rng = 255
	b.count = -24
}

// put writes one bit whose probability of being 0 is prob/256.
func (b *boolEnc) put(prob uint8, bit bool) {
	split := 1 + (((b.rng - 1) * uint32(prob)) >> 8)
	if bit {
		b.low += split
		b.rng -= split
	} else {
		b.rng = split
	}
	shift := int32(bits.LeadingZeros8(uint8(b.rng)))
	b.rng <<= uint(shift)
	b.count += shift
	if b.count >= 0 {
		offset := shift - b.count
		if (b.low<<uint(offset-1))&0x80000000 != 0 {
			// Carry into the bytes already written.
			x := len(b.buf) - 1
			for x >= 0 && b.buf[x] == 0xff {
				b.buf[x] = 0
				x--
			}
			if x >= 0 {
				b.buf[x]++
			}
		}
		b.buf = append(b.buf, byte(b.low>>uint(24-offset)))
		b.low <<= uint(offset)
		shift = b.count
		b.low &= 0xffffff
		b.count -= 8
	}
	b.low <<= uint(shift)
}

// lit writes an n-bit unsigned value, most significant bit first, at
// probability one half.
func (b *boolEnc) lit(v uint32, n int) {
	for n > 0 {
		n--
		b.put(128, (v>>uint(n))&1 != 0)
	}
}

// flush pads the stream so that every bit written can be read back.
func (b *boolEnc) flush() {
	for i := 0; i < 32; i++ {
		b.put(128, false)
	}
}

// putAll is put for each of t (probability<<1 | bit).
func (b *boolEnc) putAll(t []uint16) {
	low, rng, count, buf := b.low, b.rng, b.count, b.buf
	for _, v := range t {
		split := 1 + (((rng - 1) * uint32(v>>1)) >> 8)
		if v&1 != 0 {
			low += split
			rng -= split
		} else {
			rng = split
		}
		shift := int32(norm[uint8(rng)])
		rng <<= uint(shift) & 31
		count += shift
		if count >= 0 {
			offset := shift - count
			if (low<<(uint(offset-1)&31))&0x80000000 != 0 {
				x := len(buf) - 1
				for x >= 0 && buf[x] == 0xff {
					buf[x] = 0
					x--
				}
				if x >= 0 {
					buf[x]++
				}
			}
			buf = append(buf, byte(low>>(uint(24-offset)&31)))
			low <<= uint(offset) & 31
			shift = count
			low &= 0xffffff
			count -= 8
		}
		low <<= uint(shift) & 31
	}
	b.low, b.rng, b.count, b.buf = low, rng, count, buf
}

var norm [256]uint8

func init() {
	for i := range norm {
		norm[i] = uint8(bits.LeadingZeros8(uint8(i)))
	}
}

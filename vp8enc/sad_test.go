// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"math/rand"
	"testing"
)

func TestSadIsTheGoOne(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	a, b := make([]byte, 5000), make([]byte, 5000)
	for n := 0; n < 3000; n++ {
		for i := range a {
			switch n % 3 {
			case 0:
				a[i], b[i] = byte(r.Intn(256)), byte(r.Intn(256))
			case 1:
				a[i], b[i] = 255, 0
			case 2:
				b[i] = a[i]
			}
		}
		as, bs := 16+r.Intn(200), 16+r.Intn(200)
		if n%4 == 0 {
			bs = 0
		}
		ao, bo := r.Intn(5000-15*as-15), r.Intn(5000-15*bs-15)
		if got, want := sadAt(a, ao, as, b, bo, bs), sad16x16Go(a[ao:], as, b[bo:], bs); got != want {
			t.Fatalf("%d, not %d", got, want)
		}
		if n > 60 {
			n += 9
		}
	}
}

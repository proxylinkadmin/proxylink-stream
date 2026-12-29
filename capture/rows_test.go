// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"fmt"
	"testing"
)

func TestTheRowsThatDiffer(t *testing.T) {
	const w, h = 40, 70
	for _, c := range []struct {
		rows []int
		want string
	}{
		{nil, "[]"},
		{[]int{0}, "[{0 0 40 16}]"},
		{[]int{15, 16}, "[{0 0 40 32}]"},
		{[]int{3, 40, 69}, "[{0 0 40 16} {0 32 40 48} {0 64 40 70}]"},
	} {
		a, b := make([]byte, w*h*4), make([]byte, w*h*4)
		for _, y := range c.rows {
			b[y*w*4+7] = 1
		}
		if got := fmt.Sprint(changedRows(nil, a, b, w, h)); got != c.want {
			t.Errorf("rows %v: %s, want %s", c.rows, got, c.want)
		}
	}
}

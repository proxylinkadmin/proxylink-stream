// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winabi

import (
	"fmt"
	"syscall"
	"unsafe"
)

// HRESULT is a failed COM result. Compare with the constants of consts.go.
type HRESULT uint32

func (h HRESULT) Error() string { return fmt.Sprintf("HRESULT 0x%08X", uint32(h)) }

// Is reports whether err is exactly the HRESULT code.
func Is(err error, code uint32) bool {
	h, ok := err.(HRESULT)
	return ok && uint32(h) == code
}

// Obj is a COM object as Windows hands it out: a pointer to a table of method
// pointers. The memory is Windows', not Go's: the garbage collector neither
// moves nor frees it, and a *Obj to it is simply a pointer it does not know.
// The table is declared longer than any interface we use; a slot is only ever
// read by a constant of vtbl.go.
type Obj struct {
	vtbl *[256]uintptr
}

// Call invokes method number `slot` of o and returns the raw HRESULT.
// Every pointer ARGUMENT must point at memory that stays alive for the length
// of the call: callers convert with uintptr(unsafe.Pointer(&local)) in the
// call expression itself, which is the form the Go runtime keeps alive.
func (o *Obj) Call(slot int, args ...uintptr) uintptr {
	if o == nil {
		return uintptr(E_INVALIDARG)
	}
	var all [10]uintptr
	if len(args) > len(all)-1 {
		panic("winabi: too many arguments")
	}
	all[0] = uintptr(unsafe.Pointer(o))
	copy(all[1:], args)
	r, _, _ := syscall.SyscallN(o.vtbl[slot], all[:1+len(args)]...)
	return r
}

// Do is Call with the HRESULT turned into an error (nil on success; S_FALSE
// and other success codes are nil too).
func (o *Obj) Do(slot int, args ...uintptr) error { return Check(o.Call(slot, args...)) }

// Check turns a raw HRESULT into an error (nil when the sign bit is clear).
func Check(r uintptr) error {
	if int32(r) < 0 {
		return HRESULT(uint32(r))
	}
	return nil
}

// Release drops one reference and clears the caller's pointer.
func Release(o **Obj) {
	if *o != nil {
		(*o).Call(IUnknown_Release)
		*o = nil
	}
}

// QueryInterface asks o for another interface.
func (o *Obj) QueryInterface(iid *GUID) (*Obj, error) {
	var out *Obj
	if err := o.Do(IUnknown_QueryInterface, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out))); err != nil {
		return nil, err
	}
	return out, nil
}

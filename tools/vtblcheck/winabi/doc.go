// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package winabi is the ONE place where the streamer writes down how Windows
// lays things out in memory: COM vtable slot numbers, struct layouts, GUIDs
// and numeric constants. The capture and mfh264 packages call Windows with
// raw vtable calls (no cgo), so a wrong number here is a call into the wrong
// function with no compiler to object.
//
// That is why nothing in this package is trusted as written. The test in
// tools/vtblcheck reads these files, GENERATES a C file from them and has the
// mingw-w64 compiler check every line against its own headers:
//
//	vtbl.go    const IFoo_Bar = n   ->  offsetof(IFooVtbl, Bar)/sizeof(void*) == n
//	consts.go  const X = v          ->  (unsigned int)(X) == v   (C expression in a //c: comment when it is not the name)
//	layout.go  Layouts table        ->  sizeof and offsetof of each struct
//	guid.go    g("NAME", ...)       ->  the 16 bytes mingw-w64 emits for NAME (read from the object file), or
//	                                    the STATIC_ macro for CODECAPI_ names (static assert)
//
// What the check proves: the numbers equal what the mingw-w64 headers on the
// build machine declare, for x86_64. What it does NOT prove: that mingw-w64's
// headers equal Microsoft's (they are an independent rewrite, widely used),
// that a call is made with the right arguments, in the right order, or that
// anything here works on a real Windows. Only a run on Windows shows that.
//
// Rules for editing: vtbl.go and consts.go hold ONLY const declarations with
// literal integer values (the generator parses the source). A GUID is declared
// only through g(), whose first argument must be the variable's own name.
package winabi

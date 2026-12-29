// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

#include "textflag.h"

// func sad16x16(a *byte, as int, b *byte, bs int) uint32
// SSE2 only, which every amd64 processor has.
TEXT ·sad16x16(SB), NOSPLIT, $0-36
	MOVQ a+0(FP), SI
	MOVQ as+8(FP), R8
	MOVQ b+16(FP), DI
	MOVQ bs+24(FP), R9
	PXOR X4, X4
	MOVQ $8, CX
loop:
	MOVOU (SI), X0
	MOVOU (DI), X1
	PSADBW X1, X0
	MOVOU (SI)(R8*1), X2
	MOVOU (DI)(R9*1), X3
	PSADBW X3, X2
	PADDQ X0, X4
	PADDQ X2, X4
	LEAQ (SI)(R8*2), SI
	LEAQ (DI)(R9*2), DI
	DECQ CX
	JNZ  loop
	MOVHLPS X4, X5
	PADDQ X5, X4
	MOVL X4, ret+32(FP)
	RET

// func sadModes(src *[16]byte, preds *[10][16]byte, out *[10]int32)
TEXT ·sadModes(SB), NOSPLIT, $0-24
	MOVQ src+0(FP), SI
	MOVQ preds+8(FP), DI
	MOVQ out+16(FP), DX
	MOVOU (SI), X0
	MOVQ $10, CX
modes:
	MOVOU (DI), X1
	PSADBW X0, X1
	MOVHLPS X1, X2
	PADDQ X2, X1
	MOVL X1, (DX)
	ADDQ $16, DI
	ADDQ $4, DX
	DECQ CX
	JNZ  modes
	RET

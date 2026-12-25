// rda e2e fixture: `table[i]` with an index the code bounds, by each
// instruction that does, and one nothing bounds; NEON's loads; a field past
// 4 KB, and one reached through a pointer the code checks. Built with:
//   llvm-mc -triple=aarch64-linux-gnu -filetype=obj masks.s -o masks.o
.macro row name:req, load:req, index:vararg
	.globl \name
	.type \name, %function
\name:
	adrp x8, table
	add x8, x8, :lo12:table
	\index
	\load
	ret
	.size \name, . - \name
.endm

.text
row by_and, "ldr w0, [x8, x9, lsl #2]", and x9, x1, #3
row by_ubfx, "ldr w0, [x8, x9, lsl #2]", ubfx x9, x1, #5, #2
row by_shift, "ldr w0, [x8, w9, uxtw #2]", lsr w9, w1, #30
row by_field, "ldr w0, [x8, x9]", ubfiz x9, x1, #2, #2
row by_byte, "ldr w0, [x8, w9, uxtw #2]", uxtb w9, w1
row by_none, "ldr w0, [x8, w9, uxtw #2]", mov w9, w1
// NEON's: four registers, 64 bytes; one, then X1 added to the address
row by_list, "ld1 {v0.4s-v3.4s}, [x8]", mov x9, x1
row by_post, "ld1 {v0.4s}, [x8], x1", mov x9, x1

// a field's offset in parts, one of them shifted: +0x11540, +0x540
.macro field name:req, base:vararg
	.globl \name
	.type \name, %function
\name:
	\base
	add x8, x8, #0x690
	str x1, [x8, #0xeb0]
	ret
	.size \name, . - \name
.endm
field far_up, add x8, x0, #0x10, lsl #12
field far_down, sub x8, x0, #1, lsl #12

// +0x480 of a pointer: a vtable's slot, as arm64e reads it; or a pointer
// past its bounds, which following traps (-fbounds-safety); or null
.arch_extension pauth
.macro slot name:req
	.globl \name
	.type \name, %function
\name:
.endm
.macro done name:req
	ldr x0, [x9]
	ret
	.size \name, . - \name
.endm
slot by_vtable
	ldr x9, [x0]
	mov x17, x0
	movk x17, #0xcda1, lsl #48
	autda x9, x17
	add x9, x9, #0x480
done by_vtable
slot by_bounds
	add x9, x0, #0x480
	add x16, x0, x1
	movk x16, #0x2bad, lsl #48
	cmp x1, w1, sxtw
	csel x9, x9, x16, eq
done by_bounds
slot by_null
	mov x9, #0
	cbz w1, 1f
	add x9, x0, #0x480
1:
done by_null
// X1 is another pointer only after 16 turns of the loop
.macro turn to, from, more:vararg
	mov x\to, x\from
	.ifnb \more
	turn \from, \more
	.endif
.endm
slot by_turns
	ldr x17, [x0]
	.irp n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
	mov x\n, x0
	.endr
2:
	turn 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17
	tbnz w0, #0, 2b
	add x9, x1, #0x480
done by_turns

// a large frame: the call checking it has room keeps X2
slot ___chkstk_darwin
	ret
	.size ___chkstk_darwin, . - ___chkstk_darwin
slot by_probe
	mov w9, #0x1000
	bl ___chkstk_darwin
	sub sp, sp, #1, lsl #12
	add x9, x2, #0x480
	add sp, sp, #1, lsl #12
done by_probe
// calls by_and only where by_none, given its address, sets a flag
slot drops
	sub sp, sp, #32
	stp x29, x30, [sp, #16]
	strb wzr, [sp, #8]
	add x0, sp, #8
	bl by_none
	ldrb w8, [sp, #8]
	tbz w8, #1, 3f
	bl by_and
3:
	ldp x29, x30, [sp, #16]
	add sp, sp, #32
	ret
	.size drops, . - drops
// a pointer made in a way no one follows: the offset is still the load's
slot by_sum
	mul x9, x0, x1
	add x9, x2, x9
	add x9, x9, x3
	ldr x0, [x9, #0x480]
	ret
	.size by_sum, . - by_sum
// a pointer each case of a loop sets
slot by_cases
	mov x9, x3
1:
	subs w4, w4, #1
	b.eq 9f
	.irp n, 1, 2, 3, 4, 5, 6, 7, 8
	cmp w4, #\n
	b.ne 2f
	add x9, x3, #(0x10 * \n)
	b 1b
2:
	.endr
	b 1b
9:
	ldr x0, [x9, #0x480]
	ret
	.size by_cases, . - by_cases
// the stack, realigned: no pointer's offset
slot by_aligned
	sub x9, sp, #0x500
	and sp, x9, #0xffffffffffffffe0
	mov x10, sp
	str x0, [sp, #0x480]
	str x0, [x10, #0x480]
	ret
	.size by_aligned, . - by_aligned
// what the caller has in a register functions save (Swift's self)
slot by_held
	ldr x0, [x20, #0x480]
	ret
	.size by_held, . - by_held
// a loop from the function's first instruction
slot by_first
1:
	ldr x9, [x0, #0x480]
	add x0, x0, #0x10
	cbnz x9, 1b
	ret
	.size by_first, . - by_first
// an index that starts again at 0
slot by_wrap
	ldr x9, [x0]
	add x9, x9, #1
	cmp x9, x1
	csel x9, xzr, x9, eq
	adrp x8, table
	add x8, x8, :lo12:table
	ldr w0, [x8, x9, lsl #2]
	ret
	.size by_wrap, . - by_wrap
// an index counted down, and a pointer an index counted down is added to
slot by_down
	mov x9, #9
	adrp x8, table
	add x8, x8, :lo12:table
	mov x11, #0x40
1:
	sub x9, x9, #1
	madd x10, x9, x11, x0
	ldr w1, [x8, x9, lsl #2]
	ldr x2, [x10, #0x480]
	cbnz x9, 1b
	ret
	.size by_down, . - by_down

.data
.globl table
.type table, %object
table:
	.word 1, 2, 3, 4
	.size table, 16
.globl after
.type after, %object
after:
	.word 5
	.size after, 4

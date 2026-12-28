// rda and gd e2e fixture: which code is a part a compiler outlined, and what
// only looks like one. The parts: `kept` works on its caller's x19 and is
// called once, `lent` passes on an address in its caller's stack, and `pair`,
// which could be a function that returns two values, stands between them.
// None: `ask_read` and `ask_write`, which leave a number in x15 for the gate
// they jump to; what `next` calls right behind the call; and the four behind
// it, which handle an exception, on x19: only the unwind table has them, so
// they say nothing of how functions here get their arguments.
//   clang --target=aarch64-linux-gnu -c outlined_once.s && \
//     ld.lld -shared -s outlined_once.o -o outlined_once
	.text
	.macro function name
	.globl \name
	.type \name, %function
\name:
	.endm

	function one
	stp x29, x30, [sp, #-48]!
	str x19, [sp, #16]
	mov x29, sp
	mov x19, x0
	bl kept
	bl get
	cbz x0, 1f
	bl lent
	str x0, [x19]
1:	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #48
	ret

	function two
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	bl get
	cbz x0, 1f
	bl pair
	bl put
	bl lent
	bl pair
	bl put
1:	ldp x29, x30, [sp], #48
	ret

kept:	ldr x1, [x19, #8]
	mov x0, x19
	ret
pair:	mov x1, x0
	mov x0, #1
	ret
lent:	add x0, sp, #32
	mov x1, #16
	b get

	function use
	stp x29, x30, [sp, #-32]!
	str x19, [sp, #16]
	mov x29, sp
	bl ask_read
	cbz x0, 1f
	mov x19, x0
	bl ask_write
	mov x0, x19
	bl ask_read
	bl ask_write
1:	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret

ask_read:
	mov x15, #20
	b gate
ask_write:
	mov x15, #21
	b gate

	function gate
	mov x8, x15
	svc #0
	cmn x0, #1
	b.eq 1f
	ret
1:	mov x0, #0
	ret

	function next
	stp x29, x30, [sp, #-16]!
	bl 1f
1:	ldp x29, x30, [sp], #16
	ret

	.irp n, 1, 2, 3, 4
	.cfi_startproc
	mov x0, x19
	mov x1, #\n
	bl put
	brk #1
	.cfi_endproc
	.endr

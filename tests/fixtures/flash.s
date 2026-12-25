// A Cortex-M program as it lies in flash: one segment, with its literal
// pools and its table among the code (e2e/code.rs, in_a_raw_image):
//   clang --target=thumbv7m-none-eabi -c flash.s -o flash.o
//   llvm-objcopy -O binary flash.o flash.bin
	.syntax unified
	.thumb
	.set BASE, 0x08000000
vectors:
	.word 0x20001000
	.word BASE + (reset - vectors) + 1
	.space 0x38, 0
	.thumb_func
reset:
	push {r4, lr}
	ldr r4, 1f
	bl field
	ldr r0, [r4, #0x24]		// 0x08000084
	pop {r4, pc}
	.balign 4
1:	.word BASE + (records - vectors)
	.thumb_func
field:
	ldr r3, 1f
	add.w r0, r3, r0, lsl #4
	ldr r0, [r0, #8]		// 0x08000068 + 0x10*k
	bx lr
	.balign 4
1:	.word BASE + (records - vectors)
	.balign 16
records:				// 0x08000060
	.space 256, 1

// As accesses_x86_64.s, from R0:
//   clang --target=armv7-linux-gnueabihf -mfpu=neon -c accesses_armv7.s -o accesses_armv7.o
	.syntax unified
	.arch_extension mp
	.globl numbers
	.type numbers, %function
numbers:
	add r1, r0, #0x100
	ldrex r2, [r1]				//: 0x100 read 4
	add r1, r0, #0x110
	ldrexd r2, r3, [r1]			//: 0x110 read 8
	add r1, r0, #0x120
	strexd r4, r2, r3, [r1]			//: 0x120 write 8
	add r1, r0, #0x130
	ldrt r2, [r1], #4			//: 0x130 read 4
	str r2, [r1, #0xc]			//: 0x140 write 4
	add r1, r0, #0x150
	strt r2, [r1], #4			//: 0x150 write 4
	pld [r0, #0x160]			//: 0x160
	pldw [r0, #0x170]			//: 0x170
	ldrd r2, r3, [r0, #0xf0]		//: 0xf0 read 8
	bx lr

	.globl vectors
	.type vectors, %function
vectors:
	add r1, r0, #0x200
	vld4.8 {d0-d3}, [r1]			//: 0x200 read 32
	add r1, r0, #0x220
	vst3.16 {d0, d1, d2}, [r1]		//: 0x220 write 24
	add r1, r0, #0x240
	vld1.16 {d0[]}, [r1]			//: 0x240 read 2
	bx lr

// each register of a list is a pointer of its own
	.globl list
	.type list, %function
list:
	ldm r0, {r1, r2, r3}			//: 0x0 read 12
	ldr r1, [r3, #0x300]			//: 0x300 read 4
	bx lr

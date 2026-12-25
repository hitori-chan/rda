// What an instruction reads and writes at an offset from RDI: a comment has
// the offset, then each access (e2e/code.rs, an_instruction_reads_and_writes):
//   clang --target=x86_64-linux-gnu -c accesses_x86_64.s -o accesses_x86_64.o
	.intel_syntax noprefix
	.globl numbers
	.type numbers, @function
numbers:
	bsr eax, [rdi+0x100]			//: 0x100 read 4
	bsf ecx, [rdi+0x110]			//: 0x110 read 4
	popcnt eax, [rdi+0x120]			//: 0x120 read 4
	lock cmpxchg16b [rdi+0x130]		//: 0x130 read 16,write 16
	lock cmpxchg8b [rdi+0x140]		//: 0x140 read 8,write 8
	lock xadd [rdi+0x150], eax		//: 0x150 read 4,write 4
	prefetcht0 [rdi+0x160]			//: 0x160
	prefetchw [rdi+0x170]			//: 0x170
	clflush [rdi+0x180]			//: 0x180
	cldemote [rdi+0x190]			//: 0x190
	fld tbyte ptr [rdi+0x1a0]		//: 0x1a0 read 10
	fstp tbyte ptr [rdi+0x1b0]		//: 0x1b0 write 10
	movups xmm0, [rdi+0x1c0]		//: 0x1c0 read 16
	movss [rdi+0x1d0], xmm0			//: 0x1d0 write 4
	or dword ptr [rdi+0x1e0], 8		//: 0x1e0 read 4,write 4
	cmp byte ptr [rdi+0x1f0], 3		//: 0x1f0 read 1
	fxsave [rdi+0x700]			//: 0x700 write 512
	fxrstor [rdi+0x900]			//: 0x900 read 512
	ret

	.globl vectors
	.type vectors, @function
vectors:
	vpcmpeqb k1, zmm0, [rdi+0x240]		//: 0x240 read 64
	vpcmpeqb k2, zmm0, [rdi+rax*8+0x2f0]	//: 0x2f0 read 64
	vpgatherdd ymm2, [rdi+ymm1*4+0x340], ymm3 //: 0x340 read 4
	vpscatterdd [rdi+zmm1*4+0x3c0]{k1}, zmm2 //: 0x3c0 write 4
	vmaskmovps [rdi+0x500], ymm1, ymm0	//: 0x500 write 32
	vpcompressb [rdi+0x540]{k1}, zmm0	//: 0x540 write 64
	ret

// a pointer put where the caller made room for it, and read back once the
// stack has moved
	.globl home
	.type home, @function
home:
	mov [rsp+8], rdi
	sub rsp, 0x28
	mov rax, [rsp+0x30]
	mov eax, [rax+0x600]			//: 0x600 read 4
	add rsp, 0x28
	ret

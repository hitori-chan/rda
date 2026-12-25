// rda test fixture: `hfar` returns far, `both` jumps on to it and calls
// `near1`, which returns near.
// Built with: clang --target=i386-linux-gnu -c -o far.o far.s

.text
.globl _start
.type near1,@function
near1: movl $1,%eax
 addl $2,%eax
 ret
.size near1,.-near1
.type hfar,@function
hfar: movl $5,%eax
 lret
.size hfar,.-hfar
.type both,@function
both: call near1
 jmp hfar
.size both,.-both
.type _start,@function
_start: call both
 call near1
 lcall $0,$hfar
 ret
.size _start,.-_start

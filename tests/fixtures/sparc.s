# SPARC, whose code rda doesn't read: the instruction behind each `ret` is
# run before it returns, and is no function, for `what_reads_as_code`
# (e2e/code.rs).
#   clang --target=sparcv9-linux-gnu -c sparc.s -o sparc.o
#   zig ld.lld -s --entry=_start sparc.o -o sparc
        .text
        .globl  _start
        .align  4
_start: call    one
        nop
        call    odd
        nop
1:      ba      1b
        nop
        .align  4
one:    retl
        add     %o0, 1, %o0
        .align  4
two:    save    %sp, -96, %sp
        call    one
        mov     %i0, %o0
        ret
        restore %o0, 2, %o0
        .align  4
odd:    retl
        add     %o0, 3, %o0
        .align  4
! nothing refers to these two
three:  sll     %o0, 3, %o1
        retl
        add     %o1, %o0, %o0
        .align  4
four:   sll     %o0, 5, %o1
        retl
        sub     %o1, %o0, %o0

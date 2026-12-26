# Functions nothing refers to, each behind zeros, for `code_under_an_array`
# (e2e/code.rs): where 4 or 8 of those are left, IDA makes one array of them
# and the next function's first instructions, once the one before is one.
#   clang --target=powerpc64le-linux-gnu -c covered.s -o covered.o
#   zig ld.lld --entry=_start covered.o -o covered && llvm-strip covered
        .text
        .globl  _start
        .p2align 5
_start: bl      four
1:      b       1b
        .p2align 5, 0
four:   ld      4, 16(13)
        cmpld   1, 4
        addi    3, 3, 1
        blr
        .p2align 5, 0
six:    ld      4, 16(13)
        cmpld   1, 4
        addi    3, 3, 1
        addi    3, 3, 2
        addi    3, 3, 3
        blr
        .p2align 5, 0
seven:  ld      4, 16(13)
        cmpld   1, 4
        addi    3, 3, 1
        addi    3, 3, 2
        addi    3, 3, 3
        addi    3, 3, 4
        blr
        .p2align 5, 0
five:   ld      4, 16(13)
        cmpld   1, 4
        addi    3, 3, 1
        addi    3, 3, 2
        blr
        .p2align 5, 0
again:  ld      4, 16(13)
        cmpld   1, 4
        addi    3, 3, 1
        addi    3, 3, 2
        addi    3, 3, 3
        addi    3, 3, 4
        blr
        .p2align 5, 0
three:  ld      4, 16(13)
        cmpld   1, 4
        blr
        .p2align 5, 0
nine:   ld      4, 16(13)
        cmpld   1, 4
        addi    3, 3, 1
        addi    3, 3, 2
        addi    3, 3, 3
        addi    3, 3, 4
        addi    3, 3, 5
        addi    3, 3, 6
        blr

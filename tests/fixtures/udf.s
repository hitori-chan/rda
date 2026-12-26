# Numbers between functions that ARM64 reads as instructions, `UDF`, for
# `what_reads_as_code` (e2e/code.rs).
#   clang --target=aarch64-linux-gnu -c udf.s -o udf.o
#   zig ld.lld -s --entry=_start udf.o -o udf
        .text
        .globl  _start
        .p2align 4
_start: bl      reads
1:      b       1b
        .p2align 4
reads:  adr     x1, few
        ldr     w0, [x1, w0, uxtw #2]
        ret
        .p2align 4
few:    .word   1, 2, 3, 4
alone:  stp     x29, x30, [sp, #-16]!
        bl      reads
        add     w0, w0, #1
        ldp     x29, x30, [sp], #16
        ret
        .p2align 4
last:   add     w0, w0, #3
        ret

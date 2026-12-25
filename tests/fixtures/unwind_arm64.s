// A Windows program for ARM64 as Microsoft's tools lay it out: the cold part
// of each function moved away from it (`first_part`, `second_part`), too far
// for a branch, so that the linker's jumps to them stand between two
// functions (`to_…`), and both after `first`. IDA takes them for what `first`
// goes on to, and the parts with them. The unwind table says which code is a
// function (its codes end with 0xE4), which a part (0xE5 before that), and,
// in a record of the kind 3, that a jump is as the part it leads to.
//   clang --target=aarch64-pc-windows-msvc -c unwind_arm64.s -o unwind_arm64.obj
//   lld-link /dll /noentry /nodefaultlib /debug:none /Brepro /export:first /export:second unwind_arm64.obj /out:unwind_arm64.dll
        .text
        .globl first, second
        .p2align 3
first:  stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        cbz     w0, to_first
        add     w0, w0, #1
back1:  ldp     x29, x30, [sp], #16
        ret
first_end:
to_second:
        adrp    x16, second_part
        add     x16, x16, :lo12:second_part
        br      x16
to_first:
        adrp    x16, first_part
        add     x16, x16, :lo12:first_part
        br      x16

        .p2align 3
second: stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        cmp     w0, #9
        b.hi    to_second
        lsl     w0, w0, #2
back2:  ldp     x29, x30, [sp], #16
        ret
second_end:

        .p2align 3
second_part:
        mov     w0, #0x222
        b       back2
second_part_end:
first_part:
        mov     x9, x0
        mov     w10, #0
1:      ldr     w11, [x9], #4
        add     w10, w10, w11
        cmp     w10, #50
        b.lt    1b
        str     w10, [x9]
        mov     w0, #0x111
        b       back1
first_part_end:

        .section .xdata,"dr"
        .p2align 2
        // size in words | one epilogue, its place in the header | words of codes
whole_first:
        .long   (first_end - first) / 4 | 1 << 21 | 1 << 27
        .byte   0xe1, 0x81, 0xe4, 0xe3  // set_fp, save_fplr_x #16, end
whole_second:
        .long   (second_end - second) / 4 | 1 << 21 | 1 << 27
        .byte   0xe1, 0x81, 0xe4, 0xe3
part_second:
        .long   (second_part_end - second_part) / 4 | 1 << 21 | 1 << 27
        .byte   0xe5, 0xe1, 0x81, 0xe4  // end_c: the prologue is another's
part_first:
        .long   (first_part_end - first_part) / 4 | 1 << 21 | 1 << 27
        .byte   0xe5, 0xe1, 0x81, 0xe4

        .section .pdata,"dr"
        .p2align 2
        .rva    first, whole_first
        .rva    to_second, of_second + 3
        .rva    to_first, of_first + 3
        .rva    second, whole_second
of_second:
        .rva    second_part, part_second
of_first:
        .rva    first_part, part_first

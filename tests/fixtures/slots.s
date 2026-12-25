// rda e2e fixture: calls through a pointer slot, as a dyld shared cache's
// code makes them to other images: the slot's address in X17 (ADRP/ADD),
// its pointer loaded into X16, then BLRAA X16, X17, the slot's address the
// modifier (an address-diversified pointer). IDA gives such a call no
// reference, and Hex-Rays no prototype: through
// `_thread_chkstk_darwin_ptr` (a cache names a slot for its target, here
// in an image nothing maps: the stack probe, its size in X9, which spoils
// X16 and X17 alone) it reads as a call returning a value and spoiling the
// arguments, so `big` loses its own. The slots hold plain pointers, as a
// cache's resolved ones read.
// Built with: clang --target=arm64e-apple-macos14 -c -o slots.o slots.s

        .text
        .globl  __Z6targetii
        .p2align 2
__Z6targetii:
        add     w0, w0, w1
        ret

// int big(int a, int b): a frame the stack probe checks, the arguments
// passed on after it
        .globl  _big
        .p2align 2
_big:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        mov     x9, #0x1030
        adrp    x17, _thread_chkstk_darwin_ptr@PAGE
        add     x17, x17, _thread_chkstk_darwin_ptr@PAGEOFF
        ldr     x16, [x17]
        blraa   x16, x17
        sub     sp, sp, #1, lsl #12
        sub     sp, sp, #0x30
        adrp    x17, _target_slot@PAGE
        add     x17, x17, _target_slot@PAGEOFF
        ldr     x16, [x17]
        blraa   x16, x17
        add     sp, sp, #1, lsl #12
        add     sp, sp, #0x30
        ldp     x29, x30, [sp], #16
        ret

        .section __DATA,__auth_got
        .p2align 3
        .globl  _thread_chkstk_darwin_ptr
_thread_chkstk_darwin_ptr:
        .quad   0x180587cd4
        .globl  _target_slot
_target_slot:
        .quad   __Z6targetii

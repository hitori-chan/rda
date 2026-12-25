// rda test fixture: virtual calls with an argument, as an IOKit driver
// looks up its provider's properties (RTBuddy::_initConfigEDT): the
// provider is a member (`h->dev`, at +0x10) with no type, so only the
// call's discriminator names the method (Reg::getProperty(char const*),
// 0x8264; the vtable pointer with __ZTV3Reg's, 0xc597). The second call
// follows arm64e's check of the vtable pointer (b.eq over a brk), after
// which Hex-Rays' guess at an untyped call loses its arguments.
// `super_get` is a super call (a subclass's getProperty calling Reg's):
// through Reg's vtable by its address, `this` and the key passed on as
// they came, which Hex-Rays' guess at the untyped call leaves out.
// Reg::check calls its cold part, a clone the compiler split off
// (`.cold.1`), which Hex-Rays names as the function it copies. Reg::reset
// reads and writes three of its members.
// Built with: clang --target=arm64e-apple-macos14 -c -o calltype.o calltype.s

        .text
        .globl  _probe
_probe:
        stp     x20, x19, [sp, #-32]!
        stp     x29, x30, [sp, #16]
        add     x29, sp, #16
        mov     x19, x0
        ldr     x0, [x0, #0x10]
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xc597, lsl #48
        autda   x16, x17
        add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        adrp    x1, l_power@PAGE
        add     x1, x1, l_power@PAGEOFF
        mov     x17, x8
        movk    x17, #0x8264, lsl #48
        blraa   x9, x17
        cmp     x0, #0
        cset    w8, ne
        strb    w8, [x19, #0x8]
        ldr     x0, [x19, #0x10]
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xc597, lsl #48
        autda   x16, x17
        mov     x17, x16
        xpacd   x17
        cmp     x16, x17
        b.eq    1f
        brk     #0xc472
1:      add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        adrp    x1, l_gated@PAGE
        add     x1, x1, l_gated@PAGEOFF
        mov     x17, x8
        movk    x17, #0x8264, lsl #48
        blraa   x9, x17
        cmp     x0, #0
        cset    w8, ne
        strb    w8, [x19, #0x9]
        ldp     x29, x30, [sp, #16]
        ldp     x20, x19, [sp], #32
        ret

        .globl  _super_get
_super_get:
        adrp    x8, __ZTV3Reg@PAGE
        add     x8, x8, __ZTV3Reg@PAGEOFF
        ldr     x16, [x8, #0x18]!
        mov     x17, x8
        movk    x17, #0x8264, lsl #48
        braa    x16, x17

        .globl  __ZN3Reg4openEv
__ZN3Reg4openEv:                         // Reg::open, slot 0x0
        mov     w0, #1
        ret

        .globl  __ZN3Reg11getPropertyEPKc
__ZN3Reg11getPropertyEPKc:               // Reg::getProperty(char const*), slot 0x8
        ldrb    w0, [x1]
        ret

        .globl  __ZN3Reg5checkEi
__ZN3Reg5checkEi:                        // Reg::check(int)
        cbnz    w1, 1f
        mov     w0, #0
        ret
1:      stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        bl      __ZN3Reg5checkEi.cold.1

__ZN3Reg5checkEi.cold.1:                 // its cold part: never returns
        brk     #0x1

        .globl  __ZN3Reg5resetEv
__ZN3Reg5resetEv:                        // Reg::reset(): the members it reads and writes
        str     wzr, [x0, #0x10]         // state = 0
        ldr     w8, [x0, #0x14]          // ++count
        add     w8, w8, #1
        str     w8, [x0, #0x14]
        ldrb    w0, [x0, #0x18]          // return flag
        ret

        .section __TEXT,__cstring,cstring_literals
l_power:
        .asciz  "power-managed"
l_gated:
        .asciz  "automatic-rail-gating-enabled"

        .section __DATA,__const
        .p2align 3
        .globl  __ZTV3Reg
__ZTV3Reg:                               // Reg::vtable: [0][0] then the slots
        .quad   0
        .quad   0
        .quad   __ZN3Reg4openEv
        .quad   __ZN3Reg11getPropertyEPKc

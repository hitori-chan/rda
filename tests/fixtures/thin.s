// rda test fixture: a kext thinned out of a kernelcache (arm64e): its
// calls into the kernel go through a stub (`adrl x17, cell; ldr x16,
// [x17]; braa x16, x17`) whose GOT cell holds the kernel's address, as the
// thinning rebased it (0x7001000, IOLog), and Drv's vtable keeps the
// method it inherits from the kernel (0x7002000, OSObject::release).
// tests/fixtures/kc.py writes a kernelcache whose symbols name both.
// Built with: clang --target=arm64e-apple-macos14 -c -o thin.o thin.s

        .text
        .globl  _hello
_hello:                                  // IOLog("thin")
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        adrp    x0, l_msg@PAGE
        add     x0, x0, l_msg@PAGEOFF
        bl      Lstub
        ldp     x29, x30, [sp], #16
        ret

Lstub:                                   // the stub: no symbol, as a kext's
        adrp    x17, l_got@PAGE
        add     x17, x17, l_got@PAGEOFF
        ldr     x16, [x17]
        braa    x16, x17

        .globl  __ZN3Drv4openEv
__ZN3Drv4openEv:                         // Drv::open, slot 0x0
        mov     w0, #1
        ret

        .section __TEXT,__cstring,cstring_literals
l_msg:
        .asciz  "thin"

        .section __DATA_CONST,__auth_got
        .p2align 3
l_got:
        .quad   0x7001000

        .section __DATA,__const
        .p2align 3
        .globl  __ZTV3Drv
__ZTV3Drv:                               // Drv::vtable: [0][0] then the slots
        .quad   0
        .quad   0
        .quad   __ZN3Drv4openEv
        .quad   0x7002000

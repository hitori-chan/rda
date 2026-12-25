// rda e2e fixture: AArch64 code as Apple's arm64e compilers emit it,
// vtables without RTTI (symbols name them, as in a kext) and a 64-bit
// constant built by movz/movk.
//
// Base declares stop and a pure boot, Dev overrides both, and the
// unrelated Chan has submit in boot's slot. A virtual call authenticates
// the pointer it loads with the hash of the mangled name of the method as
// first declared (clang's ptrauth_string_discriminator): Base::boot's
// 0x0cdd for d->boot(), Chan::submit's 0x0b59 for c->submit(); the
// vtable pointer with its root class's vtable's (_ZTV4Base 0x2fa7,
// _ZTV4Chan 0x4460).
// Built with: clang --target=aarch64-linux-gnu -march=armv8.3-a -c -o pac.o pac.s

        .text
        .globl  _ZN4Base4stopEv
        .type   _ZN4Base4stopEv,%function
_ZN4Base4stopEv:                        // Base::stop, slot 0x0
        mov     w0, #0
        ret
        .size   _ZN4Base4stopEv, .-_ZN4Base4stopEv

        .globl  _ZN3Dev4stopEv
        .type   _ZN3Dev4stopEv,%function
_ZN3Dev4stopEv:                         // Dev::stop, slot 0x0
        mov     w0, #2
        ret
        .size   _ZN3Dev4stopEv, .-_ZN3Dev4stopEv

        .globl  _ZN3Dev4bootEv
        .type   _ZN3Dev4bootEv,%function
_ZN3Dev4bootEv:                         // Dev::boot, slot 0x8
        mov     w0, #1
        ret
        .size   _ZN3Dev4bootEv, .-_ZN3Dev4bootEv

        .globl  _ZN4Chan4openEv
        .type   _ZN4Chan4openEv,%function
_ZN4Chan4openEv:                        // Chan::open, slot 0x0
        mov     w0, #3
        ret
        .size   _ZN4Chan4openEv, .-_ZN4Chan4openEv

        .globl  _ZN4Chan6submitEv
        .type   _ZN4Chan6submitEv,%function
_ZN4Chan6submitEv:                      // Chan::submit, slot 0x8
        mov     w0, #4
        ret
        .size   _ZN4Chan6submitEv, .-_ZN4Chan6submitEv

// d->boot(): the vtable pointer authenticated in place, then checked
// (b.eq over a brk) before the slot is loaded.
        .globl  call_boot
        .type   call_boot,%function
call_boot:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0x2fa7, lsl #48
        autda   x16, x17
        mov     x17, x16
        xpacd   x17
        cmp     x16, x17
        b.eq    1f
        brk     #0xc472
1:      add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        mov     x17, x8
        movk    x17, #0x0cdd, lsl #48
        blraa   x9, x17
        ldp     x29, x30, [sp], #16
        ret
        .size   call_boot, .-call_boot

// d->stop() as a tail call, authenticated without the check.
        .globl  call_stop
        .type   call_stop,%function
call_stop:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0x2fa7, lsl #48
        autda   x16, x17
        ldr     x9, [x16]
        mov     x17, x16
        movk    x17, #0xe4da, lsl #48
        braa    x9, x17
        .size   call_stop, .-call_stop

// c->submit(): boot's slot, another method.
        .globl  call_submit
        .type   call_submit,%function
call_submit:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0x4460, lsl #48
        autda   x16, x17
        add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        mov     x17, x8
        movk    x17, #0x0b59, lsl #48
        braa    x9, x17
        .size   call_submit, .-call_submit

// *p = 0x0c08e21e84820490, the constant in four instructions.
        .globl  put_magic
        .type   put_magic,%function
put_magic:
        mov     x8, #0x490
        movk    x8, #0x8482, lsl #16
        movk    x8, #0xe21e, lsl #32
        movk    x8, #0xc08, lsl #48
        str     x8, [x0]
        ret
        .size   put_magic, .-put_magic

        .section .data.rel.ro,"aw"
        .p2align 3
        .globl  _ZTV4Base
        .type   _ZTV4Base,%object
_ZTV4Base:                              // Base::vtable: [0][0] then the slots
        .quad   0
        .quad   0
        .quad   _ZN4Base4stopEv
        .quad   __cxa_pure_virtual
        .size   _ZTV4Base, 32

        .globl  _ZTV3Dev
        .type   _ZTV3Dev,%object
_ZTV3Dev:
        .quad   0
        .quad   0
        .quad   _ZN3Dev4stopEv
        .quad   _ZN3Dev4bootEv
        .size   _ZTV3Dev, 32

        .globl  _ZTV4Chan
        .type   _ZTV4Chan,%object
_ZTV4Chan:
        .quad   0
        .quad   0
        .quad   _ZN4Chan4openEv
        .quad   _ZN4Chan6submitEv
        .size   _ZTV4Chan, 32

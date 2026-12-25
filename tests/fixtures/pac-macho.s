// rda test fixture (pac.s, as Mach-O): AArch64 code as Apple's arm64e
// compilers emit it, vtables without RTTI (symbols name them, as in a
// kext) and a 64-bit constant built by movz/movk.
//
// Base declares stop and a pure boot, Dev overrides both, Arm overrides
// boot and adds tune, and the unrelated Chan has submit in boot's slot.
// (Arm is not in pac.s: a class that inherits stop and sorts before
// Base, for what `apply` links a call to.) A virtual call authenticates
// the pointer it loads with the hash of the mangled name of the method as
// first declared (clang's ptrauth_string_discriminator): Base::boot's
// 0x0cdd for d->boot(), Chan::submit's 0x0b59 for c->submit(); the
// vtable pointer with its root class's vtable's (__ZTV4Base 0x2fa7,
// __ZTV4Chan 0x4460).
// Built with: clang --target=arm64e-apple-macos14 -c -o pac-macho.o pac-macho.s

        .text
// d->boot(): the vtable pointer authenticated in place, then checked
// (b.eq over a brk) before the slot is loaded.
        .globl  _call_boot
_call_boot:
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

// d->stop() as a tail call, authenticated without the check.
        .globl  _call_stop
_call_stop:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0x2fa7, lsl #48
        autda   x16, x17
        ldr     x9, [x16]
        mov     x17, x16
        movk    x17, #0xe4da, lsl #48
        braa    x9, x17

// c->submit(): boot's slot, another method.
        .globl  _call_submit
_call_submit:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0x4460, lsl #48
        autda   x16, x17
        add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        mov     x17, x8
        movk    x17, #0x0b59, lsl #48
        braa    x9, x17

// a->tune(): the slot's address, the call's PAC modifier, built from a
// register holding its offset (as clang emits it for any slot).
        .globl  _call_tune
_call_tune:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0x2fa7, lsl #48
        autda   x16, x17
        mov     x17, #0x10
        add     x16, x16, x17
        ldr     x8, [x16]
        mov     x9, x16
        mov     x17, x9
        movk    x17, #0x4950, lsl #48
        braa    x8, x17

// a->tune() as a tail call, as a kernelcache has it: the vtable pointer
// read in a pair with the next field, the slot with write-back (x16 then
// the slot's address, the modifier).
        .globl  _jump_tune
_jump_tune:
        ldp     x16, x8, [x0]
        mov     x17, x0
        movk    x17, #0x2fa7, lsl #48
        autda   x16, x17
        ldr     x8, [x16, #0x10]!
        mov     x5, x16
        mov     x16, x8
        mov     x17, x5
        movk    x17, #0x4950, lsl #48
        braa    x16, x17

// *p = 0x0c08e21e84820490, the constant in four instructions.
        .globl  _put_magic
_put_magic:
        mov     x8, #0x490
        movk    x8, #0x8482, lsl #16
        movk    x8, #0xe21e, lsl #32
        movk    x8, #0xc08, lsl #48
        str     x8, [x0]
        ret

        .globl  __ZN4Base4stopEv
__ZN4Base4stopEv:                        // Base::stop, slot 0x0
        mov     w0, #0
        ret

        .globl  __ZN3Dev4stopEv
__ZN3Dev4stopEv:                         // Dev::stop, slot 0x0
        mov     w0, #2
        ret

        .globl  __ZN3Dev4bootEv
__ZN3Dev4bootEv:                         // Dev::boot, slot 0x8
        mov     w0, #1
        ret

        .globl  __ZN4Chan4openEv
__ZN4Chan4openEv:                        // Chan::open, slot 0x0
        mov     w0, #3
        ret

        .globl  __ZN4Chan6submitEv
__ZN4Chan6submitEv:                      // Chan::submit, slot 0x8
        mov     w0, #4
        ret

        .globl  __ZN3Arm4bootEv
__ZN3Arm4bootEv:                         // Arm::boot, slot 0x8
        mov     w0, #5
        ret

        .globl  __ZN3Arm4tuneEv
__ZN3Arm4tuneEv:                         // Arm::tune, slot 0x10
        mov     w0, #6
        ret

        .section __DATA,__const
        .p2align 3
        .globl  __ZTV4Base
__ZTV4Base:                              // Base::vtable: [0][0] then the slots
        .quad   0
        .quad   0
        .quad   __ZN4Base4stopEv
        .quad   ___cxa_pure_virtual

        .globl  __ZTV3Dev
__ZTV3Dev:
        .quad   0
        .quad   0
        .quad   __ZN3Dev4stopEv
        .quad   __ZN3Dev4bootEv

        .globl  __ZTV4Chan
__ZTV4Chan:
        .quad   0
        .quad   0
        .quad   __ZN4Chan4openEv
        .quad   __ZN4Chan6submitEv

        .globl  __ZTV3Arm
__ZTV3Arm:
        .quad   0
        .quad   0
        .quad   __ZN4Base4stopEv
        .quad   __ZN3Arm4bootEv
        .quad   __ZN3Arm4tuneEv

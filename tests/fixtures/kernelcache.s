// rda test fixture: a kext's classes in a kernelcache (arm64e). A
// pure virtual slot holds the kernel's ___cxa_pure_virtual (libkern's
// OSRuntime.cpp defines it), a function in the database, where a kext on
// its own imports it (pac.s, iokit.s).
//
// clang's code (clang++ --target=arm64e-apple-macos14 -fapple-kext
// -fno-rtti -O1 -S) for
//
//     extern "C" void __cxa_pure_virtual() { __builtin_trap(); }
//     struct AGXFirmware {
//         virtual int init();
//         virtual int bootFirmware() = 0;
//         virtual int powerOff() = 0;
//     };
//     struct AGXArmFirmware : AGXFirmware {
//         int bootFirmware() override;
//     };
//     int AGXFirmware::init() { return 0; }
//     int AGXArmFirmware::bootFirmware() { return 1; }
//     int call_boot(AGXFirmware *f) { return f->bootFirmware() + 1; }
//     int call_init(AGXFirmware *f) { return f->init(); }
//
// with the vtables' slots as plain pointers: IDA leaves an object file's
// authenticated relocations unapplied. No class here overrides powerOff:
// its slot stays pure in both vtables. A call authenticates with the hash
// of the mangled name of the method as first declared:
// AGXFirmware::bootFirmware 0xb2c6 (AGXArmFirmware::bootFirmware's own
// name hashes to 0xe4ab), AGXFirmware::init 0x22f5; the vtable pointer
// with _ZTV11AGXFirmware's 0xcc9.
// Built with: clang --target=arm64e-apple-macos14 -c -o kernelcache.o kernelcache.s

        .text
        .globl  ___cxa_pure_virtual
        .p2align 2
___cxa_pure_virtual:                    // the kernel's
        brk     #0x1

        .globl  __ZN11AGXFirmware4initEv
        .p2align 2
__ZN11AGXFirmware4initEv:               // AGXFirmware::init, slot 0x0
        mov     w0, #0
        ret

        .globl  __ZN14AGXArmFirmware12bootFirmwareEv
        .p2align 2
__ZN14AGXArmFirmware12bootFirmwareEv:   // AGXArmFirmware::bootFirmware, slot 0x8
        mov     w0, #1
        ret

// f->bootFirmware() + 1: AGXFirmware's pure slot.
        .globl  __Z9call_bootP11AGXFirmware
        .p2align 2
__Z9call_bootP11AGXFirmware:
        pacibsp
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcc9, lsl #48
        autda   x16, x17
        mov     x17, x16
        xpacd   x17
        cmp     x16, x17
        b.eq    Lauth_success_0
        brk     #0xc472
Lauth_success_0:
        ldr     x8, [x16, #8]!
        movk    x16, #0xb2c6, lsl #48
        blraa   x8, x16
        add     w0, w0, #1
        ldp     x29, x30, [sp], #16
        retab

// f->init() as a tail call.
        .globl  __Z9call_initP11AGXFirmware
        .p2align 2
__Z9call_initP11AGXFirmware:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcc9, lsl #48
        autda   x16, x17
        mov     x17, x16
        xpacd   x17
        cmp     x16, x17
        b.eq    Lauth_success_1
        brk     #0xc472
Lauth_success_1:
        ldr     x1, [x16]
        movk    x16, #0x22f5, lsl #48
        braa    x1, x16

        .section __DATA,__const
        .globl  __ZTV11AGXFirmware
        .p2align 3
__ZTV11AGXFirmware:                     // AGXFirmware::vtable: [0][0], the slots, 0
        .quad   0
        .quad   0
        .quad   __ZN11AGXFirmware4initEv
        .quad   ___cxa_pure_virtual
        .quad   ___cxa_pure_virtual
        .quad   0

        .globl  __ZTV14AGXArmFirmware
        .p2align 3
__ZTV14AGXArmFirmware:
        .quad   0
        .quad   0
        .quad   __ZN11AGXFirmware4initEv
        .quad   __ZN14AGXArmFirmware12bootFirmwareEv
        .quad   ___cxa_pure_virtual
        .quad   0

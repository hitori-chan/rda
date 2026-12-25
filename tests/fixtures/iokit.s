// rda test fixture: an IOKit kext's classes as Apple's arm64e compilers
// emit them, vtables without RTTI (symbols name them).
//
// Drv derives from IOService, a class in another image (the kernel), and
// Sub from Drv; Look derives from OSObject (another image too) and is
// shaped like Drv: its vtable fits under Sub's slot by slot. Mid derives
// from OSObject and has no vtable (abstract: the compiler left it out);
// Leaf derives from Mid and overrides the ping Mid declares. Drv's
// metaclass, Drv::MetaClass, has a vtable of its own. The static
// initializer registers each class's metaclass, which names its base and
// its objects' size: OSMetaClass::OSMetaClass(&C::gMetaClass, "C",
// &Base::gMetaClass, size). Slot 0x0 and 0x18 hold imports: release, which
// libkern's OSMetaClassBase declares, and IOService::stop. Sub::state
// reads a member of the Drv it derives from.
//
// A call authenticates with the hash of the mangled name of the method as
// first declared: OSMetaClassBase::release 0x3a87, IOService::start
// (_ZN9IOService5startEPS_) 0x3c68, Drv::boot 0x84c5, Look::boot 0x6f53,
// IOService::stop 0xb085, Mid::ping 0x16c; the vtable pointer with
// _ZTV15OSMetaClassBase's 0xcda1. A qualified call (super::stop(),
// -fapple-kext) goes through the named class's vtable: from the GOT for
// IOService, by its address for Drv.
// Built with: clang --target=arm64e-apple-macos14 -c -o iokit.o iokit.s

        .text
// o->release(): an import's slot, a libkern method.
        .globl  _call_release
_call_release:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        ldr     x9, [x16]
        mov     x17, x16
        movk    x17, #0x3a87, lsl #48
        braa    x9, x17

// d->start(p): Drv's override of IOService::start, named in IOService.
        .globl  _call_start
_call_start:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        mov     x17, x8
        movk    x17, #0x3c68, lsl #48
        braa    x9, x17

// s->boot(): Drv::boot, Sub's override.
        .globl  _call_boot
_call_boot:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        add     x8, x16, #0x10
        ldr     x9, [x16, #0x10]
        mov     x17, x8
        movk    x17, #0x84c5, lsl #48
        braa    x9, x17

// l->boot(): the same slot, Look's method.
        .globl  _call_look
_call_look:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        add     x8, x16, #0x10
        ldr     x9, [x16, #0x10]
        mov     x17, x8
        movk    x17, #0x6f53, lsl #48
        braa    x9, x17

// m->ping(): Mid::ping, Leaf's override.
        .globl  _call_ping
_call_ping:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        mov     x17, x8
        movk    x17, #0x16c, lsl #48
        braa    x9, x17

// Drv::stop's super::stop(p): through IOService's vtable, from the GOT.
        .globl  _super_stop
_super_stop:
        adrp    x1, __ZTV9IOService@GOTPAGE
        ldr     x1, [x1, __ZTV9IOService@GOTPAGEOFF]
        ldr     x16, [x1, #0x28]!
        mov     x17, x1
        movk    x17, #0xb085, lsl #48
        braa    x16, x17

// Sub::boot's Drv::boot(): through Drv's vtable, by its address.
        .globl  _super_boot
_super_boot:
        adrp    x1, __ZTV3Drv@PAGE
        add     x1, x1, __ZTV3Drv@PAGEOFF
        ldr     x16, [x1, #0x20]!
        mov     x17, x1
        movk    x17, #0x84c5, lsl #48
        braa    x16, x17

// The metaclasses (the init array lists the function): Look's and Mid's
// base loaded once into x19, Sub's size in two instructions.
        .globl  __GLOBAL__sub_I_iokit.cpp
__GLOBAL__sub_I_iokit.cpp:
        stp     x20, x19, [sp, #-32]!
        stp     x29, x30, [sp, #16]
        adrp    x19, __ZN8OSObject10gMetaClassE@GOTPAGE
        ldr     x19, [x19, __ZN8OSObject10gMetaClassE@GOTPAGEOFF]
        adrp    x0, __ZN3Drv10gMetaClassE@PAGE
        add     x0, x0, __ZN3Drv10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.Drv@PAGE
        add     x1, x1, l_.str.Drv@PAGEOFF
        adrp    x2, __ZN9IOService10gMetaClassE@GOTPAGE
        ldr     x2, [x2, __ZN9IOService10gMetaClassE@GOTPAGEOFF]
        mov     w3, #0x88
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        adrp    x0, __ZN3Sub10gMetaClassE@PAGE
        add     x0, x0, __ZN3Sub10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.Sub@PAGE
        add     x1, x1, l_.str.Sub@PAGEOFF
        adrp    x2, __ZN3Drv10gMetaClassE@PAGE
        add     x2, x2, __ZN3Drv10gMetaClassE@PAGEOFF
        mov     w3, #0x2345
        movk    w3, #0x1, lsl #16
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        adrp    x0, __ZN4Look10gMetaClassE@PAGE
        add     x0, x0, __ZN4Look10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.Look@PAGE
        add     x1, x1, l_.str.Look@PAGEOFF
        mov     x2, x19
        mov     w3, #0x40
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        adrp    x0, __ZN3Mid10gMetaClassE@PAGE
        add     x0, x0, __ZN3Mid10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.Mid@PAGE
        add     x1, x1, l_.str.Mid@PAGEOFF
        mov     x2, x19
        mov     w3, #0x30
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        adrp    x0, __ZN4Leaf10gMetaClassE@PAGE
        add     x0, x0, __ZN4Leaf10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.Leaf@PAGE
        add     x1, x1, l_.str.Leaf@PAGEOFF
        adrp    x2, __ZN3Mid10gMetaClassE@PAGE
        add     x2, x2, __ZN3Mid10gMetaClassE@PAGEOFF
        mov     w3, #0x38
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        ldp     x29, x30, [sp, #16]
        ldp     x20, x19, [sp], #32
        ret

        .globl  __ZN3Drv5startEP9IOService
__ZN3Drv5startEP9IOService:             // Drv::start, slot 0x8
        mov     w0, #1
        ret

        .globl  __ZN3Drv4bootEv
__ZN3Drv4bootEv:                        // Drv::boot, slot 0x10
        mov     w0, #2
        ret

        .globl  __ZN3Sub5startEP9IOService
__ZN3Sub5startEP9IOService:             // Sub::start, slot 0x8
        mov     w0, #3
        ret

        .globl  __ZN3Sub4bootEv
__ZN3Sub4bootEv:                        // Sub::boot, slot 0x10
        mov     w0, #4
        ret

        .globl  __ZN4Look5startEP9IOService
__ZN4Look5startEP9IOService:            // Look::start, slot 0x8
        mov     w0, #5
        ret

        .globl  __ZN4Look4bootEv
__ZN4Look4bootEv:                       // Look::boot, slot 0x10
        mov     w0, #6
        ret

        .globl  __ZN4Leaf4pingEv
__ZN4Leaf4pingEv:                       // Leaf::ping, slot 0x8
        mov     w0, #7
        ret

        .globl  __ZNK3Drv9MetaClass5allocEv
__ZNK3Drv9MetaClass5allocEv:            // Drv::MetaClass::alloc
        mov     x0, #0
        ret

        .globl  __ZN3Sub5stateEv
__ZN3Sub5stateEv:                       // Sub::state, not virtual: a member of Drv's part
        ldr     w0, [x0, #0x80]
        ret

        .section __TEXT,__cstring,cstring_literals
l_.str.Drv:
        .asciz  "Drv"
l_.str.Sub:
        .asciz  "Sub"
l_.str.Look:
        .asciz  "Look"
l_.str.Mid:
        .asciz  "Mid"
l_.str.Leaf:
        .asciz  "Leaf"

        .section __DATA,__const
        .p2align 3
        .globl  __ZTV3Drv
__ZTV3Drv:                              // Drv::vtable: [0][0] then the slots
        .quad   0
        .quad   0
        .quad   __ZNK8OSObject7releaseEv
        .quad   __ZN3Drv5startEP9IOService
        .quad   __ZN3Drv4bootEv
        .quad   __ZN9IOService4stopEPS_

        .globl  __ZTV3Sub
__ZTV3Sub:
        .quad   0
        .quad   0
        .quad   __ZNK8OSObject7releaseEv
        .quad   __ZN3Sub5startEP9IOService
        .quad   __ZN3Sub4bootEv
        .quad   __ZN9IOService4stopEPS_

        .globl  __ZTV4Look
__ZTV4Look:
        .quad   0
        .quad   0
        .quad   __ZNK8OSObject7releaseEv
        .quad   __ZN4Look5startEP9IOService
        .quad   __ZN4Look4bootEv

        .globl  __ZTV4Leaf
__ZTV4Leaf:
        .quad   0
        .quad   0
        .quad   __ZNK8OSObject7releaseEv
        .quad   __ZN4Leaf4pingEv

        .globl  __ZTVN3Drv9MetaClassE
__ZTVN3Drv9MetaClassE:                  // Drv::MetaClass::vtable
        .quad   0
        .quad   0
        .quad   __ZNK3Drv9MetaClass5allocEv

        .section __DATA,__mod_init_func,mod_init_funcs
        .p2align 3
        .quad   __GLOBAL__sub_I_iokit.cpp

        .globl  __ZN3Drv10gMetaClassE
.zerofill __DATA,__bss,__ZN3Drv10gMetaClassE,40,3
        .globl  __ZN3Sub10gMetaClassE
.zerofill __DATA,__bss,__ZN3Sub10gMetaClassE,40,3
        .globl  __ZN4Look10gMetaClassE
.zerofill __DATA,__bss,__ZN4Look10gMetaClassE,40,3
        .globl  __ZN3Mid10gMetaClassE
.zerofill __DATA,__bss,__ZN3Mid10gMetaClassE,40,3
        .globl  __ZN4Leaf10gMetaClassE
.zerofill __DATA,__bss,__ZN4Leaf10gMetaClassE,40,3

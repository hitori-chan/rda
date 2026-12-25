// rda test fixture: a family kext's classes, as iokit.s, and its calls of
// the methods a driver (driver.s, another image) overrides.
//
// FamBase derives from IOService (the kernel's) and declares boot; Fam
// derives from FamBase and declares tick. The unrelated Chan derives from
// OSObject and has a boot of its own in boot's slot. UPPipe is a plain
// class (no registration: the display families' kind) declaring flush and
// reset. Slots: 0x0 release, 0x8 start (IOService's, an import here), 0x10
// boot, 0x18 tick; UPPipe's 0x0 flush, 0x8 reset.
//
// A call authenticates with the hash of the mangled name of the method as
// first declared: IOService::start 0x3c68, FamBase::boot 0xeeba, Fam::tick
// 0x3922, Chan::boot 0xfb1e, UPPipe::flush 0xe104; the vtable pointer with
// _ZTV15OSMetaClassBase's 0xcda1 (UPPipe's own, _ZTV6UPPipe, 0xe0e4).
// Fam::assist and Fam::helper are functions the driver calls: assist by
// its symbol, helper by its address (0x1000, past everything the driver
// maps), as a kernelcache's kexts call one another.
// Built with: clang --target=arm64e-apple-macos14 -c -o family.o family.s

        .text
// f->start(p): IOService::start.
        .globl  _fam_start
_fam_start:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        mov     x17, x8
        movk    x17, #0x3c68, lsl #48
        braa    x9, x17

// b->boot(): FamBase::boot.
        .globl  _fam_boot
_fam_boot:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        add     x8, x16, #0x10
        ldr     x9, [x16, #0x10]
        mov     x17, x8
        movk    x17, #0xeeba, lsl #48
        braa    x9, x17

// f->tick(): Fam::tick.
        .globl  _fam_tick
_fam_tick:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        add     x8, x16, #0x18
        ldr     x9, [x16, #0x18]
        mov     x17, x8
        movk    x17, #0x3922, lsl #48
        braa    x9, x17

// c->boot(): Chan::boot, through FamBase::boot's slot.
        .globl  _chan_boot
_chan_boot:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xcda1, lsl #48
        autda   x16, x17
        add     x8, x16, #0x10
        ldr     x9, [x16, #0x10]
        mov     x17, x8
        movk    x17, #0xfb1e, lsl #48
        braa    x9, x17

// p->flush(): UPPipe::flush.
        .globl  _pipe_flush
_pipe_flush:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xe0e4, lsl #48
        autda   x16, x17
        ldr     x9, [x16]
        mov     x17, x16
        movk    x17, #0xe104, lsl #48
        braa    x9, x17

// The metaclasses (the init array lists the function).
        .globl  __GLOBAL__sub_I_family.cpp
__GLOBAL__sub_I_family.cpp:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        adrp    x0, __ZN7FamBase10gMetaClassE@PAGE
        add     x0, x0, __ZN7FamBase10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.FamBase@PAGE
        add     x1, x1, l_.str.FamBase@PAGEOFF
        adrp    x2, __ZN9IOService10gMetaClassE@GOTPAGE
        ldr     x2, [x2, __ZN9IOService10gMetaClassE@GOTPAGEOFF]
        mov     w3, #0x90
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        adrp    x0, __ZN3Fam10gMetaClassE@PAGE
        add     x0, x0, __ZN3Fam10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.Fam@PAGE
        add     x1, x1, l_.str.Fam@PAGEOFF
        adrp    x2, __ZN7FamBase10gMetaClassE@PAGE
        add     x2, x2, __ZN7FamBase10gMetaClassE@PAGEOFF
        mov     w3, #0xa0
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        adrp    x0, __ZN4Chan10gMetaClassE@PAGE
        add     x0, x0, __ZN4Chan10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.Chan@PAGE
        add     x1, x1, l_.str.Chan@PAGEOFF
        adrp    x2, __ZN8OSObject10gMetaClassE@GOTPAGE
        ldr     x2, [x2, __ZN8OSObject10gMetaClassE@GOTPAGEOFF]
        mov     w3, #0x20
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        ldp     x29, x30, [sp], #16
        ret

        .globl  __ZN7FamBase4bootEv
__ZN7FamBase4bootEv:                    // FamBase::boot, slot 0x10
        mov     w0, #1
        ret

        .globl  __ZN3Fam4tickEv
__ZN3Fam4tickEv:                        // Fam::tick, slot 0x18
        mov     w0, #2
        ret

        .globl  __ZN4Chan4openEv
__ZN4Chan4openEv:                       // Chan::open, slot 0x8
        mov     w0, #3
        ret

        .globl  __ZN4Chan4bootEv
__ZN4Chan4bootEv:                       // Chan::boot, slot 0x10
        mov     w0, #4
        ret

        .globl  __ZN6UPPipe5flushEv
__ZN6UPPipe5flushEv:                    // UPPipe::flush, slot 0x0
        mov     w0, #5
        ret

        .globl  __ZN6UPPipe5resetEv
__ZN6UPPipe5resetEv:                    // UPPipe::reset, slot 0x8
        mov     w0, #6
        ret

        .globl  __ZN3Fam6assistEv
__ZN3Fam6assistEv:                      // Fam::assist: the driver calls its symbol
        mov     w0, #7
        ret

        .p2align 12
        .globl  __ZN3Fam6helperEv
__ZN3Fam6helperEv:                      // Fam::helper, at 0x1000: the driver calls its address
        mov     w0, #8
        ret

        .section __TEXT,__cstring,cstring_literals
l_.str.FamBase:
        .asciz  "FamBase"
l_.str.Fam:
        .asciz  "Fam"
l_.str.Chan:
        .asciz  "Chan"

        .section __DATA,__const
        .p2align 3
        .globl  __ZTV7FamBase
__ZTV7FamBase:                          // FamBase::vtable: [0][0] then the slots
        .quad   0
        .quad   0
        .quad   __ZNK8OSObject7releaseEv
        .quad   __ZN9IOService5startEPS_
        .quad   __ZN7FamBase4bootEv

        .globl  __ZTV3Fam
__ZTV3Fam:
        .quad   0
        .quad   0
        .quad   __ZNK8OSObject7releaseEv
        .quad   __ZN9IOService5startEPS_
        .quad   __ZN7FamBase4bootEv
        .quad   __ZN3Fam4tickEv

        .globl  __ZTV4Chan
__ZTV4Chan:
        .quad   0
        .quad   0
        .quad   __ZNK8OSObject7releaseEv
        .quad   __ZN4Chan4openEv
        .quad   __ZN4Chan4bootEv

        .globl  __ZTV6UPPipe
__ZTV6UPPipe:
        .quad   0
        .quad   0
        .quad   __ZN6UPPipe5flushEv
        .quad   __ZN6UPPipe5resetEv

        .section __DATA,__mod_init_func,mod_init_funcs
        .p2align 3
        .quad   __GLOBAL__sub_I_family.cpp

        .globl  __ZN7FamBase10gMetaClassE
.zerofill __DATA,__bss,__ZN7FamBase10gMetaClassE,40,3
        .globl  __ZN3Fam10gMetaClassE
.zerofill __DATA,__bss,__ZN3Fam10gMetaClassE,40,3
        .globl  __ZN4Chan10gMetaClassE
.zerofill __DATA,__bss,__ZN4Chan10gMetaClassE,40,3

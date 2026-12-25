// rda test fixture: a driver kext (arm64e, as iokit.s) whose classes
// derive from a family's (family.s, another image), and its calls into
// the family.
//
// Drv derives from the family's Fam (its registration names Fam's
// metaclass, an import) and overrides start, boot and tick, which the
// family's classes declare (start IOService, boot FamBase, tick Fam: this
// image knows Fam alone). Pipe is a plain class (no registration) that
// derives from the family's UPPipe and overrides flush; its reset slot
// holds the family's UPPipe::reset.
// _drv_helper calls the family's Fam::helper by its address (0x1000, which
// nothing here maps: a kernelcache's kexts call one another so), and
// _drv_assist calls Fam::assist through its symbol.
// Built with: clang --target=arm64e-apple-macos14 -c -o driver.o driver.s

        .text
// helper(): bl 0x1000, from 0x0 (the first instruction of the image).
        .globl  _drv_helper
_drv_helper:
        .inst   0x94000400
        ret

// assist(): through the symbol.
        .globl  _drv_assist
_drv_assist:
        b       __ZN3Fam6assistEv

// The metaclass (the init array lists the function).
        .globl  __GLOBAL__sub_I_driver.cpp
__GLOBAL__sub_I_driver.cpp:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        adrp    x0, __ZN3Drv10gMetaClassE@PAGE
        add     x0, x0, __ZN3Drv10gMetaClassE@PAGEOFF
        adrp    x1, l_.str.Drv@PAGE
        add     x1, x1, l_.str.Drv@PAGEOFF
        adrp    x2, __ZN3Fam10gMetaClassE@GOTPAGE
        ldr     x2, [x2, __ZN3Fam10gMetaClassE@GOTPAGEOFF]
        mov     w3, #0xb0
        bl      __ZN11OSMetaClassC2EPKcPKS_j
        ldp     x29, x30, [sp], #16
        ret

        .globl  __ZN3Drv5startEP9IOService
__ZN3Drv5startEP9IOService:             // Drv::start, slot 0x8
        mov     w0, #1
        ret

        .globl  __ZN3Drv4bootEv
__ZN3Drv4bootEv:                        // Drv::boot, slot 0x10
        mov     w0, #2
        ret

        .globl  __ZN3Drv4tickEv
__ZN3Drv4tickEv:                        // Drv::tick, slot 0x18
        mov     w0, #3
        ret

        .globl  __ZN4Pipe5flushEv
__ZN4Pipe5flushEv:                      // Pipe::flush, slot 0x0
        mov     w0, #4
        ret

        .section __TEXT,__cstring,cstring_literals
l_.str.Drv:
        .asciz  "Drv"

        .section __DATA,__const
        .p2align 3
        .globl  __ZTV3Drv
__ZTV3Drv:                              // Drv::vtable: [0][0] then the slots
        .quad   0
        .quad   0
        .quad   __ZNK8OSObject7releaseEv
        .quad   __ZN3Drv5startEP9IOService
        .quad   __ZN3Drv4bootEv
        .quad   __ZN3Drv4tickEv

        .globl  __ZTV4Pipe
__ZTV4Pipe:
        .quad   0
        .quad   0
        .quad   __ZN4Pipe5flushEv
        .quad   __ZN6UPPipe5resetEv

        .section __DATA,__mod_init_func,mod_init_funcs
        .p2align 3
        .quad   __GLOBAL__sub_I_driver.cpp

        .globl  __ZN3Drv10gMetaClassE
.zerofill __DATA,__bss,__ZN3Drv10gMetaClassE,40,3

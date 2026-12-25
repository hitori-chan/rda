// rda e2e fixture: a stripped IOKit user client's external methods, the
// older way: its externalMethod hands IOUserClient::externalMethod the
// selector's IOExternalMethodDispatch (0x18 bytes: the handler, the scalar
// and structure sizes it checks) in X3. A selector below 3 indexes one of
// two tables (`&table[selector]`, the restricted one by a flag, as
// IOGPUDeviceUserClient picks); 7 has an entry of its own a branch picks,
// 9 one a CSEL picks (as AGXDeviceUserClient's). The table's entry 1
// holds no handler. The handlers have no symbols, as in a stripped
// driver, so IDA names them sub_….
// Built with: clang --target=arm64e-apple-macos14 -c -o legacy.o legacy.s

        .text
// LegacyUserClient::externalMethod(unsigned int, IOExternalMethodArguments*,
//     IOExternalMethodDispatch*, OSObject*, void*)
        .globl  __ZN16LegacyUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
        .p2align 2
__ZN16LegacyUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv:
        cmp     w1, #2
        b.hi    Lmore
        ldrb    w9, [x0, #0x100]
        adrp    x8, l_methods@PAGE
        add     x8, x8, l_methods@PAGEOFF
        adrp    x10, l_restricted@PAGE
        add     x10, x10, l_restricted@PAGEOFF
        cmp     w9, #0
        csel    x8, x8, x10, eq
        mov     w9, #0x18
        umaddl  x3, w1, w9, x8
        mov     x4, x0
        b       __ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
Lmore:
        cmp     w1, #7
        b.ne    Lnine
        adrp    x3, l_seven@PAGE
        add     x3, x3, l_seven@PAGEOFF
        mov     x4, x0
        b       __ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
Lnine:
        adrp    x8, l_nine@PAGE
        add     x8, x8, l_nine@PAGEOFF
        cmp     w1, #9
        csel    x3, x8, x3, eq
        csel    x4, x0, x4, eq
        b       __ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv

        .p2align 2
Lopen:                                   // selector 0
        mov     w0, #0
        ret
        .p2align 2
Lclose:                                  // selector 2
        ldr     x8, [x2]
        mov     w0, #0
        ret
        .p2align 2
Ldenied:                                 // every restricted selector
        mov     w0, #0x2e2
        movk    w0, #0xe000, lsl #16
        ret
        .p2align 2
Lseven:                                  // selector 7
        mov     w0, #7
        ret
        .p2align 2
Lninth:                                  // selector 9
        mov     w0, #9
        ret

        .section __DATA,__const
        .p2align 3
l_methods:
        .quad   Lopen                    // 0: 1 scalar in, nothing out
        .long   1, 0, 0, 0
        .quad   0                        // 1: no handler
        .long   0, 0, 0, 0
        .quad   Lclose                   // 2: a 0x20-byte structure in, 2 scalars out
        .long   0, 0x20, 2, 0
l_restricted:
        .rept   3
        .quad   Ldenied                  // nothing in or out
        .long   0, 0, 0, 0
        .endr
l_seven:
        .quad   Lseven                   // a structure of any size in and out
        .long   0, 0xffffffff, 0, 0xffffffff
l_nine:
        .quad   Lninth                   // 2 scalars in, 1 out
        .long   2, 0, 1, 0

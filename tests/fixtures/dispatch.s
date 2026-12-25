// rda e2e fixture: a stripped IOKit user client's external methods. Its
// externalMethod hands IOUserClient2022::dispatchExternalMethod one of two
// tables of IOExternalMethodDispatch2022 (0x28 bytes: the handler, the
// scalar and structure sizes it checks, async allowed, the entitlement it
// needs) in X3, as IOSurface picks its restricted one by a flag, and their
// number in X4. The restricted table's entries all hold one handler, as
// XNU's RootDomainUserClient's do; the other's last two share one. A
// plain function hands over a third table. The handlers have no symbols,
// as in a stripped driver, so IDA names them sub_….
// Built with: clang --target=arm64e-apple-macos14 -c -o dispatch.o dispatch.s

        .text
// DemoUserClient::externalMethod(unsigned int, IOExternalMethodArgumentsOpaque*)
        .globl  __ZN14DemoUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque
        .p2align 2
__ZN14DemoUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque:
        adrp    x8, l_restricted@PAGE
        add     x8, x8, l_restricted@PAGEOFF
        ldrb    w9, [x0, #0x11f]
        adrp    x10, l_methods@PAGE
        add     x10, x10, l_methods@PAGEOFF
        cmp     w9, #0
        csel    x3, x10, x8, eq
        mov     w4, #4
        mov     x5, x0
        mov     x6, #0
        b       __ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv

        .globl  _demo_dispatch
        .p2align 2
_demo_dispatch:                          // of no class
        adrp    x3, l_other@PAGE
        add     x3, x3, l_other@PAGEOFF
        mov     w4, #1
        mov     x5, x0
        mov     x6, #0
        b       __ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv

        .p2align 2
Lopen:                                   // selector 0
        mov     w0, #0
        ret
        .p2align 2
Lsubmit:                                 // selector 1
        ldr     x8, [x2]
        mov     w0, #0
        ret
        .p2align 2
Lclose:                                  // selectors 2 and 3
        mov     w0, #0x2c2
        movk    w0, #0xe000, lsl #16
        ret
        .p2align 2
Ldenied:                                 // every restricted selector
        mov     w0, #0x2e2
        movk    w0, #0xe000, lsl #16
        ret
        .p2align 2
Lother:                                  // demo_dispatch's selector 0
        mov     w0, #1
        ret

        .section __TEXT,__cstring,cstring_literals
l_ent:
        .asciz  "com.apple.private.demo-submit"

        .section __DATA,__const
        .p2align 3
l_methods:
        .quad   Lopen                    // 0: nothing in or out
        .long   0, 0, 0, 0
        .byte   0
        .space  7
        .quad   0
        .quad   Lsubmit                  // 1: 2 scalars and 0x10 bytes in, 1 scalar out, async, an entitlement
        .long   2, 0x10, 1, 0
        .byte   1
        .space  7
        .quad   l_ent
        .quad   Lclose                   // 2: any structure in
        .long   0, 0xffffffff, 0, 0
        .byte   0
        .space  7
        .quad   0
        .quad   Lclose                   // 3: 1 scalar in
        .long   1, 0, 0, 0
        .byte   0
        .space  7
        .quad   0
l_restricted:
        .rept   4
        .quad   Ldenied                  // nothing in or out
        .long   0, 0, 0, 0
        .byte   0
        .space  7
        .quad   0
        .endr
l_other:
        .quad   Lother
        .long   0, 0, 0, 0
        .byte   0
        .space  7
        .quad   0

// rda test fixture: C++ classes as Apple's arm64e compilers emit them,
// vtables without RTTI (symbols name them, as in a kext).
//
// Fend declares irq(int) and implements release(); the compiler left its
// vtable out (an abstract class) and nothing registers it. G1::Com,
// abstract too, overrides irq. G1::Chin's vtable holds Fend::release,
// G1::Com::irq and its own dump. The unrelated Other has kick(int) in irq's
// slot. A virtual call authenticates the pointer it loads with the hash of
// the mangled name of the method as first declared: Fend::irq 0xfbdc (not
// G1::Com::irq's 0x5323), Other::kick 0x1b78; the vtable pointer with its
// root class's vtable's (_ZTV4Fend 0x0282, _ZTV5Other 0xfc71).
//
// Stack<int> is a template class with a vtable; reset is a tail call to
// grow. G1::Chin::wire, not virtual, takes an Unknown *: a type the
// database doesn't have. IDA makes no prototype for any of these methods (it
// can't read a template class's name, nor a type it lacks): rda's types
// pass gives each its `this` from the mangled name.
// Built with: clang --target=arm64e-apple-macos14 -c -o inherit.o inherit.s

        .text
// c->irq(1): Fend::irq, through slot 0x8.
        .globl  _call_irq
_call_irq:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0x0282, lsl #48
        autda   x16, x17
        add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        mov     w1, #1
        mov     x17, x8
        movk    x17, #0xfbdc, lsl #48
        braa    x9, x17

// o->kick(2): another method in the same slot.
        .globl  _call_kick
_call_kick:
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0xfc71, lsl #48
        autda   x16, x17
        add     x8, x16, #0x8
        ldr     x9, [x16, #0x8]
        mov     w1, #2
        mov     x17, x8
        movk    x17, #0x1b78, lsl #48
        braa    x9, x17

        .globl  __ZN4Fend7releaseEv
__ZN4Fend7releaseEv:                     // Fend::release, slot 0x0
        ldr     w8, [x0, #0x8]
        sub     w8, w8, #1
        str     w8, [x0, #0x8]
        ret

        .globl  __ZN2G13Com3irqEi
__ZN2G13Com3irqEi:                       // G1::Com::irq(int), slot 0x8
        str     w1, [x0, #0x10]
        ret

        .globl  __ZN2G14Chin4dumpEv
__ZN2G14Chin4dumpEv:                     // G1::Chin::dump, slot 0x10
        ldr     w0, [x0, #0x10]
        ret

        .globl  __ZN2G14Chin4wireEP7Unknown
__ZN2G14Chin4wireEP7Unknown:             // G1::Chin::wire(Unknown *)
        str     x1, [x0, #0x18]
        ret

        .globl  __ZN5Other4openEv
__ZN5Other4openEv:                       // Other::open, slot 0x0
        mov     w0, #3
        ret

        .globl  __ZN5Other4kickEi
__ZN5Other4kickEi:                       // Other::kick(int), slot 0x8
        mov     w0, w1
        ret

        .globl  __ZN5StackIiE4growEv
__ZN5StackIiE4growEv:                    // Stack<int>::grow, slot 0x0
        ldr     w8, [x0, #0xb8]
        add     w8, w8, #1
        str     w8, [x0, #0xb8]
        mov     w0, w8
        ret

        .globl  __ZN5StackIiE5resetEv
__ZN5StackIiE5resetEv:                   // Stack<int>::reset, slot 0x8
        b       __ZN5StackIiE4growEv

        .globl  __ZN5StackIiE6shrinkEj
__ZN5StackIiE6shrinkEj:                  // Stack<int>::shrink(unsigned int), slot 0x10
        ldr     w8, [x0, #0xb8]
        sub     w8, w8, w1
        str     w8, [x0, #0xb8]
        ret

        .section __DATA,__const
        .p2align 3
        .globl  __ZTVN2G14ChinE
__ZTVN2G14ChinE:                         // G1::Chin::vtable
        .quad   0
        .quad   0
        .quad   __ZN4Fend7releaseEv
        .quad   __ZN2G13Com3irqEi
        .quad   __ZN2G14Chin4dumpEv

        .globl  __ZTV5Other
__ZTV5Other:
        .quad   0
        .quad   0
        .quad   __ZN5Other4openEv
        .quad   __ZN5Other4kickEi

        .globl  __ZTV5StackIiE
__ZTV5StackIiE:
        .quad   0
        .quad   0
        .quad   __ZN5StackIiE4growEv
        .quad   __ZN5StackIiE5resetEv
        .quad   __ZN5StackIiE6shrinkEj
// A table no symbol names after Stack<int>'s slots, {name, 0} pairs, as
// a driver's feature names may follow its vtable: no slots of it.
        .quad   Lfab
        .quad   0
        .quad   Lwarm
        .quad   0

        .section __TEXT,__cstring,cstring_literals
Lfab:
        .asciz  "fab-tvm"
Lwarm:
        .asciz  "warm-tvm"

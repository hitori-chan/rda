// rda test fixture: tail jumps into another image (arm64e), as a kext
// thinned out of a kernelcache makes them to the kernel, at addresses
// nothing here maps. IDA marks a function noreturn when its only way out
// is such a jump (_lock), so its caller's C stops at the call; the
// noreturn pass takes it back. _drop tail-jumps to a trap: it stays.
// _wait spins on a system register IDA has no name for, and reads one it
// names (CNTVCT_EL0); _guard writes the first, PAN off around it. The C++ functions take a type IDA lacks
// (ns::array<…>&), so it makes no prototype from their names: sample
// reads x2, the register a `this` adds, so it is a method; count reads x0
// alone (a namespace's function, or a static method: left as IDA has it);
// fill is no class's.
// Built with: clang --target=arm64e-apple-macos14 -c -o tail.o tail.s

        .text
// lock(dev): IOLockLock(dev->lock), the kernel's: b +0x100000.
        .globl  _lock
        .p2align 2
_lock:
        ldr     x0, [x0, #0x580]
        .inst   0x14040000

// power(dev): 2.
        .globl  _power
        .p2align 2
_power:
        mov     w0, #2
        ret

// session(dev): lock(dev); return power(dev) + 1.
        .globl  _session
        .p2align 2
_session:
        pacibsp
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        str     x0, [sp, #-16]!
        bl      _lock
        ldr     x0, [sp], #16
        bl      _power
        add     w0, w0, #1
        ldp     x29, x30, [sp], #16
        retab

        .globl  _trap
        .p2align 2
_trap:
        brk     #0x1

// drop(): trap(), its tail call.
        .globl  _drop
        .p2align 2
_drop:
        b       _trap

// wait(): spin until bit 0 of S3_7_C15_C14_7 is set; the counter after.
        .globl  _wait
        .p2align 2
_wait:
        mrs     x8, s3_7_c15_c14_7
        tbz     x8, #0, _wait
        mrs     x0, cntvct_el0
        ret

// ns::Sampler::sample(array &a, array &b): this->n = a[0] + b[0].
        .globl  __ZN2ns7Sampler6sampleERNS_5arrayIyLm3EEES3_
        .p2align 2
__ZN2ns7Sampler6sampleERNS_5arrayIyLm3EEES3_:
        ldr     x8, [x1]
        ldr     x9, [x2]
        add     x8, x8, x9
        str     x8, [x0, #8]
        ret

// ns::tgrp::count(const array &a): a[2].
        .globl  __ZN2ns4tgrp5countERKNS_5arrayIyLm3EEE
        .p2align 2
__ZN2ns4tgrp5countERKNS_5arrayIyLm3EEE:
        ldr     x0, [x0, #16]
        ret

// fill(array &a, int v): a[1] = v.
        .globl  __Z4fillRN2ns5arrayIyLm3EEEi
        .p2align 2
__Z4fillRN2ns5arrayIyLm3EEEi:
        sxtw    x8, w1
        str     x8, [x0, #8]
        ret

// run(void *p): sample(p + 0x10, p + 0x70, p + 0x80); fill(p + 0x70, 5);
// return count(p + 0x80).
        .globl  __Z3runPv
        .p2align 2
__Z3runPv:
        stp     x29, x30, [sp, #-32]!
        mov     x29, sp
        str     x19, [sp, #16]
        mov     x19, x0
        add     x0, x19, #0x10
        add     x1, x19, #0x70
        add     x2, x19, #0x80
        bl      __ZN2ns7Sampler6sampleERNS_5arrayIyLm3EEES3_
        add     x0, x19, #0x70
        mov     w1, #5
        bl      __Z4fillRN2ns5arrayIyLm3EEEi
        add     x0, x19, #0x80
        bl      __ZN2ns4tgrp5countERKNS_5arrayIyLm3EEE
        ldr     x19, [sp, #16]
        ldp     x29, x30, [sp], #32
        ret

// guard(v): PAN off; S3_7_C15_C14_7 = v; PAN on.
        .globl  _guard
        .p2align 2
_guard:
        msr     pan, #0
        msr     s3_7_c15_c14_7, x0
        msr     pan, #1
        ret

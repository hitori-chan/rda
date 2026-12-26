# Two functions that end with a jump to either of two more, right behind the
# first, for `two_shared_tails` (e2e/code.rs).
#   clang --target=x86_64-linux-gnu -c tails.s -o tails.o
#   zig ld.lld --entry=_start tails.o -o tails && llvm-strip tails
        .intel_syntax noprefix
        .text
        .globl  _start
        .p2align 4
_start: call    first
        call    second
        hlt
        .p2align 4, 0xcc
used:   lea     eax, [rdi + 7]
        ret
        .p2align 4, 0xcc
first:  push    rbx
        mov     ebx, edi
        call    used
        mov     edi, eax
        pop     rbx
        test    edi, edi
        je      1f
        jmp     triple
1:      jmp     fivefold
triple: lea     eax, [rdi + rdi*2]
        ret
fivefold:
        lea     eax, [rdi + rdi*4]
        ret
        .p2align 8, 0xcc                # a jump from here takes 5 bytes
second: push    rbx
        lea     ebx, [rdi + 1]
        call    used
        lea     edi, [rax + rbx]
        pop     rbx
        test    edi, edi
        jne     2f
        jmp     triple
2:      jmp     fivefold

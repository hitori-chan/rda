# What lies between functions and is none, for `what_lies_between_functions`
# (e2e/code.rs): nothing refers to it, nor to those from `alone` on, which are.
#   clang --target=x86_64-linux-gnu -c unreferenced.s -o unreferenced.o
#   zig ld.lld -s --entry=_start unreferenced.o -o unreferenced_none
        .intel_syntax noprefix
        .text
        .globl  _start
        .p2align 4
_start:                                 # 1001000
        sub     rsp, 8
        call    counts
        call    picks
        mov     edi, eax
        call    leaves
        .p2align 4, 0xcc
counts:
        lea     eax, [rdi + rdi*2]
        ret
        .p2align 4, 0xcc
# numbers that read as code, but for the last
        .long   0x00c3c031, 0x90c3c931, 0x12345678, 0x0ff1ce06
        .p2align 4, 0xcc
picks:                                  # a `switch` whose table IDA doesn't find
        lea     rcx, [rip + table]
        movsxd  rax, dword ptr [rcx + rdi*4]
        add     rax, rcx
        xor     edx, edx
        jmp     rax
        .p2align 4, 0xcc
case0:  mov     eax, 5
        ret
        .p2align 4, 0xcc
case1:  mov     eax, 6
        ret
        .p2align 4, 0xcc
leaves:                                 # never returns, and IDA may think so of one that does
        push    rbx
        mov     ebx, edi
        mov     eax, 60
        syscall
        hlt
        .p2align 4, 0xcc
asks:   sub     rsp, 8
        call    leaves
# the rest of `asks`, right behind that call
        mov     eax, 7
        add     rsp, 8
        ret
        .p2align 4, 0xcc
alone:  push    rbx
        mov     ebx, edi
        call    counts
        add     eax, ebx
        pop     rbx
        ret
        .p2align 4, 0xcc
parted: test    edi, edi                # a part of it is behind the rest
        jne     1f
        jmp     part
1:      mov     eax, edi
2:      add     eax, 7
        ret
        .p2align 4, 0xcc
part:   mov     eax, 9
        jmp     2b
        .p2align 4, 0xcc
early:  lea     eax, [rdi + 4]          # IDA finds one at the `push`
        test    eax, eax
        push    rbx
        mov     ebx, eax
        call    counts
        add     eax, ebx
        pop     rbx
        ret
        .p2align 4, 0xcc
task:   push    rax                     # one with a loop that never ends, or two
        call    counts
        .p2align 4, 0x90
3:      mov     edi, 7
        call    counts
        jmp     3b
        .p2align 4, 0xcc
        .fill   11, 1, 0x90             # Clang's kCFI: a hash of its type before it
        mov     eax, 0x1234567
hashed: lea     eax, [rdi + 9]
        ret
        .p2align 4, 0xcc
one:    add     eax, 1                  # an interpreter's labels
        mov     rcx, [rsi]
        add     rsi, 8
        jmp     rcx
        .p2align 4, 0xcc
two:    add     eax, eax                # and one that jumps to another
        jmp     one
        .p2align 4, 0xcc
last:   ret
        .section .rodata, "a"
table:  .long   case0 - table, case1 - table
        .p2align 3
ops:    .quad   one, two

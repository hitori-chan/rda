// rda test fixture: a program whose protector moved its code and its import
// stubs into executable segments of their own (x86-64 Mach-O), which IDA
// classes as data and leaves undecoded but for what the entry reaches:
// __CODE has no section, and __JUMP's doesn't say it holds instructions.
// _run and _quit call their imports (execl, exit) through a table of the
// moved stubs' addresses; _say loads puts' pointer. _late is exported and
// nothing calls it; L_hidden is in no symbol table, after padding; _key,
// exported from among the code, is data, and so is _motto's text.
// moved.py builds it.

        .section __TEXT,__text,regular,pure_instructions
        .globl  _plain
_plain: xorl    %eax, %eax
        retq

        .section __CODE,__code,regular
        .globl  _boot
_boot:  pushq   %rbp
        movq    %rsp, %rbp
        callq   _run
        callq   _say
        popq    %rbp
        retq
        .globl  _run
_run:   pushq   %rbp
        movq    %rsp, %rbp
        leaq    L_sh(%rip), %rdi
        movq    %rdi, %rsi
        xorl    %edx, %edx
        xorl    %eax, %eax
        callq   *L_table(%rip)
        popq    %rbp
        retq
        .globl  _say
_say:   pushq   %rbp
        movq    %rsp, %rbp
        leaq    L_sh(%rip), %rdi
        callq   *_puts@GOTPCREL(%rip)
        popq    %rbp
        retq
        .globl  _key
_key:   .quad   0x0706050403020100, 0x1716151413121110
        .globl  _motto
_motto: .asciz  "keep it"               // text that decodes on into _late
        .globl  _late
_late:  movl    $3, %edi
        jmp     L_over                  // junk between: a protector's
        .byte   0x06, 0x07, 0x0e
L_over: callq   *L_table+8(%rip)
        .byte   0x06, 0x07, 0x0e, 0x16
L_hidden:
        pushq   %rbp
        movq    %rsp, %rbp
        movl    $7, %eax
        popq    %rbp
        retq

        .section __JUMP,__jump,regular
        .byte   0x5a, 0xa5, 0x06
L_execl: jmpq   *_execl@GOTPCREL(%rip)
        .byte   0x5a, 0xa5
L_exit: jmpq    *_exit@GOTPCREL(%rip)
        .byte   0x5a, 0xa5
        jmpq    *_puts@GOTPCREL(%rip)   // in no table

        .section __TEXT,__cstring,cstring_literals
L_sh:   .asciz  "/bin/sh"

        .section __DATA,__data
        .p2align 3
L_table: .quad  L_execl
        .quad   L_exit

// rda e2e fixture: a stripped kernel's tables of system calls, as XNU lays
// them out on arm64. syscallnames names each BSD system call by number;
// sysent holds each one's handler, 32-bit munger, return type, arguments'
// count and bytes (0x18 bytes); nosys serves 0 ("syscall") and 4 ("old
// creat"). mach_syscall_name_table names each mach trap, mach_trap_table
// holds each one's arguments' count (a byte), then its handler and munger
// (0x18 bytes); kern_invalid serves 0-9. A MIG subsystem (3200-3202: a
// server routine, the IDs, the biggest reply, a reserved word, then a
// 0x20-byte routine per ID: work, stub, argument words, descriptors, the
// reply's, the biggest reply) has no routine at 3201. The handlers have no
// symbols, so IDA names them sub_….
// Built with: clang --target=arm64-apple-macos14 -c -o systables.o systables.s

        .text
        .globl  _start
        .p2align 2
_start:                                  // the kernel's start, before the handlers
        b       _start
        .p2align 2
Lnosys:
        mov     w0, #78
        ret
        .p2align 2
Lexit:
        mov     w0, #0
        ret
        .p2align 2
Lfork:
        mov     w0, #1
        ret
        .p2align 2
Lread:
        mov     w0, #3
        ret
        .p2align 2
Lkern_invalid:
        mov     w0, #4
        ret
        .p2align 2
Lvm_allocate:
        mov     w0, #10
        ret
        .p2align 2
Lreply_port:
        mov     w0, #26
        ret
        .p2align 2
Lserver:
        mov     x0, #0
        ret
        .p2align 2
Lstub0:
        mov     w0, #0x40
        ret
        .p2align 2
Lstub2:
        mov     w0, #0x42
        ret
        .p2align 2
Lwork2:
        mov     w0, #0
        ret

        .section __TEXT,__cstring,cstring_literals
l_syscall:      .asciz "syscall"
l_exit:         .asciz "exit"
l_fork:         .asciz "fork"
l_read:         .asciz "read"
l_creat:        .asciz "old creat"
l_kern_invalid: .asciz "kern_invalid"
l_vm_allocate:  .asciz "_kernelrpc_mach_vm_allocate_trap"
l_reply_port:   .asciz "mach_reply_port"

        .section __DATA,__const
        .p2align 3
l_sysent:                                 // handler, munger, return type, count, bytes
        .quad   Lnosys, 0
        .long   1
        .short  0, 0
        .quad   Lexit, 0
        .long   0
        .short  1, 4
        .quad   Lfork, 0
        .long   1
        .short  0, 0
        .quad   Lread, 0
        .long   6
        .short  3, 12
        .quad   Lnosys, 0
        .long   1
        .short  0, 0
l_mach_trap_table:                        // count, then handler and munger
        .rept   10
        .byte   0, 0, 0, 0, 0, 0, 0, 0
        .quad   Lkern_invalid, 0
        .endr
        .byte   4, 4, 0, 0, 0, 0, 0, 0
        .quad   Lvm_allocate, 0
        .byte   0, 0, 1, 0, 0, 0, 0, 0
        .quad   Lreply_port, 0
l_mach_syscall_name_table:
        .rept   10
        .quad   l_kern_invalid
        .endr
        .quad   l_vm_allocate
        .quad   l_reply_port
        .quad   0
l_mach_port_subsystem:
        .quad   Lserver
        .long   3200, 3203, 0x40, 0
        .quad   0
        .quad   0, Lstub0                // 3200
        .long   5, 0, 0, 0x2c
        .quad   0, 0                     // 3201: none
        .long   0, 0, 0, 0
        .quad   Lwork2, Lstub2           // 3202
        .long   3, 0, 0, 0x30

        .section __DATA,__data
        .p2align 3
l_syscallnames:
        .quad   l_syscall
        .quad   l_exit
        .quad   l_fork
        .quad   l_read
        .quad   l_creat
        .quad   0

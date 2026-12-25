/* What only Linux's own tables say of its code, for `linuxs_tables`
 * (e2e/code.rs).
 * A static key (`static_branch_unlikely` and its like) is a `nop` or a jump,
 * and an entry of `__jump_table`: where that is, where its jump goes, and
 * the key's address with two flags in it (1: it jumps while the key is off).
 * A warning (`WARN_ON`) is a trap that the code goes on after, and a `BUG()`
 * one that it doesn't: `__bug_table` has the trap, the condition's text
 * (x86, since 6.19), the file, the line, and flags (1: a warning). A warning
 * with a message (x86, since 6.19) is a call of a trap that returns; its entry
 * has the message, and where the code goes on once it has the entry's address.
 * On x86 a function starts with a call the kernel makes a `nop`, returns by a
 * jump and calls a pointer through a function, as distributions build it. In
 * the kernel itself those functions have two names each.
 *   F="-O2 -ffreestanding -fno-pic -fno-asynchronous-unwind-tables -c linux.c"
 *   X="--target=x86_64-linux-gnu -pg -mfentry -mfunction-return=thunk-extern
 *      -mretpoline-external-thunk"
 *   clang $X $F -o linux_x86_64.o
 *   clang $X $F -DTERSE -o linux_terse.o   (without CONFIG_DEBUG_BUGVERBOSE)
 *   clang --target=aarch64-linux-gnu $F -o linux_aarch64.o
 * A linked kernel's tables have no relocations, and that of the keys is a
 * part of its data:
 *   clang $X -DLINKED $F -o l.o
 *   echo 'SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data)
 *     __start___jump_table = .; *(__jump_table) __stop___jump_table = .; }
 *     __bug_table : { *(__bug_table) } }' > l.ld
 *   ld.lld -T l.ld -e start l.o -o linux_linked */
#define N __attribute__((noinline))

#ifdef __x86_64__
#define NOP ".byte 0x0f, 0x1f, 0x44, 0, 0" /* over a jump of 5 bytes */
#define SHORT ".byte 0x66, 0x90"           /* of 2 */
#define JUMP "jmp"
#define TRAP "ud2"
#else
#define NOP "nop"
#define SHORT "nop"
#define JUMP "b"
#define TRAP "brk #0x800"
#endif
#if defined __x86_64__ && !defined LINKED
#define CONDITION "\t.long cond - .\n"
#define MESSAGE "\t.long message - .\n"
#else
#define CONDITION ""
#define MESSAGE ""
#endif
#ifdef TERSE
#define PLACE(line, flags) "\t.short " #flags ", 0\n"
#else
#define PLACE(line, flags) "\t.long text - .\n\t.short " #line ", " #flags "\n"
#endif

#define KEY(op, key, l)                                                      \
    __asm__ goto("1:\t" op "\n"                                               \
                 "\t.pushsection __jump_table, \"aw\"\n"                       \
                 "\t.balign 8\n"                                               \
                 "\t.long 1b - ., %l[" #l "] - .\n"                             \
                 "\t.quad " key " - .\n"                                       \
                 "\t.popsection" : : : : l)
#define TRAPS(flags)                                                         \
    __asm__ volatile("1:\t" TRAP "\n"                                         \
                     "\t.pushsection __bug_table, \"aw\"\n"                    \
                     "\t.long 1b - .\n" CONDITION PLACE(7, flags)             \
                     "\t.popsection")

const char text[] = "linux.c", cond[] = "a > 9", message[] = "%d%% of %-8s, %llu\n";
int key_a, key_b = 1, key_c, key_d = 1;
static int key_s __attribute__((used)); /* in .bss, which has no bytes in the file */
struct tracepoint { const char *name; int key; };
#ifdef LINKED
struct tracepoint theirs = {"theirs", 1}, others;
volatile int n;
N int slow(int a) { return n += a; }
N int fast(int a) { return n -= a; }
#else
extern struct tracepoint theirs, others;
int slow(int), fast(int);
#endif

/* the table's first: a reader that drops it has the others wrong */
N int when_static(int a) {
    KEY(NOP, "key_s", on);
    return fast(a) + 1;
on:
    return slow(a) + 2;
}

/* a `nop`: jumps while key_a is on */
N int when_on(int a) {
    KEY(NOP, "key_a", on);
    return fast(a) + 3;
on:
    return slow(a) + 4;
}

/* a `nop` that jumps while key_b is off, and a short one */
N int when_off(int a) {
    KEY(SHORT, "key_b + 1", off);
    return fast(a) + 5;
off:
    return slow(a) + 6;
}

/* a jump, which is a `nop` while key_c is off */
N int jump_on(int a) {
    KEY(JUMP " %l[on]", "key_c + 2", on);
    return slow(a) * 5;
on:
    return fast(a) * 6;
}

/* a jump, which is a `nop` while key_d is on */
N int jump_off(int a) {
    KEY(JUMP " %l[off]", "key_d + 3", off);
    return slow(a) * 7;
off:
    return fast(a) * 9;
}

/* a key within another file's variable */
N int traced(int a) {
    KEY(NOP, "theirs + 8", on);
    return fast(a) + 10;
on:
    slow(theirs.key);
    return fast(a) + 10;
}

/* it warns, and fails */
N int warned(int a) {
    if (__builtin_expect(a > 9, 0)) {
        TRAPS(1);
        slow(a);
        return -22;
    }
    return fast(a) + 11;
}

N int bug(int a) {
    if (__builtin_expect(a > 9, 0)) {
        TRAPS(0);
        __builtin_unreachable();
    }
    return fast(a) + 12;
}

/* nothing but a warning and what it returns */
N int only(void) {
    TRAPS(1);
    return -5;
}

/* a warning with a message */
#ifdef __x86_64__
__asm__("\t.text\n"
        "\t.globl __WARN_trap\n\t.type __WARN_trap, @function\n"
        "__WARN_trap:\n\tud1 (%edx), %rdi\n\tjmp __x86_return_thunk\n"
        "\t.size __WARN_trap, . - __WARN_trap\n"
        "\t.globl __SCT__WARN_trap\n\t.type __SCT__WARN_trap, @function\n"
        "__SCT__WARN_trap:\n\tjmp __WARN_trap\n"
        "\t.size __SCT__WARN_trap, . - __SCT__WARN_trap\n");
#ifdef LINKED
__asm__("\t.globl __fentry__\n\t.type __fentry__, @function\n"
        "__fentry__:\n\tjmp __x86_return_thunk\n\t.size __fentry__, . - __fentry__\n"
        "\t.globl __pi___x86_return_thunk, __x86_return_thunk\n"
        "__pi___x86_return_thunk:\n__x86_return_thunk:\n\tret\n\tint3\n"
        "\t.globl __pi___x86_indirect_thunk_r11, __x86_indirect_thunk_r11\n"
        "__pi___x86_indirect_thunk_r11:\n__x86_indirect_thunk_r11:\n"
        "\tcall to_r11\n\tint3\nto_r11:\tmov %r11, (%rsp)\n\tjmp __x86_return_thunk\n");
#endif
N int told(int a) {
    if (__builtin_expect(a > 9, 0)) {
        __asm__ volatile("lea text(%%rip), %%rdi\n"
                         "1:\tmov %0, %%esi\n"
                         "\tlea text(%%rip), %%rdx\n"
                         "\tmov $7, %%ecx\n"
                         "\tcall __SCT__WARN_trap\n"
                         "\t.pushsection __bug_table, \"aw\"\n"
                         "\t.long 1b - .\n" MESSAGE PLACE(8, 1)
                         "\t.popsection" : : "r"(a) : "rdi", "rsi", "rdx", "rcx");
        slow(a);
        return -33;
    }
    return fast(a) + 13;
}
#else
#define told(a) 0
#endif

/* through a pointer */
int (*hook)(int) = fast;
N int called(int a) { return hook(a) + 14; }

int start(int a) {
    a += warned(a) + bug(a) + only() + told(a) + when_static(a) + called(a);
    return when_on(a) + when_off(a) + jump_on(a) + jump_off(a) + traced(a) + others.key;
}

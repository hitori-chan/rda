/* rda e2e fixture: a stripped program, a switch's jump table and right
   behind it a table nothing names, MIPS: the code counts the cases, from
   1, from an entry before the table. Built with:
     clang --target=mips-linux-gnu -fno-pic -mno-abicalls -O2 -ffreestanding -c -o cases.o cases.c
     rust-lld -flavor gnu -static -s -e _start -o cases cases.o   (rust-lld: see switch.c) */
typedef unsigned int u32;
volatile u32 out;
__attribute__((noinline)) u32 by_case(int c)
{
    switch (c) {
    case 6: out = 5; return 1;
    case 1: out = 9; return 2;
    case 2: out = 1; return 7;
    case 3: return out;
    case 4: out = 3; return 0;
    case 5: out = 8; out = 2; return 6;
    }
    return 11;
}
const struct { u32 a, b; } pairs[4] = {{1, 2}, {3, 4}, {5, 6}, {7, 8}};
__attribute__((noinline)) u32 by_pair(long i) { return pairs[i].b; }
void _start(void) { out = by_case(out) + by_pair(out); for (;;) ; }

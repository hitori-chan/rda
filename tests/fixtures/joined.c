/* Two functions a third one calls, for `split_on_powerpc` (e2e/code.rs):
 * in an object file on PowerPC IDA counts a call's address from its own.
 *   clang --target=powerpc-linux-gnu -O1 -ffreestanding
 *     -fno-asynchronous-unwind-tables -c joined.c -o joined_ppc.o */
#define N __attribute__((noinline))
N int first(int a) { return a * 3 + 1; }
N int second(int a) { return a * 5 + 2; }
int third(int a) { return first(a) + second(a + 1) + first(a + 2); }

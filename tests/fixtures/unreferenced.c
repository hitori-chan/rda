/* Functions nothing refers to, for `functions_nothing_refers_to`
 * (e2e/code.rs): no call, no pointer, no unwind table, no symbol.
 *   for T in mips-linux-musleabi thumb-linux-musleabi riscv64-linux-musl
 *            x86_64-linux-musl:
 *     zig cc -target $T -O2 -nostdlib -static -fno-asynchronous-unwind-tables
 *       -fno-unwind-tables -fno-stack-protector -fno-sanitize=all
 *       -Wl,--no-gc-sections unreferenced.c -o unreferenced_${T%%-*}
 *     llvm-strip unreferenced_${T%%-*} */
#define N __attribute__((noinline))
volatile int cell;
N int used(int a) { return a * 3 + cell; }
N __attribute__((noreturn)) void stop(int a) {
  for (;;) cell = a;
}

int leaf(int a, int b) { return a * 7 + b; }
int framed(int a) { return used(a) + used(a + 1); }
int looped(const int *p, int n) {
  int s = 0;
  for (int i = 0; i < n; i++) s += p[i] ^ cell;
  return s;
}
int early(int a) {
  if (a < 0) return cell;
  used(a);
  if (a > 9) return used(9);
  return a;
}
int tail(int a) { return used(a + 5); }
int checked(int a) {
  if (a < 0) stop(a);
  return used(a) + 1;
}
void never(int a) {
  used(a);
  stop(a);
}
int pick(int a, int b) {
  switch (a) {
    case 0: return used(b);
    case 1: return b * cell;
    case 2: return b - cell;
    case 3: return used(b) + 3;
    case 4: return b ^ cell;
    case 5: return cell / 7;
    case 6: return used(b + 6) - b;
    default: return 0;
  }
}
int last(int a) { return cell + a; }
#ifdef __mips__
#define _start __start
#endif
void _start(void) { stop(used(cell)); }

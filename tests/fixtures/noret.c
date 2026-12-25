// The same functions as often as `not_to_return_said_beside_a_patch`
// (e2e/write.rs) has patches: `stop` is said not to return with a patch in
// one that calls it, or that calls that.
//   for t in aarch64 armv7a i386 x86_64; do
//     clang --target=$t-linux-gnu -O1 -ffreestanding -fno-pic -c noret.c -o noret_$t.o
//   done
#define N __attribute__((noinline))
volatile int sink;

#define COPY(k)                                                               \
  N void stop##k(int n) { sink = n > 5 ? n : n + 1##k; }                      \
  N int twice##k(int n) { stop##k(n); stop##k(n + 3); return sink * 3; }      \
  N int tail##k(int n) { sink = 7; return twice##k(n + 1); }                  \
  N int some##k(int n) {                                                      \
    if (n == 7) { stop##k(n); sink = 7; }                                     \
    stop##k(n); stop##k(n + 1);                                               \
    return n;                                                                 \
  }                                                                           \
  N int user##k(int n) { int a = tail##k(n); return a == 3 ? 8 : some##k(a + 1); }

COPY(0) COPY(1) COPY(2) COPY(3) COPY(4) COPY(5) COPY(6) COPY(7) COPY(8) COPY(9)
COPY(10) COPY(11) COPY(12) COPY(13) COPY(14) COPY(15) COPY(16) COPY(17) COPY(18) COPY(19)

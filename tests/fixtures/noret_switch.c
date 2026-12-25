// `noret.c`'s functions, and two more, one with a jump table: `stop` is said
// not to return while patches are in (e2e/write.rs).
//   clang --target=x86_64-linux-gnu -O1 -ffreestanding -fno-pic -c noret_switch.c -o noret_switch.o
#define N __attribute__((noinline))
volatile int sink;

#define COPY(k)                                                               \
  N void stop##k(int n) { sink = n > 5 ? n : n + 1##k; }                      \
  N int twice##k(int n) { stop##k(n); stop##k(n + 3); return sink * 3; }      \
  N int tail##k(int n) { sink = 7; return twice##k(n + 1); }                  \
  N void jump##k(int n) { sink = n; stop##k(n * 2); }                         \
  N int pick##k(int n) {                                                      \
    switch (n) {                                                              \
      case 0: sink = 4; break;                                                \
      case 1: jump##k(3); sink = 9; break;                                    \
      case 2: return tail##k(n);                                              \
      case 3: stop##k(9); break;                                              \
      case 4: sink = 77;                                                      \
      case 5: sink = 78; break;                                               \
      default: sink = 5;                                                      \
    }                                                                         \
    return sink + 1;                                                          \
  }

COPY(0) COPY(1) COPY(2) COPY(3)

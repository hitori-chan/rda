// How functions end, in a stripped library: with a call of an import that
// never returns, which IDA can't know, the next function only pointed at;
// with a trap after a call of one that does return; with a call that doesn't
// return of one that does elsewhere;
// with a jump to a function only such jumps lead to; in a part GCC moved
// elsewhere (`f.cold`).
//   gcc -O2 -fno-toplevel-reorder -fPIC -shared -nostdlib -fcf-protection=none -Wl,-z,now -s ends.c -o ends
typedef unsigned int u32;
#define N __attribute__((noinline, noclone))
#define HIDDEN __attribute__((visibility("hidden")))

extern __attribute__((noreturn)) void stop(const char *why, u32 at);
extern __attribute__((cold)) u32 report(u32 at);
extern u32 use(u32 x);
extern void log_it(u32 x);
extern void complain(u32 fatal);
extern void hand_over(u32 x);
extern void raise_it(u32 x);
extern void error(int status, int errnum, const char *format, ...);

N u32 checked(u32 *p, u32 i) {
  if (!p) stop("no pointer", i);
  if (i > 9) stop("too far", i);
  return p[i] + use(i);
}
HIDDEN N u32 pointed(u32 x) { return use(x) * 3 + 1; }
u32 (*const hook[1])(u32) = {pointed};

HIDDEN u32 finish(u32 *p, u32 x);
N u32 one(u32 *p, u32 x) { return finish(p, use(x) + 1); }
N u32 two(u32 *p, u32 x) { return finish(p + 4, use(x + 2) - 1); }
HIDDEN N u32 finish(u32 *p, u32 x) { return p[0] > x ? p[1] * x + 3 : p[2] ^ x; }

N u32 traps(u32 x) {
  if (x & 1) return use(x);
  log_it(x);
  __builtin_trap();
}
N u32 logs(u32 x) { log_it(x); return use(x); }

// `complain` returns, as `warns` shows; `hand_over`, as `hands_over` does;
// `raise_it`, as the `if` around it in `mentions` does (PostgreSQL's
// `ereport`); `error`, as its library declares
N void quits(u32 x) { complain(x | 1); __builtin_unreachable(); }
N u32 warns(u32 x) { complain(0); return use(x) - 5; }
N void gives_up(u32 x) { hand_over(x); __builtin_unreachable(); }
N void hands_over(u32 x) { hand_over(x); }
N void raises(u32 x) { raise_it(x); __builtin_unreachable(); }
N u32 mentions(u32 *p, u32 x) {
  if (__builtin_expect(x & 4, 4)) raise_it(0);
  return p[2] + 1;
}
N void usage(u32 x) { error(2, x, "usage"); __builtin_unreachable(); }

// `only` alone ends with a jump to it
HIDDEN u32 last(u32 *p, u32 x);
N u32 only(u32 *p, u32 x) { return last(p, use(x) + 7); }
N u32 between(u32 x) { return use(x) * 5; }
HIDDEN N u32 last(u32 *p, u32 x) { return p[3] * x - p[4]; }

// the parts moved out of these two follow each other: the first ends with a
// call that never returns, the second is a trap, with no frame to tell by
N u32 fails(u32 *p, u32 i) {
  u32 a = use(i);
  if (__builtin_expect(a == i, 0)) {
    p[0] = report(a);
    stop("the same", a);
  }
  return p[a] + 1;
}
N u32 guarded(u32 x) {
  if (__builtin_expect(x == 7, 0)) __builtin_trap();
  return use(x) + 2;
}

N u32 rare(u32 *p, u32 i) {
  u32 a = use(i), b = use(a);
  if (__builtin_expect(a == b, 0)) {
    p[0] = report(a);
    p[1] = report(b) + a;
    return use(p[0]) - b;
  }
  return p[i] + a * b;
}

// its library declares that `abort` never returns
extern __attribute__((noreturn)) void abort(void);
N u32 aborts(u32 *p, u32 x) {
  if (x == 9) abort();
  return p[x];
}

// `tell` returns to code only a pointer leads to, which IDA leaves out;
// `alert`, to where the `if`s around it join, apart from the function's code
extern void tell(u32 level);
extern void alert(u32 level);
HIDDEN N u32 opens(u32 *p, u32 x) {
  if (p[0]) return p[x & 15];
  tell(1);
  p[0] = 1;
  p[1] = use(x);
  return use(x + 1) - 1;
}
u32 (*const opener[1])(u32 *, u32) = {opens};
N void tells(u32 x) { tell(x | 9); __builtin_unreachable(); }
N void alerts(u32 x) { alert(x | 9); __builtin_unreachable(); }
N u32 found(u32 *p, u32 x) {
  u32 k = use(x);
  if (p) {
    if (k < 10) return p[k];
    alert(1);
  }
  use(x + 2);
  return use(k) + 1;
}

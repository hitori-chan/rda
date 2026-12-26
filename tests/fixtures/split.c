/* The parts GCC splits off functions, which a program's symbols name, for
   `parts_split_off` (e2e/code.rs):
   - `step.cold` uses the stack and the registers of `step`, and goes back
     into it; `stop.cold` ends there; split2.c has a `step` of its own.
   - `both.cold` is two pieces, each jumped to and going back.
   - No jump leads to what jumps to `keyed.cold`, as with a kernel's static
     key.
   - `fails.cold` and `last` end with a call that returns elsewhere, and the
     next code lies right behind.
   - `init` is the name IDA shows of `setup`, `D1` of a destructor, which has
     no frame.
   - `cache.cold` is a function, called at `warm`'s end.
     gcc -O2 -fno-pie -no-pie -nostdlib -static -fno-ipa-ra -fno-stack-protector -fcf-protection=none
         -Wl,--build-id=none -Wl,-z,noseparate-code -o split split.c split2.c */
#define SELDOM(x) __builtin_expect(!!(x), 0)
#define OWN __attribute__((noinline))
struct rec { int state, count, limit, error; };
struct rec recs[32];
int seen;
int other(int i);

__attribute__((cold, noinline)) void oops(int *n) { seen += *n; }
__attribute__((cold, noinline)) void last(int *n) { seen = 1; oops(n); __builtin_unreachable(); }
__attribute__((cold, noinline, noreturn)) void die(int n) { seen = n; for (;;) __asm__ volatile("hlt"); }
OWN int use(struct rec *r) { return r->state + 1; }

OWN int step(int i) {
    struct rec *r = &recs[i];
    int s = use(r), n = s;
    if (SELDOM(s > r->limit)) {
        oops(&n);
        r->error = 7;
        use(r);
    }
    r->state = n;
    return n + use(r);
}
OWN int stop(int i) {
    struct rec *r = &recs[i];
    int s = use(r);
    if (s < 0) { r->error = 3; die(s); }
    return s * 2;
}
OWN int both(int i) {
    struct rec *r = &recs[i];
    int s = use(r), n = s;
    if (SELDOM(s > r->limit)) oops(&n);
    n += use(r);
    if (SELDOM(n > r->count)) oops(&n);
    return n + use(r);
}
OWN int keyed(int i) {
    struct rec *r = &recs[i];
    int s = use(r), n = s;
    __asm__ goto("nop" : : : : on);
    return use(r);
on:
    if (SELDOM(s > r->limit)) oops(&n);
    return n + use(r);
}
OWN int fails(int i) {
    struct rec *r = &recs[i];
    int s = use(r);
    if (SELDOM(s > r->limit)) { r->error = 9; oops(&s); __builtin_unreachable(); }
    return s;
}
OWN static int setup(int i) {
    int s = use(&recs[i]), n = s;
    if (SELDOM(s > 5)) { oops(&n); n++; }
    return n;
}
int init(int i) __attribute__((alias("setup")));
OWN int gone(int i) __asm__("_ZN3RecD2Ev");
int gone(int i) {
    if (SELDOM(i > 5)) { recs[i].count = i; die(i); }
    return i + 1;
}
int gone1(int i) __asm__("_ZN3RecD1Ev") __attribute__((alias("_ZN3RecD2Ev")));
OWN int chill(int i) __asm__("cache.cold");
int chill(int i) {
    while (i > 9) i = (i * i) ^ seen;
    return i;
}
OWN int warm(int i) { seen = i; return chill(i * 3); }

void _start(void) {
    int n = step(1) + stop(2) + both(4) + keyed(5) + fails(6) + init(7) + gone1(8) + warm(9) + other(1);
    if (n == 3) last(&n);
    die(n);
}

/* The second file of `split` (split.c), with a `step` of its own. */
extern int seen;
__attribute__((cold)) void oops(int *n);
__attribute__((noinline)) static int step(int i) {
    int n = seen + i;
    if (__builtin_expect(n > 5, 0)) { oops(&n); seen = n; }
    return n;
}
int other(int i) { return step(i) + step(i + 1); }

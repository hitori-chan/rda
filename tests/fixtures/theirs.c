// An object file's relocations, for `what_a_linker_has_yet_to_do`
// (e2e/code.rs): other files' variables side by side, a loop, a function
// that ends with a call, and another file's function only jumped to.
//   F="-O2 -fno-asynchronous-unwind-tables -c theirs.c"
//   for t in aarch64 x86_64 riscv64; do clang --target=$t-linux-gnu -fno-pic $F -o theirs_$t.o; done
//   clang --target=riscv64-linux-gnu -fPIC $F -o theirs_pic_riscv64.o
struct box {
  long a, b, c[6];
  int d;
};
extern struct box first, second, third;
extern int words[], after;
struct box ours;
int work(long);
void give_up(int) __attribute__((noreturn));

long both(void) { return first.a + first.d; }
long one(void) { return second.a; }
void in_third(long v) { third.c[1] = v; }
int fourth_word(void) { return words[3]; }
void set_after(int v) { after = v; }
int in_ours(void) { return ours.d; }

int total(int n) {
  int s = 0;
  while (n--) s += work(s);
  return s;
}

void fails(int code) { give_up(code + 1); }
int next(int x) { return work(x) + 1; }
int tail(int x) { return work(x + 2); }

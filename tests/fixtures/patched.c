// rda e2e fixture: what a patch changes beside itself. `check` calls `die`,
// which never returns, and `twice` and `main` call it in turn; `sel` is a
// switch; `leaf` adds a number that is an address in the padding of a
// function of the C runtime's; `total` has a variable of eight bytes that
// a person may give a type of four.
//   gcc -O2 -no-pie -fno-pie -fcf-protection=none -fno-stack-protector -DPADDING=0x4011b6 -o patched patched.c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define N __attribute__((noinline))

struct pt { int x, y; char tag[8]; };
static int table[8] = {3, 1, 4, 1, 5, 9, 2, 6};
const char *names[] = {"zero", "one", "two", "three"};

N int sel(int k, int a) {
  switch (k) {
  case 0: return a * 3;
  case 1: return a + 7;
  case 2: return printf("two %d\n", a);
  case 3: return a ^ 0x55;
  case 4: return table[a & 7];
  case 5: return puts("five");
  case 6: return a / 3;
  case 7: return -a;
  }
  return -1;
}
N int total(struct pt *p, const char *s) {
  char buf[64];
  int sum = 0;
  struct pt q = *p;
  strncpy(buf, s, sizeof buf - 1);
  buf[63] = 0;
  for (int i = 0; buf[i]; i++) sum += buf[i] ^ q.tag[i & 7];
  return sum + q.x * q.y;
}
N void die(const char *m) {
  fputs(m, stderr);
  exit(3);
}
N int check(int v) {
  if (v < 0) die("negative\n");
  return v * 2 + sel(v, 9);
}
N int leaf(int a, int b) { return a * b + PADDING; }
N int twice(int a) { return check(a) + check(a + 1) + leaf(a, 5); }
int main(int argc, char **argv) {
  struct pt p = {argc, 2, "abcdefg"};
  printf("%s %d\n", names[argc & 3], twice(argc));
  return total(&p, argv[0]) + sel(argc, 4);
}

// rda e2e fixture: indexes the code bounds and then changes: less a
// number, added in a loop, given away by address, several in one, a row
// less one.
// Built with: clang --target=aarch64-linux-gnu -O2 -ffreestanding -c index.c -o index.o
typedef unsigned int u32;
typedef unsigned long u64;
u32 letters[26] = {5, 6, 7, 8};
u32 steps[64] = {3, 4, 5};
u32 given[64] = {3, 4, 5};
u32 grid[8][16] = {{1}};
struct cell { u32 a, b, c, d; } cells[8][4] = {{{1}}};
u32 after[4] = {9};

u32 letter(u32 c) {
  u32 i = (c & 0xff) - 'A';
  return i < 26 ? letters[i] : 0;
}
u32 walk(u32 n) {
  u32 s = 0, *p = steps;
  do {
    s += *p;
    p += (n >> 3) & 3;
    n = n * 7 + s;
  } while (s < 1000);
  return s;
}
void change(u64 *i);
u32 changed(u64 n) {
  u64 i = n & 3;
  change(&i);
  return given[i];
}
u32 tile(u32 r, u32 x, u32 y) { return grid[r][(y & 3) * 3 + (x & 3)]; }
u32 above(u32 op) { return cells[(op >> 4) - 1][op & 3].b; }

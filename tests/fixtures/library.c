// A PIC library, stripped: calls through the linker's stubs, data through
// the GOT, constants two instructions make, members of nested elements, a
// switch with a negative case and two of one body, and a function nothing
// refers to (the unwind table has it).
//   F="-O2 -fPIC -ffreestanding -funwind-tables -c library.c -o library.o"
//   clang --target=aarch64-linux-gnu $F && ld.lld -shared -s library.o -o library
//   clang --target=x86_64-linux-gnu -fcf-protection=branch $F && ld.lld -shared -s library.o -o library_x64
// (AArch64's has no jump table for `kind`: Clang makes one of 13 cases or more.)
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
#define N __attribute__((noinline))

struct cell {
  u16 a;
  u32 b[4];
  u8 c;
};
struct dev {
  u32 id;
  struct cell in[3];
  struct dev *next;
};

u32 table[4] = {0xCAFEBABE, 3, 5, 7};
struct dev *current;

N u32 pick(struct dev *d, int i) { return d->in[2].b[1] + d->in[i].c; }
N void mark(struct dev *d, int i) { d->in[i].a = 0x88; }
N u32 entry_of(u32 i) { return table[i & 3]; }
N u32 far(u32 x) { return x + 0x12345; }
N u32 near(int x) { return x == -0x12345 ? 1 : x == 0x54321 ? 2 : x; }
N void select(struct dev *d) { current = d; }
N u32 kind(struct dev *d, int c) {
  switch (c) {
  case -3: return far(c);
  case 0: return near(d->id);
  case 1: return entry_of(d->id);
  case 2: select(d); return 2;
  case 3: return pick(d, 2);
  case 4:
  case 5: mark(d, 1); return 1;
  case 6: return far(d->id);
  case 7: mark(d, 2); return 7;
  case 8: select(d->next); return 8;
  default: return 0;
  }
}
N u32 walk(struct dev *d) { return d ? walk(d->next) * 3 + walk(d + 1) + d->id : 0; }
N u32 before(u32 *p, int i) { return p[i - 3] + p[-2]; }
N u32 code(int c) {
  switch (c) {
  case 0xf8: return far(1);
  case 0xf9: return near(2);
  case 0xfa: return entry_of(3);
  case 0xfb: return far(4);
  case 0xfc: return near(5);
  default: return 0;
  }
}
#ifdef __x86_64__
// as glibc writes some: the unwind table's record starts at a `nop` before
// the function
__asm__(".p2align 4\n .skip 15, 0xcc\n .cfi_startproc\n nop\n mov $0x1234, %eax\n ret\n .cfi_endproc");
#endif
// a thunk of the library's own, in no section of stubs, whose address it takes
__attribute__((visibility("protected"))) N u32 shown(u32 x) { return x ^ 0x5a5a; }
static u32 again(u32 x) { return shown(x); }
u32 (*hook)(u32) = again;
static __attribute__((used)) u32 forgotten(u32 x) { return x * 0x1f + 0x77; }
u32 start(struct dev *d, int i) {
  select(d);
  mark(d, i);
  return pick(d, i) + entry_of(i) + far(i) + near(i) + kind(d, i) + walk(d) + before(&d->id, i) + code(i);
}

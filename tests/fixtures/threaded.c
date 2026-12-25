// An interpreter whose bytecode holds the addresses of its labels (`goto **pc++`):
// each label ends with a jump through a register, and only the table `ops` refers
// to it, as only `cbs` does to `cb1`. No unwind table says which is a function.
//   clang --target=x86_64-linux-gnu -O2 -ffreestanding -fno-pic -fno-stack-protector -fno-asynchronous-unwind-tables -c threaded.c
//   ld.lld -static -s threaded.o -o threaded
typedef unsigned int u32; typedef unsigned long uptr;
#define N __attribute__((noinline))
u32 mem[64];
static u32 cb1(u32 *p) { return p[1] * 3 + 1; }
static u32 cb2(u32 *p) { return ((u32 (*)(u32 *))(uptr)p[2])(p); }
__attribute__((used)) u32 (*const cbs[2])(u32 *) = {cb1, cb2};
N u32 run(const uptr *pc, u32 a, u32 *p, const void *const **out) {
  static const void *const ops[] = {&&add, &&sub, &&load, &&store, &&jz, &&mul, &&xor, &&end};
  if (out) { *out = ops; return 0; }
#define NEXT goto *(void *)*pc++
  NEXT;
add: a += *pc++; NEXT;
sub: a -= *pc++; NEXT;
load: a = p[*pc++]; NEXT;
store: p[*pc++] = a; NEXT;
jz: if (!a) pc += *pc; pc++; NEXT;
mul: a *= p[*pc++]; NEXT;
xor: a ^= p[*pc++] >> 3; NEXT;
end: return a;
}
u32 _start(const uptr *pc, u32 i) { const void *const *o; run(0, 0, 0, &o); mem[0] = (u32)(uptr)o[i]; return run(pc, i, mem, 0) + cbs[i & 1](mem); }

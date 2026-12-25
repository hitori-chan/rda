// Windows programs' functions (x86-64), with the unwind table such a program
// has, and without: an import that never returns (`stop`), and one that does
// (`trace`), with an assertion's trap behind each call: nothing here tells one
// from the other; `finish`, which two functions end with a jump to, the one
// right before it too, and none calls; `pointed`, whose address alone is in a
// table; and `corner`, a constant among the code (`/merge:.rdata=.text`) that
// reads as `add; sahf; ret`. ARM64's: unwind_arm64.s.
//   F="--target=x86_64-pc-windows-msvc -O2 -ffreestanding -ffunction-sections"
//   clang $F -funwind-tables -c unwind.c -o unwind.obj; clang $F -c unwind.c -o nounwind.obj
//   printf 'LIBRARY other.dll\nEXPORTS\nstop\nuse\ntrace\n' > other.def; llvm-dlltool -m i386:x86-64 -d other.def -l other.lib
//   for f in unwind nounwind; do lld-link /dll /noentry /nodefaultlib /debug:none /Brepro /export:run /export:hooks
//     /export:watched /export:corners $f.obj other.lib /out:$f.dll; done
typedef unsigned int u32;
#define N __declspec(noinline)
__declspec(dllimport) __declspec(noreturn) void stop(const char *why);
__declspec(dllimport) u32 use(u32 x);
__declspec(dllimport) void trace(const char *why);

u32 pointed(u32 *p) { return p ? *p >> 4 : 7; }
u32 (*const hooks[1])(u32 *) = {pointed};

N u32 checked(u32 *p, u32 i) {
  if (!p) stop("no pointer");
  if (i > 9) stop("too far");
  return p[i] + use(i);
}
N void refuse(void) { stop("refused"); }

u32 finish(u32 *p, u32 x);
N u32 one(u32 *p, u32 x) { return finish(p, use(x) + 1); }
N u32 finish(u32 *p, u32 x) { return p[0] > x ? p[1] * x + 3 : p[2] ^ x; }
N u32 two(u32 *p, u32 x) { return finish(p + 4, use(x + 2) - 1); }

u32 run(u32 *p, u32 i) {
  if (i == 77) refuse();
  return checked(p, i) + one(p, i) + two(p, i);
}

#define ASSERT(c) do { if (!(c)) { trace(#c); __debugbreak(); __builtin_unreachable(); } } while (0)
__attribute__((section(".text$z"))) const float corner[2] = {313.0f, -316.0f};
const float *const corners[1] = {corner};
u32 watched(u32 *p, u32 i) {
  ASSERT(p);
  return p[i] + use(i);
}

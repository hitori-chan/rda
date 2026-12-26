/* rda test fixture: two builds of the same functions. In the second (-DB)
 * each `c_` function differs in one instruction, and more code and data
 * come first, so that every address moves; the `same_` functions are the
 * same source.
 *
 * Built with, B for the second:
 *   F="-O1 -ffreestanding -fno-builtin -fPIC -g0"
 *   clang $F $B -shared -nostdlib -s -Wl,--build-id=none -Wl,--export-dynamic -o edits_x64[_2].so edits.c
 *   clang --target=aarch64-linux-gnu $F $B -c -o edits_aarch64[_2].o edits.c
 *   clang --target=armv7a-linux-gnueabi -mthumb -mfloat-abi=soft $F $B -c -o edits_thumb[_2].o edits.c
 *   clang --target=i386-linux-gnu $F $B -c -o edits_i386[_2].o edits.c
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned u32;
typedef unsigned long long u64;

#ifdef B
#define EDIT(a, b) b
#else
#define EDIT(a, b) a
#endif

struct r { int a, b, c, d; u16 f; };

#ifdef B
volatile int front[37] = {1, 2, 3};
static const char *volatile more[] = {"one more", "and another"};
int before(int i) { front[i & 31] += 5; more[1] = more[0]; return front[2]; }
#endif
volatile int state = 5, other = 6, table[64] = {3};

/* a jump to it is short in the first build, and longer in the second */
static __attribute__((noinline, used)) int near(int v) { state = v; return table[v & 7]; }
#ifdef B
int between(int i) { front[i & 31] *= 5; front[i & 7] -= i; front[i & 3] ^= 7; front[i & 15] += front[2] * i; return front[3]; }
int between2(int i) { front[i & 31] *= 9; front[i & 7] -= i; front[i & 3] ^= 3; front[i & 15] += front[5] * i; return front[4]; }
#endif
int same_jump(int v) { if (v == 3) return near(v); other = v; return state; }

int same_state(int v) { state = 0; other += v; return state; }
int same_table(int i) { return table[i & 31] + table[3]; }
const char *same_text(int i) { return i ? "a text of this function" : "its other text"; }
int same_call(int v) { return same_state(v) + same_table(v) * 3; }
int same_big(int v) { return v * 0x12345 + 0x9abcde; }

int c_small(int v) { return v == EDIT(0x15e, 0x9b) ? 3 : v; }
int c_mask(int v) { return v & EDIT(0xff, 0x7f); }
int c_cond(int a, int b) { if (EDIT(a == b, a != b)) state = 1; return a; }
int c_less(int a, int b) { if (EDIT(a < b, (u32)a < (u32)b)) state = 1; return a; }
int c_width(struct r *p) { return EDIT(*(volatile u8 *)&p->f, *(volatile u16 *)&p->f); }
int c_sign(volatile signed char *p) { return EDIT(*p, *(volatile u8 *)p); }
int c_field(struct r *p) { return EDIT(p->b, p->c); }
int c_index(volatile int *p, long i, long j) { return p[EDIT(i, j)]; }
int c_op(int a, int b) { return EDIT(a + b, a - b); }
int c_shift(int a) { return a << EDIT(3, 4); }
u64 c_long(u64 a, u64 b) { return EDIT((u32)a ^ (u32)b, a ^ b); }
/* a number moved into a register or memory */
int c_ret(void) { return EDIT(5, 6); }
int c_big(void) { return EDIT(0x12345678, 0x1234abcd); }
void c_store(struct r *p) { p->c = EDIT(7, 9); }
int c_global(int v) { state = EDIT(3, 4); return v; }

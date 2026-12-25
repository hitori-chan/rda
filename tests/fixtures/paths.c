// rda e2e fixture: AArch64 code linked high, as a firmware is: blocks
// reached through global pointers (`*(g_cfg + 0x7a8)`, through two
// pointers `*(*(g_dev + 0x10) + 4)`), a snapshot copying a block's fields
// to globals, an inlined lock, strings; a table of records whose fields
// the code reaches through computed addresses; a context's field at +0x280
// reached through pointers (loaded, passed, returned, one of two, filled),
// a variable loaded PC-relative.
// Built with:
//   clang --target=aarch64-linux-gnu -march=armv8.1-a -O1 -ffreestanding \
//     -fno-builtin -fno-stack-protector -c -o paths.o paths.c
//   rust-lld -flavor gnu -static -e start -Ttext=0xfffffc0000010000 \
//     -o paths paths.o
// (rust-lld: the Rust toolchain's, lib/rustlib/*/bin)

typedef unsigned long u64;
typedef unsigned int u32;

char *g_cfg;                          /* a configuration block, untyped */
char *g_dev;                          /* +0x10: a frame descriptor */
u32 snap_rate, snap_limit, snap_mode; /* the snapshot's copies */
u64 g_lock;
void *cur_thread;
const char *g_name;

/* Engine records, 0x168 bytes each, as a firmware's; a table of qwords
   below them reaches them only far past its end. */
struct engine {
    u64 state;    /* 0x00 */
    u32 flags;    /* 0x08 */
    u32 count;    /* 0x0c */
    u64 busy;     /* 0x10 */
    u64 more[42]; /* 0x18 */
};
u64 g_slots[200];
struct engine g_engines[3];
u64 g_word;

__attribute__((noinline)) void lock_slow(void) { __asm__ volatile("" ::: "memory"); }

#define LOCK(l)                                                                    \
    do {                                                                           \
        u64 v = (l) & 3, e = v;                                                    \
        if (!__atomic_compare_exchange_n(&(l), &e, v | (u64)cur_thread, 0,         \
                                         __ATOMIC_RELAXED, __ATOMIC_RELAXED))     \
            lock_slow();                                                           \
    } while (0)

__attribute__((noinline)) void snapshot(void) {
    snap_rate = *(u32 *)(g_cfg + 0x7a8);
    snap_limit = *(u32 *)(g_cfg + 0x7ac);
    snap_mode = *(u32 *)(g_cfg + 0x9b4);
}

__attribute__((noinline)) u32 frame_interval(void) {
    return *(u32 *)(*(char **)(g_dev + 0x10) + 4);
}

__attribute__((noinline)) void set_interval(u32 v) {
    char *d = *(char **)(g_dev + 0x10);
    *(u32 *)(d + 4) = v;
}

__attribute__((noinline)) u32 rate(void) { return *(u32 *)(g_cfg + 0x7a8) * 2; }

__attribute__((noinline)) void work(int n) {
    LOCK(g_lock);
    snap_mode += n;
    LOCK(g_lock);
}

__attribute__((noinline)) const char *name(void) { return "power-gate"; }

/* A letter of the gate's name, and the string after it: an index from one
   string never reaches the next. */
__attribute__((noinline)) char letter(u32 i) { return "power-gate"[i]; }

__attribute__((noinline)) const char *pin(void) { return "pin"; }

u32 start(void) {
    snapshot();
    work(1);
    set_interval(3);
    g_name = name();
    return rate() + frame_interval() + snap_limit;
}

__attribute__((noinline)) u64 slot(u32 i) { return g_slots[i]; }

__attribute__((noinline)) void *memset(void *d, int c, unsigned long n) {
    char *p = d;
    while (n--)
        *p++ = (char)c;
    return d;
}

__attribute__((noinline)) void engines_reset(void) { memset(g_engines, 0, sizeof g_engines); }

__attribute__((noinline)) u64 engine_busy(u32 k) { return g_engines[k].busy; }

__attribute__((noinline)) void engine_claim(u32 k, u64 m) {
    __atomic_fetch_or(&g_engines[k].busy, m, __ATOMIC_RELAXED);
}

__attribute__((noinline)) void engine_pair(u32 k, u64 busy, u64 more) {
    g_engines[k].busy = busy;
    g_engines[k].more[0] = more;
}

__attribute__((noinline)) void engine1_busy(u64 v) { g_engines[1].busy = v; }

__attribute__((noinline)) void engines_idle(u32 n) {
    for (struct engine *e = g_engines; e < g_engines + n; e++)
        e->flags = 0;
}

__attribute__((noinline)) void engine_count(u32 k) { g_engines[k].count++; }

__attribute__((noinline)) void engine_stop(u32 k) { *(volatile unsigned short *)&g_engines[k].flags &= ~4; }

__attribute__((noinline)) u64 word(void) { return g_word; }

__attribute__((noinline)) void set_word_hi(u32 v) { ((volatile u32 *)&g_word)[1] = v; }

__attribute__((noinline)) void slot_set(u32 i, u64 v) { g_slots[i] = v; }

/* A context reached through pointers only: +0x280 is a field of it. */
char *g_ctx;

__attribute__((noinline)) void ctx_set(u64 v) { *(u64 *)(g_ctx + 0x280) = v; }

__attribute__((noinline)) u64 ctx_get(char *c) { return *(u64 *)(c + 0x280); }

__attribute__((noinline)) void ctx_pair(char *c, u64 a, u64 b) {
    __asm__ volatile("add x8, %0, #0x278\n\tstp %1, %2, [x8]" ::"r"(c), "r"(a), "r"(b) : "x8", "memory");
}

__attribute__((noinline)) void ctx_clear(char *c, u32 n) {
    for (u32 i = 0; i < n; i++)
        ((volatile u64 *)(c + 0x280))[i] = 0;
}

__attribute__((noinline)) char *ctx_new(void) { return g_ctx; }

__attribute__((noinline)) void ctx_init(void) { *(u64 *)(ctx_new() + 0x280) = 1; }

__attribute__((noinline)) void ctx_other(char *c) { *(u32 *)(c + 0x284) = 2; }

__attribute__((noinline)) u64 ctx_either(char *c, int global) { return *(u64 *)((global ? g_ctx : c) + 0x280); }

/* A variable with a value in the image, loaded PC-relative as ld64 leaves
   an adrp + ldr pair: IDA prints the image's value, `=5`. */
u64 g_lit = 5;

__attribute__((noinline)) u64 read_lit(void) {
    u64 v;
    __asm__ volatile("ldr %0, g_lit" : "=r"(v));
    return v;
}

/* Four modes, then a word: an index into the modes reaches the word until
   the modes are typed, when one past them is another object's. */
u32 g_modes[4];
u64 g_mode_word;

__attribute__((noinline)) u32 mode(u32 i) { return g_modes[i]; }

__attribute__((noinline)) void set_mode_word(u64 v) { g_mode_word = v; }

/* A context's fills: a memset from a field below covers +0x280 (any
   structure's fill would), one starts at it. */
__attribute__((noinline)) void ctx_wipe(char *c) { memset(c + 0x200, 0, 0x100); }

__attribute__((noinline)) void ctx_zero(char *c) { memset(c + 0x280, 0, 8); }

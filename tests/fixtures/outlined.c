/* rda e2e fixture: code a compiler outlined. `-Oz` moves what `keep`,
   `keep_more` and `keep_most` do alike into functions of its own, which work
   on their registers and their stack: one saves the registers they change
   and moves the stack by it, others put them back, or leave a value in x8.
   `post` and the two after it have one that ends with a jump to what a
   register says, twice each, and those after `tell` have one once; `peek`
   and those are nothing but a jump to one. `twice` and `add` are whole
   functions as short as those, and `again` calls itself through one.
   Built with:
     F="-Oz -ffreestanding -fno-builtin -fno-stack-protector -fPIC"
     clang --target=aarch64-linux-gnu $F -fno-asynchronous-unwind-tables \
       -c outlined.c && ld.lld -shared -s outlined.o -o outlined
     clang --target=arm64-apple-macos14 $F -c outlined.c -o outlined_macho.o and
     clang --target=aarch64-linux-gnu $F -mllvm -homogeneous-prolog-epilog \
       -c outlined.c -o outlined_prologs.o */
typedef unsigned long u64;

extern u64 get(u64 *from, u64 at), put(u64 *to, u64 at, u64 what);
extern u64 limit, tried[64];
extern _Noreturn void exit(int code);

static __attribute__((noinline)) u64 add(u64 a, u64 b) { return a + b; }

u64 twice(u64 a) { return add(a, a); }

#define BODY(more)                                                             \
    u64 sum = 0, room[4];                                                      \
    for (u64 i = 0; i < n; i++) {                                              \
        u64 a = get(from, i), b = get(from, i + n), c = get(to, i);            \
        if (a > limit || b > limit)                                            \
            return tried[i]++, sum;                                            \
        if (c == limit)                                                        \
            exit((int)i);                                                      \
        room[i & 3] = add(a, b);                                               \
        sum += put(to, i, room[c & 3] * k + b) + more;                         \
    }                                                                          \
    return sum;

u64 keep(u64 *from, u64 *to, u64 n, u64 k) { BODY(1) }

u64 keep_more(u64 *from, u64 *to, u64 n, u64 k) { BODY(a * 3) }

u64 keep_most(u64 *from, u64 *to, u64 n, u64 k) { BODY(b * 5 + c) }

__attribute__((visibility("hidden"))) u64 again(u64 *from, u64 at, u64 step) {
    if (at > limit)
        return get(from, step);
    if (from[at] & 1)
        return again(from + 2, 0, 0x7654321) * 3;
    if (from[at] & 2)
        return again(from + 3, 0, 0x7654321) ^ step;
    return again(from + 7, 0, 0x7654321) | step;
}

u64 begin(u64 *from) { return again(from, 1, 2); }

typedef struct port {
    u64 (*const *does)(struct port *, u64, u64);
    u64 pad[4], open, last;
} port;

#define POST(what)                                                             \
    if (p->last != at)                                                         \
        p->open = p->does[3](p, at, 2);                                        \
    if (p->open > 9)                                                           \
        return put(&p->last, at, what);                                        \
    p->last = p->does[3](p, at + p->open, 2);                                  \
    return get(&p->last, what);

u64 post(port *p, u64 at) { POST(1) }

u64 post_more(port *p, u64 at) { POST(at * 5) }

u64 post_most(port *p, u64 at) { POST(at ^ p->open) }

#define TELL(more) { return p->does[5](p, p->last & 0x1FF, 0x87654321) + more; }

u64 tell(port *p) TELL(3)

u64 tell_more(port *p) TELL(p->open)

u64 tell_most(port *p) TELL(p->last * 9)

#define PEEK { return get(p->pad + at * 3, at ^ 0x4321); }

__attribute__((noinline)) u64 peek(port *p, u64 at) PEEK

__attribute__((noinline, visibility("hidden"))) u64
peek_more(port *p, u64 at) PEEK

__attribute__((noinline)) u64 peek_most(port *p, u64 at) PEEK

u64 peeks(port *p) { return peek(p, 1) - peek_more(p, 2) * peek_most(p, 3); }

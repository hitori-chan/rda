// rda test fixture: a driver's start sequence through helpers, as `fn
// mem --depth` reads it. wr writes a register of a block, rd reads one;
// enable writes one and a system register; start enables, writes one when
// its mode says so, clears a table in a loop and polls a status register;
// reset passes enable and wr a local set to one constant or another.
// Built with: clang --target=arm64-apple-macos14 -O1 -c -o tree.o tree.c

struct dev {
    long id;
    long pad;
    volatile char *regs;
};

__attribute__((noinline)) void wr(volatile char *base, long off, unsigned v) {
    *(volatile unsigned *)(base + off) = v;
}

__attribute__((noinline)) unsigned rd(volatile char *base, long off) {
    return *(volatile unsigned *)(base + off);
}

__attribute__((noinline)) void enable(struct dev *d, unsigned v) {
    wr(d->regs, 0x8114, v);
    __asm__ volatile("msr s3_5_c15_c6_2, %0" ::"r"((unsigned long)v));
}

void start(struct dev *d, int mode) {
    enable(d, 1);
    if (mode & 1)
        wr(d->regs, 0x8118, mode);
    for (int i = 0; i < (mode >> 4); i++)
        wr(d->regs + 0x100, 4 * i, 0);
    while ((rd(d->regs, 0x811c) & 1) == 0)
        ;
}

void reset(struct dev *d, int n, int fast) {
    unsigned mask = fast ? 0x3f : 0x1f;
    for (int i = 0; i < n; i++)
        enable(d, mask);
    wr(d->regs, 0x8200, mask);
}

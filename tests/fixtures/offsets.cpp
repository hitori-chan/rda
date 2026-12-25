// Accesses at an offset from a pointer, each offset one function's
// (e2e/code.rs), for `an_offset_from_any_pointer`:
//   for t in x86_64-linux-gnu i386-linux-gnu armv7-linux-gnueabihf; do
//     clang --target=$t -O2 -c offsets.cpp -o offsets_${t%%-*}.o; done
//   clang --target=aarch64-linux-gnu -O2 -c offsets.cpp -o offsets_aarch64.o
//   clang --target=mips-linux-gnu -O2 -mno-abicalls -fno-pic -c offsets.cpp -o offsets_mips.o
//   clang --target=x86_64-linux-gnu -O2 -fno-pic -c offsets.cpp -o offsets_static.o
//   clang --target=x86_64-linux-gnu -O2 -mcmodel=kernel -fno-pic -c offsets.cpp -o offsets_kernel.o
//   clang --target=x86_64-linux-gnu -O2 -fPIC -shared -nostdlib offsets.cpp -o offsets.so
#define AT(p, off, T) (*(T *)((char *)(p) + (off)))
typedef unsigned u32;

extern "C" {
void put(void *);
int get(int);
void fill(void *);
u32 table[8], primes[8] = {2, 3, 5, 7, 11, 13, 17, 19};
// of the sizes compilers multiply by with shifts: `(i + i*2) * 8`, `i*32 - i*4`
struct { u32 a, b, rest[4]; } six[8];
struct { u32 a, b, rest[5]; } seven[8];

u32 reads(void *p) { return AT(p, 0x110, u32); }
void writes(void *p, u32 v) { AT(p, 0x120, u32) = v; }
void writes_float(void *p, float v) { AT(p, 0x130, float) = v; }
void sets(void *p) { AT(p, 0x140, u32) |= 8; }
void adds(void *p) { __atomic_fetch_add(&AT(p, 0x150, u32), 1, __ATOMIC_SEQ_CST); }
u32 through_a_field(void **p) { return AT(p[3], 0x160, u32); }
u32 of_a_result(int n) { extern char *find(int); return AT(find(n), 0x170, u32); }
u32 after_a_call(void *p) { put(p); return AT(p, 0x180, u32); }
u32 either(void *p, void *q, int c) { return AT(c ? p : q, 0x190, u32); }
u32 one_of_two(void *p, int c) { return AT(p, c ? 0x1a4 : 0x1b0, u32); }
void in_a_loop(void *p, int n) { for (int i = 0; i < n; i++) { AT(p, 0x1c0, u32) = 0; put(p); p = (char *)p + 0x40; } }
u32 of_an_array(void *p, long i) { return AT(p, 0x1d0 + 4 * i, u32); }
u32 of_a_table(int i) { return table[i & 7]; }
u32 of_either_entry(int c) { return primes[c ? 4 : 3]; } // 0x10 is where ARM has `writes_float`
u32 of_six(int i) { return six[i].b; }
u32 of_seven(int i) { return seven[i].b; }
u32 of_six_before(u32 i) { return six[i - 1].b; }
u32 of_seven_from_the_last(int i) { return seven[7 - i].b; }
u32 of_a_cube(void *p, int i, int j, int k) { return AT(p, 0x400 + 0x800 * i + 0x40 * j + 4 * k, u32); }
u32 of_a_grid(void *p, int i, int j) { return AT(p, 0x260 + 0x60 * i + 8 * j, u32); }
u32 of_what_a_call_wrote(int c) { void *p = 0; if (c) fill(&p); return AT(p, 0x270, u32); }
u32 before_and_after(void *p) { void *q = (char *)p + 0x40; fill(&q); return AT(q, 0x280, u32) + AT(p, 0x290, u32); }
u32 of_the_second(void *p, void *q) { char here[64]; u32 v = AT(q, 0x2a0, u32); put(here); return v + here[3] + AT(p, 0x2b0, u32); }
// `n` is no longer 2: the callee had its address, itself or in a structure
u32 of_what_a_call_kept(void *p) { int n = 2; put(&n); get(1); return AT(p, 0x350 + 0x40 * n, u32); }
u32 of_what_is_pointed_to(void *p) { int n = 2; struct { int *n; void *p; } c = {&n, p}; put(&c); return AT(p, 0x360 + 0x40 * n, u32); }
// one load, two values: this turn's and the last one's
u32 of_a_difference(void *p, int *q, int n) {
	u32 s = 0;
	for (int i = 0, last = 0; i < n; i++) { int now = *q; get(now); s += AT(p, 0x370 + 0x40 * (now - last), u32); last = now; }
	return s;
}
u32 of_its_bits(void *p) { return __builtin_clz(AT(p, 0x2c0, u32)); }
// no stack of its own: Hex-Rays has the jump as a call
u32 in_a_leaf(void *p, int c) {
	switch (c) {
	case 0: return AT(p, 0x300, u32);
	case 1: return AT(p, 0x310, u32) * 3;
	case 2: AT(p, 0x320, u32) = 7; return 5;
	case 3: return AT(p, 0x330, u32) ^ 5;
	case 4: return AT(p, 0x340, unsigned char);
	}
	return 0;
}
u32 in_a_case(void *p, int c) {
	switch (c) {
	case 1: return AT(p, 0x204, u32);
	case 2: put(p); return AT(p, 0x214, u32) + 1;
	case 3: AT(p, 0x224, u32) = 3; return 7;
	case 4: return AT(p, 0x234, u32) * 5;
	case 9: get(9); return AT(p, 0x244, u32) ^ 9;
	}
	return 0;
}
}

struct Held {
	void *p;
	~Held() { AT(p, 0x250, u32) = 1; }
};

// the store is in the handler of an exception too, where no way leads
extern "C" int when_thrown(void *p) {
	Held h{p};
	return get(1);
}

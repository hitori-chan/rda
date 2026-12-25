// Loops and indexes over tables that lie side by side, for
// `a_table_and_the_next` (e2e/code.rs):
//   clang --target=x86_64-linux-gnu -O2 -fno-pic -c walks.c -o walks_x86_64.o
//   ld -static --unresolved-symbols=ignore-all -e get_pair walks_x86_64.o -o walks_x86_64
//   clang --target=aarch64-linux-gnu -O3 -c walks.c -o walks_aarch64.o
#define AT(p, off, T) (*(T *)((char *)(p) + (off)))
typedef unsigned u32;
typedef unsigned long u64;
void put(void *);
int get(int);

struct node { u32 v, w; struct node *next; };
struct rec { u32 id, arr[4]; };
u32 before[4] = {1};
struct node nodes[64] = {{1}};
u32 behind[8] = {1}; // where a loop down `nodes` starts, or one up counts from
struct node pair[2] = {{1}}, tab[16] = {{1}};
struct rec recs[16] = {{1}};
u32 last[8] = {1};
u64 big[40000];

void up(void) { for (int i = 0; i < 64; i++) nodes[i].w = i; } // unrolled
u32 up_to_0(void) { u32 s = 0; for (int i = 0; i < 64; i++) s = s * 3 + nodes[i].v; return s; }
void down(void) { for (struct node *p = nodes + 64; p != nodes;) { --p; p->next = 0; put(p); } }
u32 from_the_last(u64 i) { return nodes[63 - i].w; }
u32 one(void) { return nodes[20].v; }
u32 behinds(long i) { return behind[i]; }

void set_pair(long i, u32 v) { pair[i & 1].w = v; }
u32 get_pair(long i) { return pair[i].w; }
u32 get_tab(long i) { return tab[i].w; }
u32 tab_before(long i) { return tab[i - 1].v; }

u32 in_a_record(long i, long j) { return recs[i].arr[j]; }
u32 in_each(int j) { u32 s = 0; for (int i = 0; i < 16; i++) s += recs[i].arr[j & 3] * get(i); return s; }
void words(int v) { for (u32 *p = (u32 *)recs; p != (u32 *)(recs + 16); p++) { *p = v; get(1); } }

u32 after_the_last(int *p, int n) { int l = -1; for (int i = 0; i < n; i++) { get(last[l + 1]); if (p[i]) l = i; } return l; }
u64 of_many(int i) { return big[i]; }

// a pointer whose address went into a structure: what a call left there
u32 of_a_moved_pointer(char *q) {
	char *p = q + 0x10;
	struct { int n; char **pp; } c = {3, &p};
	u32 s = 0;
	for (int i = 0; i < 90; i++) { s += AT(p, 0x760, u32); put(&c); }
	return s;
}
void two_values(void *p, void *q) { AT(p, 0x100, u64) = 0; AT(p, 0x108, void *) = q; }
void two_numbers(void *p) { AT(p, 0x200, u64) = 1; AT(p, 0x208, u64) = 2; }
int swaps(void *p) { u32 e = 3; return __atomic_compare_exchange_n(&AT(p, 0x210, u32), &e, 4, 0, 5, 5); }
void clears(void *p) { __atomic_fetch_and(&AT(p, 0x214, u32), ~4u, 5); }

// an index a signed char bounds; the rest of a division; one down by its factor
u32 chars[256] = {1};
u32 by_char(int c) { return chars[(signed char)(c * 17) + 128]; }
u32 by_rest(u32 x) { return chars[x * 37 % 100]; }
u32 by_minus(int i) { return AT(big, 0x180 + (long)i * -24, u32); }
// one of two tables, then a loop over it
u32 of_two(int c) {
	u32 s = 0;
	for (struct node *p = c & 1 ? nodes : tab, *e = p + 16; p < e; p++) s = s * 3 + p->w;
	return s;
}
void copies(void) { __builtin_memcpy(&big[0x100], &big[0x200], 0x400); }
// a pointer an index may have overwritten
u32 of_a_slot(char *p, char *q, int c) {
	extern char *made(int);
	char *l[2] = {p + 0x40, q};
	l[c & 1] = made(1);
	return AT(l[0], 0x7f8, u32);
}
// variables the compiler reaches from one address
static u32 sums[600], counts[64], total;
void adds(int i, u32 v) { total += v; sums[i] = v; counts[i & 63]++; }
u32 sum(int i) { return sums[i] + counts[i & 63] + total; }
// tables of another file's
extern u32 theirs[256];
extern struct node nodes_of_theirs[64];
u32 of_theirs(void) { return theirs[4]; }
u32 of_their_nodes(int i) { return nodes_of_theirs[i & 15].next != 0; }

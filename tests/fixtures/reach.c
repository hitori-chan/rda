// What an index reaches in the shapes compilers give it, for
// `an_index_in_every_shape` (e2e/code.rs):
//   for t in x86_64 aarch64; do clang --target=$t-linux-gnu -O2 -fno-pic -ffreestanding -c reach.c -o reach_$t.o; done
//   clang --target=riscv64-linux-gnu -mno-relax -O2 -fno-pic -ffreestanding -c reach.c -o reach_riscv64.o
//   clang --target=armv7-linux-gnueabihf -O2 -fno-pic -ffreestanding -c reach.c -o reach_armv7.o
//   clang --target=i386-linux-gnu -O2 -fno-pic -ffreestanding -c reach.c -o reach_i386.o
//   echo 'int theirs[64], others[64]; void memset(void) {}' | gcc -m32 -shared -nostdlib -x c - -o libc.so
//   ld -m elf_i386 -z noseparate-code -e inside reach_i386.o libc.so -o reach_i386 && rm libc.so
//   ld -static --unresolved-symbols=ignore-all -e inside reach_x86_64.o -o reach_static
//   clang --target=x86_64-linux-gnu -O2 -fPIC -ffreestanding -c reach.c -o reach.o
//   ld -shared --image-base=0x10000 -Tbss=0x18000 reach.o -o reach.so && rm reach.o
typedef unsigned u32;
typedef unsigned char u8;
typedef signed char s8;
typedef __SIZE_TYPE__ size;
#define HIDE(p) __asm__("" : "+r"(p))
void *memset(void *, int, size);
extern u32 theirs[], others[];

struct wide { u32 a, b[11]; } wide[40];
u32 tab[2048], cells[256];

u32 inside(size i) { u32 *p = wide[i].b; HIDE(p); return p[0]; } // `wide + 4`, a number of x86's
u32 by_16(int a) { return *(u32 *)((u8 *)tab + (u8)(a * 16)); }
u32 down_to_4(int a) { return tab[1024 + ((s8)a & ~3)]; }
u32 a_quarter(int a) { return tab[1024 + ((s8)a >> 2)]; }
u32 five_times(int a) { return tab[1024 + (s8)a * 5]; }
u32 either(int c, int i) { u32 *p = c ? tab : cells; return p[i & 31]; }
void *cleared(int a, int b, int c) { return memset(&cells[64], 0, 0x40); }
void a_number(int i) { cells[(i & 15) + 128] = 0x8000000; }
u32 of_theirs(int i) { return theirs[(i & 7) + 4]; }
u32 of_a_letter(u8 c) { return theirs[c - 'A']; }
void of_others(void) { others[1] = 1; }

struct big { u8 a[0x18000]; u32 fields[64]; }; // as far from its start as `tab` from the library's
u32 a_field(struct big *p) { return p->fields[1]; }

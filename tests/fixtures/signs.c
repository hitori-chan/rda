// A table read by a number of 8 or 16 bits as it is loaded, signed or not,
// for `an_index_loaded_with_its_sign` (e2e/code.rs):
//   for t in aarch64 x86_64; do clang --target=$t-linux-gnu -O2 -fno-pic -c signs.c -o signs_$t.o; done
//   clang --target=riscv64-linux-gnu -mno-relax -O2 -fno-pic -c signs.c -o signs_riscv64.o
unsigned before[64] = {5}, tab[512] = {1};

unsigned by_short(short *p) { return (tab + 160)[*p]; }
unsigned by_char(signed char *p) { return (tab + 128)[*p]; }
unsigned by_byte(unsigned char *p) { return (tab + 128)[*p]; }
unsigned by_lower(signed char *p) { return tab[(*p | 0x20) + 128]; }

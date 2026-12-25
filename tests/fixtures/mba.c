// rda e2e fixture: mixed boolean-arithmetic that gooMBA (`dec --mba`)
// makes plain again, and a sign test it leaves as it is.
// Built with: gcc -O1 -no-pie -fno-stack-protector -o mba mba.c
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) unsigned add(unsigned x, unsigned y) { return (x ^ y) + 2 * (x & y); }

__attribute__((noinline)) unsigned or_(unsigned x, unsigned y) { return (x & ~y) + y; }

__attribute__((noinline)) unsigned poly(unsigned x, unsigned y) {
    return 3 * (x & y) + 2 * (x & ~y) + 2 * (~x & y) - (x ^ y) + 7 + 39 * (x | ~x) + 39;
}

int main(int argc, char **argv) {
    unsigned x = argc > 1 ? strtoul(argv[1], 0, 0) : 5, y = argc > 2 ? strtoul(argv[2], 0, 0) : 9;
    printf("%u %u %u\n", add(x, y), or_(x, y), poly(x, y));
    return 0;
}

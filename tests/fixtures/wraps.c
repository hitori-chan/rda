// rda e2e fixture: a function of the program's own that only calls an
// import (`shout`, a jump), beside the import's stub.
// Built with: gcc -O2 -no-pie -fno-stack-protector -o wraps wraps.c
#include <stdio.h>

__attribute__((noinline)) int shout(const char *s) { return puts(s); }

__attribute__((noinline)) int twice(const char *s) { return shout(s) + shout(s); }

int main(int argc, char **argv) {
    puts(argv[0]);
    return twice(argc > 1 ? argv[1] : "none") + puts("done");
}

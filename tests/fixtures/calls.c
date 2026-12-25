// rda e2e fixture: calls whose arguments `find calls --args` reads.
// Built with: gcc -O0 -no-pie -fno-stack-protector -o calls calls.c
#include <stdio.h>

void trace(int id, int arg, const char *what) { printf("%x %d %s\n", id, arg, what); }

void ring(int up) {
    trace(0x2b, 0, "ring");
    int id;
    if (up)
        id = 0x904;
    else
        id = 0x905;
    trace(id, up, "door");
    trace(-1, up * 3 + 1, "sum");
}

void relay(int id) { trace(id, 1, "relay"); }

int main(int argc, char **argv) {
    (void)argv;
    ring(argc > 1);
    relay(0x77);
    return 0;
}

// rda e2e fixture: a small C program with known symbols, `main` a dynamic
// one too.
// Built with: gcc -O0 -no-pie -fno-stack-protector -Wl,--export-dynamic-symbol=main -o hello hello.c
#include <stdio.h>

int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
const char *msg(void) { return "an-e2e-marker-string"; }

int compute(int a, int b) {
    int r = add(a, b);
    r = mul(r, 2);
    return r;
}

int main(void) {
    int v = compute(21, 21);
    printf("%s: %d\n", msg(), v);
    return v & 1;
}

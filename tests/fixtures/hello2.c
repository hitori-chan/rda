// rda e2e fixture: hello.c changed (compute, main), for diff.
// Built with: gcc -O0 -no-pie -fno-stack-protector -o hello2 hello2.c
#include <stdio.h>

int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
const char *msg(void) { return "an-e2e-marker-string"; }

int compute(int a, int b) {
    int r = add(a, b);
    r = mul(r, 3) + 1;
    return r;
}

int main(void) {
    int v = compute(21, 21);
    printf("%s: %d\n", msg(), v);
    return v & 3;
}

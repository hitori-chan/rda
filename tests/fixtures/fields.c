// rda e2e fixture: members the decompiler reads, a bitfield's and a
// union's among them.
// Built with: gcc -O0 -no-pie -fno-stack-protector -o fields fields.c
#include <stdio.h>

struct flags {
    unsigned ready : 1;
    unsigned mode : 3;
    unsigned level : 4;
    unsigned char tag;
};

union word {
    unsigned int all;
    struct {
        unsigned short lo, hi;
    } half;
};

struct box {
    int id;
    union word w;
};

struct box g_box;

int mode_of(struct flags *f) { return f->mode; }
int tag_of(struct flags *f) { return f->tag; }
int hi_of(struct box *b) { return b->w.half.hi; }
void set_mode(struct flags *f, int m) { f->mode = m; }
int g_hi(void) { return g_box.w.half.hi; }

int main(int argc, char **argv) {
    (void)argv;
    struct flags f = {1, (unsigned)argc & 7, 2, 9};
    struct box b = {argc, {0x12345678}};
    set_mode(&f, argc);
    g_box = b;
    printf("%d %d %d %d\n", mode_of(&f), tag_of(&f), hi_of(&b), g_hi());
    return 0;
}

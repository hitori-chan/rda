/* rda e2e fixture: Thumb code with a switch's jump table right behind the
   jump (`tbb [pc, r0]`), and registers it saves. Built with:
     clang --target=armv7-linux-gnueabihf -mthumb -O1 -ffreestanding -c \
       -o inline_table.o inline_table.c */
extern int hook(int n);
extern int out[4];

__attribute__((noinline)) int by_kind(int kind, int n)
{
    int room[4];
    room[n & 3] = n;
    switch (kind) {
    case 0: return hook(n) + room[0];
    case 1: return hook(n + 7) * 3;
    case 2: out[1] = n; return 5;
    case 3: return n - hook(2);
    case 4: out[2] = hook(room[1]); return n;
    case 5: return hook(0x1234567);
    case 6: out[n & 3] = 9; return hook(6);
    }
    return -1;
}

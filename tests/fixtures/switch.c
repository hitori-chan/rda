/* rda e2e fixture: AArch64 switches as a firmware's selector dispatch
   compiles: the cases of `dispatch` far from 0, their base added from a
   register (`mov w8, #0xcdd0; movk w8, #0xbece, lsl #16; add w8, w0, w8`,
   then the jump table on 0 to 9), which IDA's switch info leaves out; the
   cases of `small` from 0, 3 missing (its entry is the default's);
   `command`'s, which Hex-Rays prints as characters ('<' for 0x3c), two
   switches, an error path the cases share (a goto's label inside one).
   Built with:
     clang --target=aarch64-linux-gnu -march=armv8.1-a -O1 -ffreestanding \
       -fno-builtin -fno-stack-protector -c -o switch.o switch.c
     rust-lld -flavor gnu -static -e dispatch -Ttext=0xfffffc0000020000 \
       -o switch switch.o
   (rust-lld: the Rust toolchain's, lib/rustlib/x86_64-unknown-linux-gnu/bin) */

/* one handler a case, each its own: no table of values to fold the switch into */
#define H(n) __attribute__((noinline)) int h##n(int a) { return a * (n + 3) + n; }
H(0) H(1) H(2) H(3) H(4) H(5) H(6) H(7) H(8) H(9)

int dispatch(unsigned sel, int a)
{
    switch (sel) {
    case 0x41313230: return h0(a);
    case 0x41313231: return h1(a);
    case 0x41313232: return h2(a);
    case 0x41313233: return h3(a);
    case 0x41313234: return h4(a);
    case 0x41313235: return h5(a);
    case 0x41313236: return h6(a);
    case 0x41313237: return h7(a);
    case 0x41313238: return h8(a);
    case 0x41313239: return h9(a);
    }
    return -1;
}

int small(unsigned k, int a)
{
    switch (k) {
    case 0: return h0(a + 1);
    case 1: return h1(a + 2);
    case 2: return h2(a + 3);
    case 4: return h4(a + 5);
    case 5: return h5(a + 6);
    case 6: return h6(a + 7);
    case 7: return h7(a + 8);
    case 8: return h8(a + 9);
    case 9: return h9(a + 10);
    case 10: return h0(a + 11);
    case 11: return h1(a + 12);
    case 12: return h2(a + 13);
    }
    return 0;
}

/* a command dispatcher as a driver's gated call: cases grouped, a nested
   switch, and an error path the cases share (Hex-Rays: a goto) */
volatile int g_state, g_count;

__attribute__((noinline)) int log_err(int e) { g_count += e; return e; }

int command(unsigned op, int *p, unsigned n)
{
    int r = 0;
    switch (op) {
    case 0x3c: r = h0(n); break;
    case 0x3d: r = h1(n) + 7; break;
    case 0x3e: r = h2(n) ^ 3; break;
    case 0x3f:
    case 0x40:
        if (n < 8)
            goto bad;
        r = p[0] + p[1];
        g_state = r;
        break;
    case 0x41:
        switch (p[0]) {
        case 0x40: r = h3(n); break;
        case 0x42: r = h4(n); break;
        case 0x43: r = h6(n); break;
        case 0x44: r = h7(n); break;
        case 0x45: r = h8(n); break;
        default: goto bad;
        }
        break;
    case 0x42: r = h9(n) - 1; break;
    case 0x43: r = h5(n) * 3; break;
    case 0x44:
        if (!p)
            goto bad;
        r = h5(p[2]);
        break;
    case 0x45: r = h6(n) | 8; break;
    default:
        r = -2;
        break;
    }
    g_count++;
    return r;
bad:
    g_state = -1;
    return log_err(-22);
}

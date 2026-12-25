// rda e2e fixture: AArch64 calls and wide strings, where other tools'
// call graphs and string searches came up empty (callers found by x86
// instruction ids; 8-bit strings only): direct calls (BL), a call through
// a pointer (BLR), a tail call (B); strings in UTF-16 and UTF-32 beside an
// ASCII one, and a UTF-16 one nothing references (no string IDA defines).
// Built with:
//   clang --target=aarch64-linux-gnu -O1 -ffreestanding -fno-builtin \
//     -fno-stack-protector -c -o wide.o wide.c
//   rust-lld -flavor gnu -static -e start -o wide wide.o
typedef __CHAR16_TYPE__ char16;
typedef __CHAR32_TYPE__ char32;

const void *volatile sink;

__attribute__((noinline)) int leaf(int x) { return x * 3 + 1; }
__attribute__((noinline)) int twice(int x) { return leaf(x) + leaf(x + 1); }
__attribute__((noinline)) int tail(int x) { return leaf(x ^ 5); }
int (*volatile hook)(int) = leaf;
__attribute__((noinline)) int indirect(int x) { return hook(x) + 1; }

static const char16 wide16[] = u"wide-utf16-marker";
static const char32 wide32[] = U"wide-utf32-marker";
static const char narrow[] = "narrow-ascii-marker";
__attribute__((used)) static const char16 lone16[] = u"lone-utf16-unreferenced";

__attribute__((noinline)) void use_strings(void) {
    sink = wide16;
    sink = wide32;
    sink = narrow;
}

void start(void) {
    use_strings();
    sink = (const void *)(long)(twice(1) + tail(2) + indirect(3));
    for (;;) {
    }
}

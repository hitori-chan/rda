/* rda e2e fixture: small numbers for arguments, in a library loaded at 0,
   where they may be addresses too. Built with:
     clang -O1 -ffreestanding -fPIC -fcf-protection=none -shared -nostdlib \
       -Wl,--build-id=none -s -o numbers.so numbers.c */
__attribute__((noinline)) int five(int n)
{
    return n * 5;
}

__attribute__((noinline)) int plus(int n, int m)
{
    return five(n + 3) + m;
}

int with_a_number(void)
{
    return plus(0x24, 0x22) + 1;
}

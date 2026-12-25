/* Functions with a variable number of arguments, built as the Linux kernel
 * is: no SSE registers, whose use tells Hex-Rays of one, and traced.
 *   F="-O2 -ffreestanding -fno-pic -fno-asynchronous-unwind-tables -mno-sse
 *      -fno-stack-protector -fcf-protection=none -pg -mfentry -c variadic.c"
 *   gcc $F -mno-mmx -mno-80387 -o variadic_gcc.o
 *   clang --target=x86_64-linux-gnu $F -o variadic_clang.o
 * and for AArch64, not traced:
 *   clang --target=aarch64-linux-gnu -O2 -ffreestanding -fno-stack-protector
 *      -fno-asynchronous-unwind-tables -mgeneral-regs-only -c variadic.c
 *      -o variadic_aarch64.o */
#define N __attribute__((noinline))
#define va_start __builtin_va_start
#define va_end __builtin_va_end
typedef __builtin_va_list va_list;

extern int print(const char *format, va_list *args), seen(int);
extern void rare(void) __attribute__((cold));

N int log_1(const char *format, ...)
{
	va_list args;
	va_start(args, format);
	int n = print(format, &args);
	va_end(args);
	return n + 1;
}

N int log_3(int a, long *b, const char *format, ...)
{
	va_list args;
	va_start(args, format);
	*b = print(format, &args) + a;
	va_end(args);
	return a + 3;
}

/* two of those it names are on the stack */
N int log_8(int a, int b, int c, int d, int e, int f, long *g, const char *format, ...)
{
	va_list args;
	va_start(args, format);
	*g = print(format, &args) + a + b * c + d * e + f;
	va_end(args);
	return a + 8;
}

/* the `va_list` is made in a part of its own (GCC) */
N int log_rarely(int a, const char *format, ...)
{
	if (__builtin_expect(seen(a), 0)) {
		va_list args;
		rare();
		va_start(args, format);
		int n = print(format, &args);
		va_end(args);
		return n + 2;
	}
	return a;
}

/* two registers are compared before the `va_list` is made */
N int log_above(int a, int b, const char *format, ...)
{
	va_list args;
	if (a >= b)
		return a;
	va_start(args, format);
	int n = print(format, &args);
	va_end(args);
	return n + 4;
}

/* no variadic function: all six registers are kept across a call */
N int keeps(int a, int b, int c, int d, int e, int f)
{
	int n = seen(a);
	return n + a * 3 + b * 5 + c * 7 + d * 11 + e * 13 + f * 17;
}

int calls(int a, long *b)
{
	int n = log_1("%d %d %d %d %d %d %d\n", a, a + 1, a + 2, a + 3, a + 4, a + 5, a + 6);
	n += log_3(a, b, "%d\n", a + 7);
	n += log_8(1, 2, 3, 4, 5, 6, b, "%d %d\n", a, n);
	n += log_rarely(a, "%d\n", n);
	n += log_above(a, n, "%d %d %d\n", a + 8, a + 9, n);
	return n + keeps(a, 1, 2, 3, 4, 5);
}

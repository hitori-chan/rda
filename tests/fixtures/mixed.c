/* Functions with a variable number of arguments, of which they name some
 * `double`, with callers that lie before them. Stripped.
 *   F="-O2 -fPIC -shared -nostdlib -s -fvisibility=hidden -Wl,--build-id=none
 *      -fno-asynchronous-unwind-tables -fno-stack-protector mixed.c"
 *   gcc -fno-reorder-functions -fcf-protection=none $F -o mixed_gcc.so
 *   gcc -mavx -fno-reorder-functions -fcf-protection=none $F -o mixed_avx.so
 *   clang $F -o mixed_clang.so
 *   clang $F -O0 -o mixed_plain.so
 *   clang --target=aarch64-linux-gnu -O2 -fPIC -fno-asynchronous-unwind-tables
 *      -c mixed.c -o mixed_arm64.o */
#define N __attribute__((noinline))
#define API __attribute__((visibility("default"), noinline))
typedef __builtin_va_list va_list;
extern int print(int to, const char *format, va_list *args);
extern int apply(void *in, void *out, const double *by, int n, va_list *args);
N int linear(void *in, void *out, double a, double b, ...);
N int result(double least, const char *format, ...);
API int total(double scale, int n, ...);
N int told(int how, const char *format, ...);
int last;

/* only jumps lead to `told`: to IDA a part of these */
API int warns(const char *name)
{
	return told(1, "%s: hm\n", name);
}
API int warns_of(const char *name, int n)
{
	return told(2, "%s: %d\n", name, n);
}

API int brighten(void *in, void *out)
{
	return linear(in, out, 1.5, 20.0, (void *)0);
}
API int both(void *in, void *out, void *then)
{
	return brighten(in, out) + linear(out, then, 0.5, 0.0, "depth", 8, (void *)0);
}
API int report(const char *name)
{
	return result(0.25, "%s: %d\n", name, 3);
}
API int reports(const char *name, int n)
{
	return report(name) + report(name + n);
}
API int adds(int a, int b)
{
	return total(2.0, 2, a, b);
}
N int linear(void *in, void *out, double a, double b, ...)
{
	va_list args;
	double by[2] = {a, b};
	__builtin_va_start(args, b);
	last = apply(in, out, by, 2, &args);
	__builtin_va_end(args);
	return last;
}
N int result(double least, const char *format, ...)
{
	va_list args;
	__builtin_va_start(args, format);
	last = print(least > 0.5, format, &args);
	__builtin_va_end(args);
	return -1;
}
/* reads no `double` of the rest: no SSE register is kept, nor said where */
API int total(double scale, int n, ...)
{
	va_list args;
	int all = 0;
	__builtin_va_start(args, n);
	while (n--)
		all += __builtin_va_arg(args, int);
	__builtin_va_end(args);
	return (int)(all * scale);
}
N int told(int how, const char *format, ...)
{
	va_list args;
	__builtin_va_start(args, format);
	last = print(how, format, &args);
	__builtin_va_end(args);
	return how;
}

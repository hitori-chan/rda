/* A program's own functions with a variable number of arguments, which keep
 * the SSE registers too, with callers that lie before them in the file: read
 * first, those pass such a function whatever is in the registers.
 *   F="-O2 -fPIC -shared -nostdlib -s -fvisibility=hidden -Wl,--build-id=none
 *      -fno-asynchronous-unwind-tables -fno-stack-protector logs.c"
 *   gcc -fno-reorder-functions -fcf-protection=none $F -o logs_gcc.so
 *   clang $F -o logs_clang.so */
#define N __attribute__((noinline))
#define API __attribute__((visibility("default"), noinline))
typedef __builtin_va_list va_list;
extern int print(int to, const char *format, va_list *args);
extern int seen(const char *), call(const char *, int, int);
API int log_to(int to, const char *format, ...);
N int fail(const char *format, ...);
N int enter(const char *name, int flags, ...);
int last;

API int opens(const char *name)
{
	if (!seen(name))
		return log_to(2, "%s: not there\n", name);
	return 0;
}
API int says(const char *text)
{
	return log_to(1, "%s\n", text);
}
API int reads(const char *name, int at)
{
	int r = opens(name);
	return r ? fail("%s: at %d\n", name, at) : at;
}
API int copies(const char *from, const char *to)
{
	return reads(from, 1) + reads(to, 2) + enter(to, 2);
}
API int log_to(int to, const char *format, ...)
{
	va_list args;
	__builtin_va_start(args, format);
	last = print(to, format, &args);
	__builtin_va_end(args);
	return -to;
}
N int fail(const char *format, ...)
{
	va_list args;
	__builtin_va_start(args, format);
	last = print(1, format, &args);
	__builtin_va_end(args);
	return -1;
}
/* its `va_list` is written, and of the registers only the one it reads */
N int enter(const char *name, int flags, ...)
{
	int mode = 0;
	if (flags & 0x40) {
		va_list args;
		__builtin_va_start(args, flags);
		mode = __builtin_va_arg(args, int);
		__builtin_va_end(args);
	}
	return call(name, flags | 0x80000, mode);
}

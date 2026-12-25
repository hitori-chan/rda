// Functions of a driver that only a table's pointers refer to (x86-64), as
// `-Os` puts them, one behind another at any address, with instructions that
// ordinary code hasn't; `leave` ends with a jump to `stop`, further on.
//   clang --target=x86_64-linux-gnu -Os -ffreestanding -fno-pic -mno-sse -mgeneral-regs-only -fno-stack-protector
//     -fno-asynchronous-unwind-tables -falign-functions=1 -c callbacks.c -o callbacks.o; ld.lld -static -s callbacks.o -o callbacks
typedef unsigned char u8;
typedef unsigned long u64;
#define N static __attribute__((noinline))
struct frame { u64 ip, cs, flags, sp, ss; };
volatile int ticks;
N int lock(void) { __asm__ volatile("cli"); return 0; }
N int unlock(void) { __asm__ volatile("sti"); return 0; }
N int get(void) { u8 v; __asm__ volatile("inb %%dx, %0" : "=a"(v) : "d"(0x3f8)); return v; }
N int put(int v) { __asm__ volatile("outb %b0, %%dx" : : "a"(v), "d"(0x3f8)); return v; }
N int stop(void) { __asm__ volatile("wbinvd"); return ticks; }
N int leave(void) { ticks = 0; __attribute__((musttail)) return stop(); }
__attribute__((interrupt)) static void tick(struct frame *f) { ticks++; }
N u64 flags(void) { u64 v; __asm__ volatile("pushfq; popq %0" : "=r"(v)); return v; }
void *const table[] = {lock, unlock, get, put, leave, tick, flags, stop};
void _start(void) { for (volatile int i = 0;; i++) ((void (*)(void))table[i % 8])(); }

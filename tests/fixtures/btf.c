/* What a Linux kernel (btf_kernel.btf) and its modules carry of their types.
 * pahole writes it from the debug information, which goes. btf_module.o is
 * of that kernel, btf_outside.o the same built outside its tree, btf_plain.o
 * too but without types of its own, and btf_arm64.o, btf_i386.o and btf_big.o
 * are whole kernels.
 *
 *   F="-O2 -g -ffreestanding -fcf-protection=none -fno-pic -fno-stack-protector
 *      -fno-asynchronous-unwind-tables -fdebug-prefix-map=$PWD=."
 *   gcc $F -DKERNEL -c btf.c -o k.o
 *   gcc -g -x assembler-with-cpp -DKERNEL -c btf.c -o ks.o
 *   ld -r k.o ks.o -o kernel.o && pahole --btf_encode_detached=btf_kernel.btf kernel.o
 *   gcc $F -DMODULE -c btf.c -o m.o
 *   gcc -g -x assembler-with-cpp -DMODULE -c btf.c -o ms.o
 *   ld -r m.o ms.o -o btf_module.o
 *   cp btf_module.o btf_plain.o; cp btf_module.o btf_outside.o
 *   pahole -J --btf_base btf_kernel.btf btf_module.o
 *   pahole -J --btf_features=default,distilled_base --btf_base btf_kernel.btf btf_outside.o
 *   clang $F --target=aarch64-linux-gnu -DKERNEL -c btf.c -o btf_arm64.o && pahole -J btf_arm64.o
 *   gcc $F -m32 -mregparm=3 -DKERNEL -c btf.c -o btf_i386.o && pahole -J btf_i386.o
 *   clang $F --target=armeb-linux-gnueabi -DKERNEL -c btf.c -o btf_big.o && pahole -J btf_big.o
 *   llvm-strip -g btf_*.o */
#ifdef __ASSEMBLER__
/* what a function in assembly takes and returns, its debug information
 * doesn't say, nor does the kernel's BTF: `void f(void)` */
#ifdef KERNEL
.globl fill
.type fill, @function
fill:	mov %rdi, %rax
	mov %rdx, %rcx
	rep stosb
	ret
.size fill, . - fill
#else
.globl mix
.type mix, @function
mix:	mov (%rdi), %rax
	xor %rsi, %rax
	ret
.size mix, . - mix
#endif
.section .note.GNU-stack, "", @progbits
#else
#define N __attribute__((noinline, used))
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

struct list { struct list *next, *prev; };
struct nothing {};
struct device;
typedef struct { int counter; } atomic_t;
enum state { STOPPED, RUNNING = 5, BROKEN = -1 };
enum wide { LOW = 1, HIGH = 0x100000000 };

struct operations {
	int (*start)(struct device *dev, u32 flags);
	void (*log)(struct device *dev, const char *text, ...);
};

struct header { u8 kind; u32 length; u8 rest[3]; } __attribute__((packed));

struct queue {
	struct nothing lock;
	u32 depth;
	struct device *owner;
	u64 marks[4];
	u32 hot __attribute__((aligned(64)));
	struct header header;
};

struct device {
	const struct operations *ops;
	union {
		struct { u32 major, minor; };
		u64 number;
	};
	struct { short rows, columns; } shape;
	u32 ready : 1, mode : 5, errors : 12;
	atomic_t users;
	enum state state;
	struct queue *queue;
	struct list list;
	char name[8];
	volatile _Bool gone;
	enum wide wide;
	u32 extra[];
};

struct ghost; /* which nothing defines */
struct haunt { struct ghost *by; u32 count; };
struct key {}; /* of no size, as the kernel's `lock_class_key` */

extern void *fill(void *to, int with, unsigned long n);
extern void settle(void);

#ifdef KERNEL
/* the module has another of each name */
enum turn { WAITING = 1, SERVED };
struct ticket { enum turn turn; };
extern volatile int port;
N int device_wait(struct device *dev, u32 ms) { return dev->queue->depth + ms * dev->mode; }
N void device_print(struct device *dev, const char *text, ...) { dev->errors++; }
N u64 device_mark(struct queue *q, u32 which) { return q->marks[which] ^ q->owner->number; }
N int device_errors(struct device *dev) { return dev->ready ? dev->errors : dev->shape.columns; }
N u32 device_length(struct queue *q, u64 add, u32 more) { return q->header.length + q->hot + (u32)(add >> 32) + more; }
N int device_served(struct ticket *t) { return t->turn == SERVED; }
N void settle(void) { port = 1; }
N void note(const char *text, ...) { port = *text; }
N u32 device_haunt(struct haunt *h, struct ghost *by) { return h->by == by ? h->count : 0; }
N u32 device_key(struct device *dev, struct key *key) { return dev->minor + *(char *)key; }
#ifdef __i386__
__attribute__((regparm(0)))
#endif
N long sys_wait(struct device *dev) { return dev->queue->depth; } /* `asmlinkage` */
#endif

#ifdef MODULE
struct card { struct device dev; };
struct own { struct device *dev; int count; };
struct range { u32 from : 4; u32 till __attribute__((aligned(8))); }; /* IDA dies of it passed by value */
enum meal { COOKED, SERVED = 7 };
struct ticket { enum meal meal; struct own *of; };
extern int device_wait(struct device *dev, u32 ms);
extern void device_print(struct device *dev, const char *text, ...);
extern int device_served(void *t);
extern void note(const char *text, ...);
extern u32 device_haunt(struct haunt *h, struct ghost *by);
extern u32 device_key(struct device *dev, struct key *key);
extern int unknown(struct own *o);
extern void __fortify_panic(u8 why, unsigned long room, unsigned long size); /* never returns: BTF doesn't say */
extern u64 mix(u64 *of, u64 with);

N int card_start(struct own *o, u32 flags)
{
	struct device *dev = o->dev;
	if (dev->mode == 3)
		device_print(dev, "%s: %d users", dev->name, dev->users.counter);
	o->count += dev->ops->start(dev, flags | dev->minor);
	settle();
	return device_wait(dev, dev->extra[2]) + unknown(o);
}

N int card_depth(struct own *o) { return o->dev->queue->owner->queue->depth + o->dev->shape.columns; }

N u32 card_range(struct range r) { return r.till - r.from; }

typedef int range_fn(struct range r);
N int card_each(struct own *o, range_fn *f)
{
	struct range r = { 1, o->count };
	return f(r) + o->count;
}

N u32 card_haunt(struct own *o, struct haunt *h) { return device_haunt(h, h->by) + h->count + o->count; }

N u32 card_key(struct own *o) { return device_key(o->dev, (struct key *)"no key, but a string") + o->count; }

N void card_clear(struct card *c, struct ticket *t)
{
	fill(c, 0, sizeof *c);
	if (t->meal == SERVED)
		c->dev.number = mix(&c->dev.number, device_served(t));
}

N __attribute__((cold)) void card_name(struct own *o, unsigned long size)
{
	if (__builtin_expect(size > sizeof o->dev->name, 0)) {
		__fortify_panic(3, sizeof o->dev->name, size);
		__builtin_unreachable();
	}
	if (__builtin_expect(size == 7, 0)) {
		__fortify_panic(2, sizeof o->dev->name, size + 1);
		__builtin_unreachable();
	}
	fill(o->dev->name, 0, size);
}

/* the last call has `t` from the start on: IDA takes the string before it for that */
N int card_set(struct ticket *t, struct own *o, u32 count)
{
	if (__builtin_expect(count > 9, 0))
		return device_served(t);
	o->count = count;
	note("a card's count is set: %d\n", count);
	note("and it has a ticket\n");
	return 0;
}

/* and here one that is smaller than `*dev`, with code behind it */
N int card_wait(struct device *dev, struct own *o, u32 count)
{
	if (__builtin_expect(count > 9, 0))
		return device_wait(dev, 7);
	o->count = count;
	note("the card waits\n");
	return 0;
}
__attribute__((section(".exit.text"))) int card_left(struct own *o) { return 9 - o->count; }

__attribute__((section(".modinfo"), used)) static const char vermagic[] = "vermagic=0.0.0-rda SMP mod_unload ";
int __init(struct own *o) { return card_depth(o); }
int init_module(struct own *) __attribute__((alias("__init")));
#endif
#endif

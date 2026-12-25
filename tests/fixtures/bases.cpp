// Classes with several bases, and virtual ones: vtables whose offsets come
// before and between the slots, in GCC's and Clang's C++ (a 32-bit library,
// its vtables reached through the GOT) and in Microsoft's (an object file
// with its symbols, and a stripped program with RTTI alone).
//   F="-O2 -fno-exceptions -ffreestanding -fno-stack-protector -fno-threadsafe-statics"
//   clang++ --target=i686-linux-gnu $F -fPIC -c bases.cpp -o bases.o
//   ld -m elf_i386 -shared -s bases.o -o bases
//   clang++ --target=x86_64-pc-windows-msvc $F -c bases.cpp -o bases.obj
//   lld-link /entry:run /nodefaultlib /subsystem:console '/alternatename:??_7type_info@@6B@=no_type_info'
//     bases.obj /out:bases.exe
extern "C" int run(int which);

#ifdef _MSC_VER
extern "C" int _purecall() { return 0; }
extern "C" void *no_type_info[1] = {(void *)_purecall}; // the C runtime's `type_info::vftable`
#else
extern "C" void __cxa_pure_virtual() {}
namespace __cxxabiv1 {
struct __class_type_info { virtual void a(); };
struct __si_class_type_info { virtual void a(); };
struct __vmi_class_type_info { virtual void a(); };
void __class_type_info::a() {}
void __si_class_type_info::a() {}
void __vmi_class_type_info::a() {}
}
#endif

volatile int sink;

struct Reader {
  virtual int read(int n) = 0;
  virtual int peek() { return sink = 7; }
  int at = 1;
};
struct Writer {
  virtual int write(int n) = 0;
  virtual int flush() { return sink = 0x51; }
  int at = 2;
};
struct File : Reader, Writer {
  int read(int n) override { return sink = n + 0x1001; }
  int write(int n) override { return sink = n + 0x1002; }
  virtual int close() { return sink = 0x1003; }
};

struct Node {
  virtual int id() { return sink = 0x2001; }
  int tag = 3;
};
struct Left : virtual Node {
  virtual int left() { return sink = 0x2002; }
  int l = 4;
};
struct Right : virtual Node {
  virtual int right() { return sink = 0x2003; }
  int r = 5;
};
struct Diamond : Left, Right {
  int id() override { return sink = 0x2004 + l + r; }
};
// Microsoft's has no vtable of its own: only Node's, past its members
struct Late : virtual Node {
  int id() override { return sink = 0x2005 + late; }
  int late = 6;
};

namespace net {
template <class T> struct Ring {
  virtual int push(T v) { return sink = 0x3000 + (int)v; }
};
}

__attribute__((noinline)) int use(Reader *r, Writer *w) { return r->read(3) + r->peek() + w->write(4) + w->flush(); }
__attribute__((noinline)) int use(Node *n) { return n->id(); }
__attribute__((noinline)) int use(Diamond *d) { return d->left() + d->right() + d->id(); }

int run(int which) {
  static File f;
  static Diamond d;
  static Late l;
  static net::Ring<char> c;
  net::Ring<char> *p = which ? &c : nullptr;
  return use(&f, &f) + use(&d) + use(&l) + f.close() + (p ? p->push('x') : 0);
}

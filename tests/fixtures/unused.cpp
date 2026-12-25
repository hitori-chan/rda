// A class only used as another's base, in a stripped program: its vtable is
// there, as its methods are, and nothing refers to it, so IDA names it not.
// Its typeinfo, that the other's refers to, leads there.
//   F="--target=x86_64-linux-gnu -O2 -ffreestanding -fno-pic -fno-exceptions -fno-stack-protector"
//   clang++ $F -fno-threadsafe-statics -fno-asynchronous-unwind-tables -c unused.cpp -o unused.o
//   ld.lld -static -s unused.o -o unused
namespace __cxxabiv1 {
struct __class_type_info { virtual void a(); };
struct __si_class_type_info { virtual void a(); };
void __class_type_info::a() {}
void __si_class_type_info::a() {}
}
volatile int sink;
struct Reader {
  virtual int read(int n);
  virtual int peek();
};
int Reader::read(int n) { return sink = n + 1; }
int Reader::peek() { return sink = 7; }
struct File : Reader {
  int read(int n) override;
};
int File::read(int n) { return sink = n; }
__attribute__((noinline)) int use(Reader *r) { return r->read(3) + r->peek(); }
extern "C" int _start() { File f; return use(&f); }

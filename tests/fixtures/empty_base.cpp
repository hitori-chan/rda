// Classes with a base that is empty, which has no place of its own: it may be
// where another base is, whose vtable isn't its own. Which one of the two has
// it shows where that one has a vtable for itself too (`Output`), or is in the
// object once (`Sound`; `Once` is there twice, or it would be at its start);
// nothing says where a virtual one is (`Screen`'s `Output`).
//   F="--target=x86_64-linux-gnu -O2 -ffreestanding -fno-pic -fno-exceptions -fno-stack-protector"
//   clang++ $F -Wno-inaccessible-base -fno-threadsafe-statics -fno-asynchronous-unwind-tables -c empty_base.cpp -o empty_base.o
//   ld.lld -static -s empty_base.o -o empty_base
namespace __cxxabiv1 {
struct __class_type_info { virtual void a(); };
struct __si_class_type_info { virtual void a(); };
struct __vmi_class_type_info { virtual void a(); };
void __class_type_info::a() {}
void __si_class_type_info::a() {}
void __vmi_class_type_info::a() {}
}
volatile int sink;
struct Once {};
struct Input : Once {
  virtual int key(int n) { return sink = n + 1; }
  long keys = 1;
};
struct Output {
  virtual int draw(int n) { return sink = n + 2; }
  long drawn = 2;
};
struct Sound {
  virtual int play(int n) { return sink = n + 7; }
  long played = 3;
};
struct Window : Input, Once, Output { // the second `Once` is where `Output` is
  int key(int n) override { return sink = n + 3; }
  int draw(int n) override { return sink = n + 4; }
};
struct Speaker : Input, Once, Sound {
  int play(int n) override { return sink = n + 8; }
};
struct Screen : Input, Once, virtual Output {
  int draw(int n) override { return sink = n + 9; }
};
struct Both : Input, Output {
  int draw(int n) override { return sink = n + 5; }
};
struct Mark {};
struct Panel : Mark, Both { // `Mark` is where `Both` is
  int draw(int n) override { return sink = n + 6; }
};
__attribute__((noinline)) int use(Input *i, Output *o) { return i->key(3) + o->draw(4); }
__attribute__((noinline)) int use(Output *o) { return o->draw(5); }
__attribute__((noinline)) int use(Sound *s) { return s->play(6); }
extern "C" int _start() {
  Output o;
  Speaker s;
  Screen t;
  Window w;
  Panel p;
  Both b;
  return use(&w, &w) + use(&p, &p) + use(&b, &b) + use(&o) + use(&s) + use(&t, &t);
}

// Two source files that each have a class `Impl` in an anonymous namespace:
// two classes, with one name, in GCC's and Clang's C++ (their symbols alike)
// and in Microsoft's (a stripped program with RTTI alone).
//   F="-O1 -fno-exceptions -ffreestanding -fno-stack-protector -fno-threadsafe-statics"
//   for n in 1 2; do g++ $F -fPIC -DFILE=$n -c twins.cpp -o $n.o
//     clang++ --target=x86_64-pc-windows-msvc $F -DFILE=$n -c twins.cpp -o $n.obj; done
//   g++ -nostdlib -shared 1.o 2.o -o twins
//   lld-link /entry:run /nodefaultlib /subsystem:console '/alternatename:??_7type_info@@6B@=no_type_info'
//     1.obj 2.obj /out:twins.exe
struct Base {
  virtual int id() { return 1; }
  int n = 3;
};
struct Other {
  virtual int more() { return 5; }
  int m = 2;
};

#if FILE == 1
namespace {
struct Impl : Base {
  int id() override { return 10 + n; }
  int a = 1;
};
} // namespace
extern "C" Base *first() {
  static Impl it;
  return &it;
}
extern "C" Base *second();
extern "C" int run(int which) { return (which ? first() : second())->id(); }
#ifdef _MSC_VER
extern "C" int _purecall() { return 0; }
extern "C" void *no_type_info[1] = {(void *)_purecall}; // the C runtime's `type_info::vftable`
#else
namespace __cxxabiv1 {
struct __class_type_info { virtual void a(); };
struct __si_class_type_info { virtual void a(); };
struct __vmi_class_type_info { virtual void a(); };
void __class_type_info::a() {}
void __si_class_type_info::a() {}
void __vmi_class_type_info::a() {}
}
#endif
#else
namespace {
struct Impl : Base, Other {
  int id() override { return 20 + m; }
  int more() override { return id() + 1; }
  virtual int last() { return m; }
};
} // namespace
extern "C" Base *second() {
  static Impl it;
  return &it;
}
extern "C" int last() { return static_cast<Impl *>(second())->last(); }
#endif

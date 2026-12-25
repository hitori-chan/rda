// A class with a base from another library (`std::streambuf`), whose typeinfo
// isn't here, 0x10 into an object, where an empty one (`Once`) is too.
//   g++ -O1 -fPIC -shared -Wno-inaccessible-base imported_base.cpp -o imported_base; strip imported_base
#include <streambuf>
struct Once {};
struct Input : Once {
  virtual int read(int n);
  long at;
};
int Input::read(int n) { return n + 1; }
struct Buffer : Input, Once, std::streambuf {
  int read(int n) override { return n + 2; }
  int underflow() override { return 7; }
};
extern "C" int use(void *, void *, void *);
extern "C" int run() {
  Buffer *b = new Buffer;
  return use(b, new Input, static_cast<std::streambuf *>(b));
}

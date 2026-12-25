// rda e2e fixture: a class in Thumb code, where a pointer to a function has
// its lowest bit set, as those in a vtable.
// Built with: clang++ --target=armv7-linux-gnueabi -mthumb -O1 -fno-rtti -fno-unwind-tables -c -o thumb.o thumb.cpp
//   ld.lld -e start -o thumb thumb.o
struct Timer {
    int left;
    virtual int start(int ticks);
    virtual int stop();
};
int Timer::start(int ticks) { return left = ticks; }
int Timer::stop() { return left = 0; }
extern "C" int start(Timer *t) { return t->start(5) + t->stop(); }

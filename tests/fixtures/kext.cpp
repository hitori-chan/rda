// rda test fixture: C++ built as a kext is (-fapple-kext, no RTTI),
// for arm64 without pointer authentication: IDA leaves an arm64e object
// file's authenticated vtable relocations unapplied (a linked kext's chained
// fixups it applies). Base declares stop and a pure boot, Dev overrides both
// and adds fresh; the unrelated Chan has submit in boot's slot.
// Built with: clang++ --target=arm64-apple-macos14 -fapple-kext -fno-rtti -O1 -c -o kext.o kext.cpp

struct Base {
    virtual ~Base();
    virtual int stop();
    virtual int boot() = 0;
};

struct Dev : Base {
    int stop() override;
    int boot() override;
    virtual int fresh(int);
};

struct Chan {
    virtual ~Chan();
    virtual int open();
    virtual int submit();
};

Base::~Base() {}
int Base::stop() { return 0; }
int Dev::stop() { return 2; }
int Dev::boot() { return 1; }
int Dev::fresh(int x) { return x; }
Chan::~Chan() {}
int Chan::open() { return 3; }
int Chan::submit() { return 4; }

int call_boot(Base *b) { return b->boot() + 1; }
int call_dev_boot(Dev *d) { return d->boot() + 1; }
int call_fresh(Dev *d) { return d->fresh(7) + 1; }
int call_submit(Chan *c) { return c->submit() + 1; }
int call_stop(Base *b) { return b->stop(); }

/* rda e2e fixture: Objective-C message sends as an arm64e daemon makes
   them: a selector stub's call (`_objc_msgSend$save:`, an import in an
   object file), objc_msgSend with the selector loaded from its reference
   (kept in a register across a loop), objc_msgSendSuper2 for [super …],
   a send as a tail call. No SDK: a root class of its own.
   Built with:
     clang -target arm64e-apple-macos14 -O1 -fobjc-msgsend-selector-stubs \
       -c -o objc.o objc.m */
typedef struct objc_selector *SEL;
typedef struct objc_object *id;
extern id objc_msgSend(id, SEL, ...);

__attribute__((objc_root_class))
@interface Base {
    id isa;
}
- (int)save:(int)n;
- (int)saveAll;
- (int)reset;
@end

@interface Mesa : Base
@end

@implementation Base
- (int)save:(int)n { return n + 1; }
- (int)saveAll { return [self save:1]; }
- (int)reset { return 0; }
@end

@implementation Mesa
- (int)save:(int)n { return [super save:n] * 2; }
@end

int each(Base *b, int n)
{
    int r = 0;
    SEL s = @selector(save:);
    for (int i = 0; i < n; i++)
        r += ((int (*)(id, SEL, int))objc_msgSend)((id)b, s, i);
    return r + [b reset];
}

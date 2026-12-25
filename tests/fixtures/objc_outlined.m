/* rda e2e fixture: [super post] at the end of three methods, which the
   machine outliner makes one function of (as Apple's clang does in an
   arm64e daemon): it sets x1 and x0 (the caller's objc_super) and jumps
   to objc_msgSendSuper2, so its callers are the super sends. arm64:
   upstream clang outlines no arm64e code.
   Built with:
     clang -target arm64-apple-macos14 -Oz -fobjc-msgsend-selector-stubs \
       -c -o objc_outlined.o objc_outlined.m */
typedef struct objc_object *id;

__attribute__((objc_root_class))
@interface Base {
    id isa;
}
- (int)post;
@end

@interface Post1 : Base
@end
@interface Post2 : Base
@end
@interface Post3 : Base
@end

@implementation Base
- (int)post { return 1; }
@end

@implementation Post1
- (int)post { return [super post]; }
@end
@implementation Post2
- (int)post { return [super post]; }
@end
@implementation Post3
- (int)post { return [super post]; }
@end

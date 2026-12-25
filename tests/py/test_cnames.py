"""Names in C text (python/rda/cnames.py)."""

import unittest

from load import module

cnames = module("cnames.py")


class Quoted(unittest.TestCase):
    def check(self, text, want):
        self.assertEqual(cnames.quoted(text), want)
        self.assertEqual(cnames.quoted(want), want)
        self.assertEqual(cnames.unquoted(want), text)

    def test_names(self):
        self.check("struct geo::Foo { geo::Bar *b; int n; };", "struct `geo::Foo` { `geo::Bar` *b; int n; };")
        self.check("typedef struct { int a; } Foo<int long,Bar>;", "typedef struct { int a; } `Foo<int long,Bar>`;")
        self.check(
            "struct X { ns::A<B<int>>::C<D> *p; R<E> r[4]; };", "struct X { `ns::A<B<int>>::C<D>` *p; `R<E>` r[4]; };"
        )
        self.check("struct A<B,C> { A<B,C>_vtbl *v /*VFT*/; };", "struct `A<B,C>` { `A<B,C>_vtbl` *v /*VFT*/; };")
        self.check("int f(main.Hello *h, ...);", "int f(`main.Hello` *h, ...);")
        self.check("struct D : ns::B { void *ns::~B; };", "struct D : `ns::B` { void *`ns::~B`; };")

    def test_spelling(self):
        text = cnames.quoted("struct X { Foo<int, Bar *> *a; Foo<int,Bar*> b; };", cnames.key)
        self.assertEqual(text, "struct X { `Foo<int,Bar*>` *a; `Foo<int,Bar*>` b; };")

    def test_left_alone(self):
        for c in (
            "enum E { A = 1 << 3, B = A<2 };",
            "struct S { char b[X<<2]; $A0F u; };",
            "int a; /* ns::x, R<int> */ int b; // a::b",
            'int x __attribute__((annotate("a::b")));',
            "void __usercall f(int a@<eax>) __spoils<rcx>;",
            "struct `a::b` { int `c d`; };",
        ):
            self.assertEqual(cnames.quoted(c), c)

    def test_any_name(self):
        for name in ("a`b", "a\\b", "`x'::y", "a//b", "{closure#0}", "&str", "struct { int a }"):
            text = cnames.quote(name)
            self.assertEqual(cnames.bare(text), name)
            self.assertEqual(cnames.words(f"struct {text} *p;"), ["struct", name, "p"])
        self.assertEqual(cnames.quote("plain_1"), "plain_1")
        self.assertEqual(cnames.bare('"a`b"'), "a`b")


class Declarations(unittest.TestCase):
    def test_split(self):
        text = "struct a { int x; }; typedef int `b;{`; int c /* ; } */; enum d { E }"
        self.assertEqual(
            cnames.declarations(text),
            ["struct a { int x; };", "typedef int `b;{`;", "int c /* ; } */;", "enum d { E };"],
        )

    def test_spread(self):
        text = "struct a { int x, y; /**< c, d; */ void (*f)(int, int); }; typedef int b;"
        self.assertEqual(
            cnames.spread(text),
            "struct a {\n int x,\n y; /**< c, d; */\n void (*f)(int, int);\n };\n typedef int b;\n",
        )
        text = "#define A(x) x; \\\n  x;\nint a; ///< its\n"
        self.assertEqual(cnames.spread(text), text)

    def test_body(self):
        self.assertEqual(cnames.body("struct `{a}` { int x; };"), ("struct `{a}` ", " int x; "))
        self.assertIsNone(cnames.body("struct a;"))

    def test_declared(self):
        for decl, name in (
            ("struct __fixed(0x20) `ns::A` { __at(0x0) int a; };", "ns::A"),
            ("struct /*VFT*/ A_vtbl { void *f; };", "A_vtbl"),
            ("enum mode : __int32 { A };", "mode"),
            ("struct A;", "A"),
            ("typedef struct pair pair_t;", "pair_t"),
            ("typedef struct { int a; } pair_t;", "pair_t"),
            ("typedef unsigned char `a b`[16];", "a b"),
            ("typedef void (__fastcall *cb)(int, char *);", "cb"),
            ("typedef int (*cb)(int (*)(void));", "cb"),
            ("namespace ns { struct A { int a; }; };", None),
        ):
            self.assertEqual(cnames.declared(decl), name, decl)


class Words(unittest.TestCase):
    def test_words(self):
        self.assertEqual(
            cnames.words("struct X { Ring<Entry> *r; `ns::Y` y; int n[0x1f]; int m; /* no */ }"),
            ["struct", "X", "Ring<Entry>", "r", "ns::Y", "y", "int", "n", "m"],
        )

    def test_by_value(self):
        for text, want in [
            ("struct A { Box b; };", ["Box"]),
            ("struct A { Box/**/b; int c; };", ["Box", "int"]),
            ("struct A { const Box volatile b; };", ["const", "Box", "volatile"]),
            ("struct A { Box (b); };", ["Box"]),
            ("struct A { int Box; Box *p; Box const *q; Box (*pa)[4]; void (*f)(Box); };", ["int"]),
            ("struct A : public Box, ns::Q { int a; };", ["int", "public", "Box", "ns::Q"]),
            ("struct A { Ring<Box *> r; `ns::B` b; };", ["Ring<Box *>", "ns::B"]),
            ("#define T Box\nstruct A { T t; };", ["T", "define", "Box"]),
            ("struct A { Box (__cdecl *f)(Box b, int (*g)(Box)); Box __unaligned *p; };", []),
            ("typedef void F(Box b); struct A { void (*f)(Box x); Box __x; };", ["typedef", "void", "F", "Box"]),
            ("struct A { const Box (b); int (*f)(Box), n; Box last; };", ["const", "Box"]),
        ]:
            got = [n for n in cnames.by_value(text) if n not in ("struct", "A")]
            self.assertEqual(sorted(got), sorted(want), text)

    def test_gone(self):
        for text, want in [
            ("#8 *next;", "void *next;"),
            ("struct #8 **next;", "void **next;"),
            ("#8 (*pa)[4]; void (*v)(#8);", "_UNKNOWN (*pa)[4]; void (*v)(_UNKNOWN);"),
            ("int(#10 *p, char **v)", "int(void *p, char **v)"),
            ("int a; /* #8 of */", "int a; /* #8 of */"),
        ]:
            self.assertEqual(cnames.gone(text), want)

    def test_this(self):
        for text, want in [
            ("void (*f)(X *this, int);", "void (*f)(X *`this`, int);"),
            ("int thisOffset; /* this */", "int thisOffset; /* this */"),
            ("X *`this`", "X *`this`"),
        ]:
            self.assertEqual(cnames.this_quoted(text), want)

    def test_types_in(self):
        for decl, want in (
            ("int main(argc_t n, struct foo *p, bar);", ["int", "argc_t", "struct", "foo", "bar"]),
            ("int (a b *i, const c);", ["int", "a", "b", "const", "c"]),
            ("`ns::T` *next;", ["ns::T"]),
            ("T x[4];", ["T"]),
            ("T n : 3;", ["T"]),
            ("T;", ["T"]),
            ("void (__fastcall *f)(T *, U u);", ["void", "__fastcall", "T", "U"]),
        ):
            self.assertEqual(cnames.types_in(decl), want, decl)


class Key(unittest.TestCase):
    def test_key(self):
        self.assertEqual(cnames.key("Foo< int , Bar * >"), "Foo<int,Bar*>")
        self.assertEqual(cnames.key("Foo<unsigned long long,Bar>"), "Foo<unsigned long long,Bar>")

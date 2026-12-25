"""Names with template arguments in C (python/rda/templates.py)."""

import unittest

from load import module

templates = module("templates.py")


class Hide(unittest.TestCase):
    def test_declaration(self):
        text, names = templates.hide("typedef struct { int a; } Foo<unsigned long long,AGXBar>;")
        self.assertEqual(text, "typedef struct { int a; } __rda_t0;")
        self.assertEqual(names, {"__rda_t0": "Foo<unsigned long long,AGXBar>"})

    def test_nested_and_qualified(self):
        text, names = templates.hide("struct X { ns::A<B<int>>::C<D> *p; Ring<Entry> r[4]; };")
        self.assertEqual(text, "struct X { __rda_t0 *p; __rda_t1 r[4]; };")
        self.assertEqual(list(names.values()), ["ns::A<B<int>>::C<D>", "Ring<Entry>"])

    def test_suffixed(self):
        text, names = templates.hide("struct A<B,C> { A<B,C>_vtbl *__vftable /*VFT*/; };")
        self.assertEqual(text, "struct __rda_t0 { __rda_t1 *__vftable /*VFT*/; };")
        self.assertEqual(list(names.values()), ["A<B,C>", "A<B,C>_vtbl"])

    def test_one_placeholder_per_name_however_spaced(self):
        text, names = templates.hide("struct X { Foo<int, Bar *> *a; Foo<int,Bar*> b; };")
        self.assertEqual(text, "struct X { __rda_t0 *a; __rda_t0 b; };")
        self.assertEqual(names, {"__rda_t0": "Foo<int, Bar *>"})

    def test_not_templates(self):
        for c in ("enum E { A = 1 << 3, B = A<2 };", "int a;", "struct S { char b[X<<2]; };"):
            self.assertEqual(templates.hide(c), (c, {}), c)

    def test_show(self):
        text, names = templates.hide("Ring<Entry> *")
        self.assertEqual(templates.show(f"unknown type {text}", names), "unknown type Ring<Entry> *")


class Words(unittest.TestCase):
    def test_words(self):
        self.assertEqual(
            templates.words("struct X { Ring<Entry> *r; ns::Y y; int n; }"),
            {"struct", "X", "Ring<Entry>", "r", "ns::Y", "y", "int", "n"},
        )


class Key(unittest.TestCase):
    def test_key(self):
        self.assertEqual(templates.key("Foo< int , Bar * >"), "Foo<int,Bar*>")
        self.assertEqual(templates.key("Foo<unsigned long long,Bar>"), "Foo<unsigned long long,Bar>")

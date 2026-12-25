"""Demangled names without their parameters (python/rda/demangled.py)."""

import unittest

from load import module

demangled = module("demangled.py")

CASES = {
    "AGXFirmware::bootFirmware(void)": "AGXFirmware::bootFirmware",
    "Foo::size(void) const": "Foo::size",
    "Foo::bar(int) &&": "Foo::bar",
    "Foo::~Foo()": "Foo::~Foo",
    "IOService::start(IOService*)": "IOService::start",
    "OSMetaClassBase::isEqualTo(OSMetaClassBase const*) const": "OSMetaClassBase::isEqualTo",
    # a function's local static keeps its name (a kext's kalloc_type views)
    "AGXArmFirmware::allocFirmwareData(void)::kalloc_type_view_123": "AGXArmFirmware::allocFirmwareData::kalloc_type_view_123",
    "Foo::bar(void)::{lambda(int)#1}::operator()(int)": "Foo::bar::{lambda(int)#1}::operator()",
    # operators
    "Foo::operator()(int)": "Foo::operator()",
    "Foo::operator<(Foo const&)": "Foo::operator<",
    "Foo::operator<<(int)": "Foo::operator<<",
    "Foo::operator->(void)": "Foo::operator->",
    "Foo::operator unsigned int(void)": "Foo::operator unsigned int",
    "Foo::operator bool(void) const": "Foo::operator bool",
    "operator new(unsigned long)": "operator new",
    "Foo::operator delete[](void *)": "Foo::operator delete[]",
    "Foo::operatorx(int)": "Foo::operatorx",
    # names that contain parentheses
    "(anonymous namespace)::Foo::bar(int)": "(anonymous namespace)::Foo::bar",
    "std::function<void (int)>::operator()(int) const": "std::function<void (int)>::operator()",
    "Foo<int (*)(char)>::bar(int)": "Foo<int (*)(char)>::bar",
    "Foo<(Bar)1>::baz(int)": "Foo<(Bar)1>::baz",
    "`vtable for'Base": "`vtable for'Base",
    # a template function's return type: its name spells it first
    "bool AGXAccelerator::populatePerfStateInfo<16u,2u>(IOService *, AGXClockDomain, PerfStateInfo<16u,2u> &)": (
        "AGXAccelerator::populatePerfStateInfo<16u,2u>"
    ),
    "unsigned long long Foo::get<4u>(int)": "Foo::get<4u>",
    "std::function<void (int)> Foo<int>::make<1>(int)": "Foo<int>::make<1>",
    "Foo<int>::get<4u>(int)": "Foo<int>::get<4u>",
    "Stack<unsigned long long,Late>::grow(void)": "Stack<unsigned long long,Late>::grow",
    "Foo::operator Bar<int>(void)": "Foo::operator Bar<int>",
}

MICROSOFT = {  # as IDA demangles them in short: as rda prints them, then with parameters
    "File::read(int)": ("File::read", None),
    "File::~File(void)": ("File::~File", None),
    "operator new(unsigned __int64)": ("operator new", None),
    "Foo::operator int(void)": ("Foo::operator int", None),
    "x(void (*)(int))": ("x", None),
    "File::`scalar deleting destructor'(uint)": (
        "File::scalar_deleting_destructor",
        "File::scalar_deleting_destructor(uint)",
    ),
    "[thunk]:LogFile::`vector deleting destructor'`adjustor{16}' (uint)": (
        "LogFile::vector_deleting_destructor{adjustor_16}",
        "LogFile::vector_deleting_destructor{adjustor_16}(uint)",
    ),
    "const Ring<int,8>::`vftable'": ("Ring<int,8>::vtable", "Ring<int,8>::vtable"),
    "const File::`vftable'{for `Writer'}": ("File::vtable{Writer}", "File::vtable{Writer}"),
    "File `RTTI Type Descriptor'": ("File::typeinfo", "File::typeinfo"),
    "`anonymous namespace'::f(void)": ("(anonymous namespace)::f", "(anonymous namespace)::f(void)"),
    "`dynamic initializer for 'g_x''(void)": ("dynamic_initializer_for_g_x", "dynamic_initializer_for_g_x(void)"),
    "int `Foo::f(void)'::`2'::x": ("Foo::f::x", "Foo::f(void)::x"),
    "`f(void)'::`2'::`local static guard'{2}'": ("f::local_static_guard{2}", "f(void)::local_static_guard{2}"),
    "int g_x": ("g_x", "g_x"),
    "std::vector<int, std::allocator<int> > Foo::list": ("Foo::list", "Foo::list"),
    "void (*g_handler)(int)": ("g_handler", "g_handler"),
}


class Microsoft(unittest.TestCase):
    def test_cases(self):
        for name, (want, whole) in MICROSOFT.items():
            self.assertEqual(demangled.msvc(name), want, name)
            self.assertEqual(demangled.msvc(name, params=True), whole or name, name)


class StripParams(unittest.TestCase):
    def test_cases(self):
        for name, want in CASES.items():
            self.assertEqual(demangled.strip_params(name), want, name)

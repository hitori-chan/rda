"""Itanium names and arm64e discriminators (python/rda/cxx/mangle.py), checked
against clang and a real kext. Pure Python: run without IDA by `cargo test`
(tests/py.rs), or `python -m unittest discover tests/py`."""

import unittest

from load import module

mangle = module("cxx/mangle.py")

# clang 23 (`__builtin_ptrauth_string_discriminator`, and the movk before each
# arm64e virtual call it emits), and AGXG15C_1483's calls.
# tests/fixtures/pac.s carries the same values.
CLANG = {
    "_ZN4Base4bootEv": 3293,
    "_ZN2Fw4bootEv": 12951,
    "_ZN2Fw5freshEv": 30515,
    "_ZN4Chan6submitEv": 2905,
    "_ZTV4Base": 12199,  # a vtable pointer's: its root class's vtable
    "_ZTV4Chan": 17504,
}

KEXT = {
    "_ZN11AGXFirmware12bootFirmwareEv": 0xB2C6,
    "_ZN20AGXCommandDescriptor23incrementSubmittedKicksEj": 0x3689,
    "_ZTV15OSMetaClassBase": 0xCDA1,
}

# clang 23's names for the same methods in other classes (`clang++ -c` on
# classes declaring them, then `nm`): renaming a method writes its
# parameters' back-references again.
RENAMED = [
    ("_ZN3Drv5startEP9IOService", "9IOService", "_ZN9IOService5startEPS_"),
    ("_ZN9IOService5startEPS_", "3Drv", "_ZN3Drv5startEP9IOService"),
    ("_ZN3Drv4joinEP9IOServiceS1_", "9IOService", "_ZN9IOService4joinEPS_S0_"),
    ("_ZN3Drv9enumerateEPFvP9IOServicePiPKcPvES5_", "9IOService", "_ZN9IOService9enumerateEPFvPS_PiPKcPvES4_"),
    ("_ZN9IOService5boxedEPN2ns3BoxIS_EERNS1_IiEE", "3Drv", "_ZN3Drv5boxedEPN2ns3BoxI9IOServiceEERNS1_IiEE"),
    (
        "_ZN9IOService5boxedEPN2ns3BoxIS_EERNS1_IiEE",
        "2ns5Outer2In",
        "_ZN2ns5Outer2In5boxedEPNS_3BoxI9IOServiceEERNS2_IiEE",
    ),
    ("_ZN3Drv6memberEM9IOServiceiMS0_FviE", "9IOService", "_ZN9IOService6memberEMS_iMS_FviE"),
    ("_ZN3Drv3arrERA4_iPKiS3_", "9IOService", "_ZN9IOService3arrERA4_iPKiS3_"),
    ("_ZN3Drv4callEPK8OSSymbolbPvS3_S3_S3_", "9IOService", "_ZN9IOService4callEPK8OSSymbolbPvS3_S3_S3_"),
    ("_ZNK3Drv9isEqualToEPK15OSMetaClassBase", "15OSMetaClassBase", "_ZNK15OSMetaClassBase9isEqualToEPKS_"),
    ("_ZN3Drv4selfEPS_RKS_PS0_", "4TmplIN2ns3BoxIiEEE", "_ZN4TmplIN2ns3BoxIiEEE4selfEP3DrvRKS4_PS5_"),
    ("_ZN2ns5Outer2In4selfEP3DrvRKS2_PS3_", "3Drv", "_ZN3Drv4selfEPS_RKS_PS0_"),
    ("_ZN3DrvD0Ev", "9IOService", "_ZN9IOServiceD0Ev"),
]


class Mangle(unittest.TestCase):
    def test_disc_matches_clang_and_the_kext(self):
        for name, want in {**CLANG, **KEXT}.items():
            self.assertEqual(mangle.disc(name), want, name)

    def test_disc_handles_every_tail_length(self):
        # 0…8 bytes past the last full word go into the final block
        self.assertEqual(len({mangle.disc("_Z" + "a" * n) for n in range(17)}), 17)

    def test_method_splits_around_the_class(self):
        m = mangle.method("__ZN14AGXArmFirmware12bootFirmwareEv")
        self.assertEqual(m, ("_ZN", "14AGXArmFirmware", "12bootFirmwareEv"))
        self.assertEqual(m.renamed("11AGXFirmware"), "_ZN11AGXFirmware12bootFirmwareEv")
        self.assertEqual(m.own, "12bootFirmware")
        self.assertEqual(mangle.method("_ZNK3foo3Bar4sizeEv"), ("_ZNK", "3foo3Bar", "4sizeEv"))
        self.assertEqual(mangle.method("_ZN14AGXArmFirmwareD1Ev").own, "D1")

    def test_method_reads_template_classes_and_clones(self):
        m = mangle.method("__ZN24AGXFirmwareResourceStackI19_AGFISchedulerState15AGXCommandQueueE8teardownEv")
        self.assertEqual(m.cls, "24AGXFirmwareResourceStackI19_AGFISchedulerState15AGXCommandQueueE")
        self.assertEqual(m.rest, "8teardownEv")
        m = mangle.method("__ZN11AGXFirmware24completeFirmwareColdBootE16AGFIFirmwareRole.3365")
        self.assertEqual(m.rest, "24completeFirmwareColdBootE16AGFIFirmwareRole")
        self.assertEqual(mangle.method("_ZN3fooILi5EE3barEv").cls, "3fooILi5EE")

    def test_template_functions_spell_their_return_type(self):
        # `bool Foo::get<4u>(int)`: template arguments on the method's own name
        self.assertTrue(mangle.method("_ZN3Foo3getILj4EEEbi").template)
        self.assertEqual(mangle.method("_ZN3Foo3getILj4EEEbi").own, "3getILj4EE")
        self.assertFalse(mangle.method("_ZN3fooILi5EE3barEv").template)  # a template class's method
        self.assertFalse(mangle.method("_ZN14AGXArmFirmwareD1Ev").template)

    def test_method_refuses_what_it_cannot_read(self):
        for name in ("_Z3fooi", "main", "", None, "_ZN3fooE", "_ZN3foocvbEv"):
            self.assertIsNone(mangle.method(name), name)
        # names no compiler gives, which a file may have
        for name in ("_ZN\u00b23fooEv", f"_ZN{'9' * 5000}E", "_ZN5\u00e9t\u00e93fooEv"):
            self.assertIsNone(mangle.method(name))
            self.assertIsNone(mangle.vtable_class("_ZTV" + name[3:]))
        self.assertIsNone(mangle.method(f"_ZN1A3fooE{'P' * 3000}v").renamed("1B"))

    def test_split_again(self):
        """IDA's number, on another class of that name."""
        for symbol, one, other in (
            ("_ZTV4Impl_0", "_ZTV4Impl", "_ZTV6Impl_0"),
            ("__ZTIN12_GLOBAL__N_14ImplE_12", "__ZTIN12_GLOBAL__N_14ImplE", "__ZTIN12_GLOBAL__N_17Impl_12E"),
            ("_ZTV3FooIiE_1", "_ZTV3FooIiE", "_ZTV5Foo_1IiE"),
        ):
            self.assertEqual(mangle.split_again(symbol), (one, other))
            self.assertEqual(mangle.vtable_class(symbol), mangle.vtable_class(other))
        for symbol in ("_ZTV4Impl", "_ZTV6Impl_0", "_ZTVSd_0", "_ZTV4Impl.1", "_ZN4Impl2idEv_0", "Impl_0"):
            self.assertIsNone(mangle.split_again(symbol), symbol)

    def test_vtable_class(self):
        self.assertEqual(mangle.vtable_class("__ZTV11AGXFirmware"), "11AGXFirmware")
        self.assertEqual(mangle.vtable_class("_ZTVN3foo3BarE"), "3foo3Bar")
        self.assertEqual(mangle.vtable_class("_ZTV24AGXFirmwareResourceStackIhE"), "24AGXFirmwareResourceStackIhE")
        for cls in (
            "St9exception",
            "Sd",  # std::iostream
            "St4HeldI5ErrorSaIvELN9__gnu_cxx4LockE2EE",  # an enumeration's value
            "4RingIL4Mode2EE",
        ):
            self.assertEqual(mangle.vtable_class(f"_ZTV{cls}"), cls)
        for cls in ("3foo3BarILNS_4ModeE0EE", "3foo3BarILNS0_4KindE1ELS1_2EE", "3foo3BarILNS_3BoxIiE4ModeE1EE"):
            self.assertEqual(mangle.vtable_class(f"_ZTVN{cls}E"), cls)
        libcxx = "St3__115basic_streambufIcNS_11char_traitsIcEEE"
        self.assertEqual(mangle.vtable_class(f"_ZTVN{libcxx}E"), libcxx)
        for symbol in ("_ZTI3Foo", "_ZTV", "_ZTVSt", "_ZTVN3foo"):
            self.assertIsNone(mangle.vtable_class(symbol), symbol)

    def test_vtable_symbol(self):
        for cls, want in (
            ("DCPPipe", "_ZTV7DCPPipe"),
            ("IOMFB::UPPipe2", "_ZTVN5IOMFB7UPPipe2E"),
            ("std::Foo", "_ZTVSt3Foo"),
            ("std::a::Foo", "_ZTVNSt1a3FooE"),
        ):
            self.assertEqual(mangle.vtable_symbol(cls), want)
        self.assertEqual(mangle.vtable_class("_ZTVN5IOMFB7UPPipe2E"), "5IOMFB7UPPipe2")
        for cls in ("Foo<int>", "", "A::", "operator=", "1A"):
            self.assertIsNone(mangle.vtable_symbol(cls), cls)

    def test_unqualified_params(self):
        self.assertEqual(mangle.unqualified_params("AGXFirmware::init(AGXAccelerator *)"), "(AGXAccelerator *)")
        self.assertEqual(mangle.unqualified_params("Foo::size(void) const"), "(void) const")

    def test_renamed_writes_back_references_again(self):
        for name, cls, want in RENAMED:
            self.assertEqual(mangle.method(name).renamed(cls), want, (name, cls))

    def test_renamed_refuses_what_it_cannot_read(self):
        # a template parameter, an expression in template args, a clone thunk's suffix
        for name in ("_ZN3Foo3barET_", "_ZN3Foo3barE3BoxIXadL_Z1fEEE", "_ZN3Foo3barEi_vfpthunk_"):
            self.assertIsNone(mangle.method(name).renamed("3Bar"), name)

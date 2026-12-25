"""Builds the e2e fixture `moved` from moved.s (clang, ld64.lld): linked, then
its segment __CODE loses its section and __JUMP's its attributes, as a
protector writes them.

    python moved.py
"""

import pathlib
import struct
import subprocess
import tempfile

HERE = pathlib.Path(__file__).parent
TBD = """--- !tapi-tbd
tbd-version: 4
targets: [ x86_64-macos ]
install-name: '/usr/lib/libSystem.B.dylib'
exports:
  - targets: [ x86_64-macos ]
    symbols: [ _execl, _exit, _puts, dyld_stub_binder ]
...
"""


def link(out: pathlib.Path) -> bytearray:
    obj, tbd = out / "moved.o", out / "libSystem.tbd"
    tbd.write_text(TBD)
    subprocess.run(["clang", "--target=x86_64-apple-macos11", "-c", "-o", obj, HERE / "moved.s"], check=True)
    ld = ["ld64.lld", "-arch", "x86_64", "-platform_version", "macos", "11", "11", "-e", "_boot"]
    rx = [a for s in ("__CODE", "__JUMP") for a in ("-segprot", s, "rx", "rx")]
    subprocess.run([*ld, *rx, "-o", out / "moved", obj, tbd], check=True)
    return bytearray((out / "moved").read_bytes())


def main() -> None:
    with tempfile.TemporaryDirectory() as d:
        b = link(pathlib.Path(d))
    o = 32
    for _ in range(struct.unpack_from("<I", b, 16)[0]):
        cmd, size = struct.unpack_from("<II", b, o)
        name = bytes(b[o + 8 : o + 24]).rstrip(b"\0")
        if cmd == 0x19 and name == b"__CODE":
            struct.pack_into("<I", b, o + 64, 0)  # nsects
        if cmd == 0x19 and name == b"__JUMP":
            struct.pack_into("<I", b, o + 72 + 64, 0)  # its section's flags
        o += size
    (HERE / "moved").write_bytes(b)


main()

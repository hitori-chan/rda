//! Fat (universal) Mach-O files: the slices they hold, by architecture.
//! IDA opens a fat file's first slice unasked; `rda open --arch` opens
//! another, extracted into the store as a binary of its own.

use std::path::Path;

use crate::error::{Error, Result};

/// One slice of a fat file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slice {
    /// Its architecture as Apple's tools name it (`x86_64`, `arm64e`).
    pub arch: String,
    pub offset: u64,
    pub size: u64,
}

const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
/// More slices than this: a Java class file, whose magic is FAT_MAGIC.
const MAX_SLICES: u32 = 32;

/// The slices of the fat file at `path`, in the file's order; None when it
/// is no fat Mach-O (a thin one, another format, a Java class).
pub fn read(path: &Path) -> Result<Option<Vec<Slice>>> {
    use std::io::Read;
    let mut f =
        std::fs::File::open(path).map_err(|e| Error::Usage(format!("{}: {e}", path.display())))?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut head = vec![0u8; 8 + 32 * MAX_SLICES as usize];
    let mut n = 0;
    while n < head.len() {
        match f.read(&mut head[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) => return Err(Error::Usage(format!("{}: {e}", path.display()))),
        }
    }
    Ok(parse(&head[..n], len))
}

/// `read`'s parse of the file's first bytes, `len` its size.
#[must_use]
pub fn parse(d: &[u8], len: u64) -> Option<Vec<Slice>> {
    let be32 =
        |o: usize| -> Option<u32> { d.get(o..)?.first_chunk().map(|b| u32::from_be_bytes(*b)) };
    let be64 =
        |o: usize| -> Option<u64> { d.get(o..)?.first_chunk().map(|b| u64::from_be_bytes(*b)) };
    let wide = match be32(0)? {
        FAT_MAGIC => false,
        FAT_MAGIC_64 => true,
        _ => return None,
    };
    let count = be32(4)?;
    if count == 0 || count > MAX_SLICES {
        return None;
    }
    let step = if wide { 32 } else { 20 };
    let mut out = Vec::new();
    for i in 0..count as usize {
        let at = 8 + i * step;
        let (cpu, sub) = (be32(at)?, be32(at + 4)?);
        let (offset, size) = if wide {
            (be64(at + 8)?, be64(at + 16)?)
        } else {
            (u64::from(be32(at + 8)?), u64::from(be32(at + 12)?))
        };
        if offset < 8 || size == 0 || offset.checked_add(size)? > len {
            return None; // not a fat file's table: a Java class's version, a truncated file
        }
        out.push(Slice {
            arch: arch_name(cpu, sub),
            offset,
            size,
        });
    }
    Some(out)
}

/// The architecture of a thin Mach-O at `path` (`arm64`), else None.
#[must_use]
pub fn thin_arch(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut d = [0u8; 12];
    std::fs::File::open(path).ok()?.read_exact(&mut d).ok()?;
    let le32 =
        |o: usize| -> Option<u32> { d.get(o..)?.first_chunk().map(|b| u32::from_le_bytes(*b)) };
    let (magic, cpu, sub) = (le32(0)?, le32(4)?, le32(8)?);
    matches!(magic, 0xfeed_face | 0xfeed_facf).then(|| arch_name(cpu, sub))
}

/// Apple's name for a CPU type and subtype (`lipo -archs`).
#[must_use]
pub fn arch_name(cpu: u32, sub: u32) -> String {
    const ABI64: u32 = 0x0100_0000;
    const ABI64_32: u32 = 0x0200_0000;
    let sub = sub & 0x00ff_ffff; // the capability bits (arm64e's pointer authentication ABI) aside
    match (cpu, sub) {
        (7, _) => "i386".into(),
        (c, 8) if c == 7 | ABI64 => "x86_64h".into(),
        (c, _) if c == 7 | ABI64 => "x86_64".into(),
        (c, 2) if c == 12 | ABI64 => "arm64e".into(),
        (c, _) if c == 12 | ABI64 => "arm64".into(),
        (c, _) if c == 12 | ABI64_32 => "arm64_32".into(),
        (12, 6) => "armv6".into(),
        (12, 9) => "armv7".into(),
        (12, 11) => "armv7s".into(),
        (12, 12) => "armv7k".into(),
        (12, _) => "arm".into(),
        (18, _) => "ppc".into(),
        (c, _) if c == 18 | ABI64 => "ppc64".into(),
        (c, s) => format!("cpu{c:#x}.{s}"),
    }
}

/// The slice of `slices` named `arch`, any case.
pub fn find<'a>(slices: &'a [Slice], arch: &str, path: &Path) -> Result<&'a Slice> {
    slices
        .iter()
        .find(|s| s.arch.eq_ignore_ascii_case(arch))
        .ok_or_else(|| {
            Error::Usage(format!(
                "{} has no {arch} slice: it holds {}",
                path.display(),
                names(slices)
            ))
        })
}

/// `x86_64, arm64`.
#[must_use]
pub fn names(slices: &[Slice]) -> String {
    slices
        .iter()
        .map(|s| s.arch.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Write `slice` of the file at `from` to `to`.
pub fn extract(from: &Path, slice: &Slice, to: &Path) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let fail = |e: std::io::Error| {
        Error::Other(format!("{} slice of {}: {e}", slice.arch, from.display()))
    };
    let mut f = std::fs::File::open(from).map_err(fail)?;
    f.seek(SeekFrom::Start(slice.offset)).map_err(fail)?;
    let mut buf = Vec::with_capacity(usize::try_from(slice.size).unwrap_or(0));
    f.take(slice.size).read_to_end(&mut buf).map_err(fail)?;
    if buf.len() as u64 != slice.size {
        return Err(Error::Other(format!(
            "{} slice of {}: the file ends before it does",
            slice.arch,
            from.display()
        )));
    }
    std::fs::write(to, buf).map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fat(slices: &[(u32, u32, u32, u32)], len: usize) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(FAT_MAGIC.to_be_bytes());
        d.extend(u32::try_from(slices.len()).unwrap().to_be_bytes());
        for (cpu, sub, off, size) in slices {
            for v in [*cpu, *sub, *off, *size, 14] {
                d.extend(v.to_be_bytes());
            }
        }
        d.resize(len, 0);
        d
    }

    #[test]
    fn slices_by_architecture() {
        let d = fat(
            &[
                (0x0100_0007, 3, 0x4000, 0x100),
                (0x0100_000c, 0x8000_0002, 0x8000, 0x100),
            ],
            0x8100,
        );
        let s = parse(&d, d.len() as u64).unwrap();
        assert_eq!(names(&s), "x86_64, arm64e");
        assert_eq!((s[1].offset, s[1].size), (0x8000, 0x100));
        let p = Path::new("u");
        assert_eq!(find(&s, "ARM64E", p).unwrap().arch, "arm64e");
        let e = find(&s, "arm64", p).unwrap_err().to_string();
        assert!(
            e.contains("u has no arm64 slice: it holds x86_64, arm64e"),
            "{e}"
        );
    }

    #[test]
    fn not_fat() {
        // a Java class: the same magic, then its version where the count is
        let mut class = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x41];
        class.resize(64, 0);
        assert_eq!(parse(&class, 64), None);
        // a slice past the file's end
        let d = fat(&[(0x0100_000c, 0, 0x4000, 0x100)], 0x100);
        assert_eq!(parse(&d, 0x100), None);
        assert_eq!(parse(&0xfeed_facf_u32.to_le_bytes(), 4), None);
    }
}

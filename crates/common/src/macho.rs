//! 64-bit Mach-O files as the caches Apple links its images into hold them:
//! a kernelcache's kexts, a dyld shared cache's libraries. What isn't there
//! reads as 0 or as none.

use std::borrow::Cow;

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_UUID: u32 = 0x1b;
/// S_ATTR_PURE_INSTRUCTIONS and S_ATTR_SOME_INSTRUCTIONS.
pub const INSTRUCTIONS: u32 = 0x8000_0400;

#[must_use]
pub fn u32_le(b: &[u8], at: usize) -> u32 {
    b.get(at..at.saturating_add(4))
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[must_use]
pub fn u64_le(b: &[u8], at: usize) -> u64 {
    u64::from(u32_le(b, at)) | u64::from(u32_le(b, at.saturating_add(4))) << 32
}

#[must_use]
pub fn u16_le(b: &[u8], at: usize) -> u16 {
    b.get(at..at.saturating_add(2))
        .map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

#[must_use]
pub fn until_nul(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// The build id of the Mach-O whose header is at `at`, if it has one.
#[must_use]
pub fn uuid(d: &[u8], at: usize) -> Option<&[u8]> {
    let (_, off, _) = load_commands(d, at).find(|&(cmd, _, _)| cmd == LC_UUID)?;
    d.get(off + 8..off + 24)
}

/// A symbol an image defines.
pub struct Symbol<'a> {
    pub address: u64,
    pub external: bool,
    /// Its section holds instructions.
    pub code: bool,
    name: &'a [u8],
}

impl<'a> Symbol<'a> {
    #[must_use]
    pub fn name(&self) -> Cow<'a, str> {
        String::from_utf8_lossy(self.name)
    }
}

/// The symbols the Mach-O header at `at` defines in a section, without a
/// debugger's entries.
pub fn defined(d: &[u8], at: usize) -> impl Iterator<Item = Symbol<'_>> {
    // a symbol's section is a number: from 1, in the load commands' order
    let code: Vec<bool> = segments(d, at)
        .iter()
        .flat_map(|s| sections(d, s))
        .map(|s| u32_le(d, s + 64) & INSTRUCTIONS != 0)
        .collect();
    load_commands(d, at)
        .filter(|&(cmd, _, _)| cmd == LC_SYMTAB)
        .flat_map(move |(_, off, _)| nlists(d, off))
        .filter_map(move |(n, name)| {
            let kind = n[4];
            (kind & 0xe0 == 0 && kind & 0x0e == 0x0e && !name.is_empty()).then(|| Symbol {
                address: u64_le(n, 8),
                external: kind & 1 != 0,
                code: code.get(usize::from(n[5]).wrapping_sub(1)) == Some(&true),
                name,
            })
        })
}

/// The longest name of a symbol that is read: the longest of the 500,000 in a
/// kernelcache of Apple's has 1,524 bytes. In a damaged file each may name the
/// rest of one long text: together, the square of the file's size.
const LONGEST: usize = 1 << 12;

/// The entries of the symbol table the LC_SYMTAB at `off` names, each with
/// its name; those with one over `LONGEST` are left out.
pub fn nlists(d: &[u8], off: usize) -> impl Iterator<Item = (&[u8; 16], &[u8])> {
    let (symbols, count) = (u32_le(d, off + 8) as usize, u32_le(d, off + 12) as usize);
    let (names, size) = (u32_le(d, off + 16) as usize, u32_le(d, off + 20) as usize);
    let names = d.get(names..names.saturating_add(size)).unwrap_or(&[]);
    let table = d.get(symbols..).unwrap_or(&[]).as_chunks::<16>().0;
    table.iter().take(count).filter_map(move |n| {
        let name = names.get(u32_le(n, 0) as usize..).unwrap_or(&[]);
        let name = until_nul(&name[..name.len().min(LONGEST + 1)]);
        (name.len() <= LONGEST).then_some((n, name))
    })
}

/// The load commands of the Mach-O header at `at`: (cmd, offset, size).
pub fn load_commands(d: &[u8], at: usize) -> impl Iterator<Item = (u32, usize, usize)> + '_ {
    let ncmds = if u32_le(d, at) == MH_MAGIC_64 {
        u32_le(d, at + 16) as usize
    } else {
        0
    };
    let mut off = at + 32;
    (0..ncmds).map_while(move |_| {
        let (cmd, size) = (u32_le(d, off), u32_le(d, off + 4) as usize);
        if size < 8 || off + size > d.len() {
            return None;
        }
        let here = off;
        off += size;
        Some((cmd, here, size))
    })
}

/// A segment: its load command, its name, and where it is.
pub struct Segment<'a> {
    pub command: usize,
    pub name: &'a [u8],
    pub address: u64,
    pub offset: usize,
    pub size: usize,
}

#[must_use]
pub fn segments(d: &[u8], at: usize) -> Vec<Segment<'_>> {
    load_commands(d, at)
        .filter(|&(cmd, _, size)| cmd == LC_SEGMENT_64 && size >= 72)
        .map(|(_, off, _)| Segment {
            command: off,
            name: until_nul(&d[off + 8..off + 24]),
            address: u64_le(d, off + 24),
            offset: u64_le(d, off + 40) as usize,
            size: u64_le(d, off + 48) as usize,
        })
        .collect()
}

/// Where the sections of a segment are described.
pub fn sections(d: &[u8], s: &Segment) -> impl Iterator<Item = usize> + use<> {
    let size = u32_le(d, s.command + 4) as usize;
    let count = (u32_le(d, s.command + 64) as usize).min((size - 72) / 80);
    let first = s.command + 72;
    (0..count).map(move |i| first + 80 * i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_of_the_files_length_is_no_name() {
        // a string table of one long text, and a symbol at each of its ends
        let long = 20_000;
        let ends = [long, LONGEST + 1, LONGEST, 4, 0];
        let mut d = vec![0u8; 0x100];
        for (at, v) in [
            (0, MH_MAGIC_64),
            (16, 1),
            (32, LC_SYMTAB),
            (36, 24),
            (40, 0x80), // symoff
            (44, ends.len() as u32),
            (48, 0x100), // stroff
            (52, long as u32),
        ] {
            d[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (i, end) in ends.into_iter().enumerate() {
            let at = 0x80 + 16 * i;
            d[at..at + 4].copy_from_slice(&((long - end) as u32).to_le_bytes());
            d[at + 4] = 0x0f;
        }
        d.extend(std::iter::repeat_n(b'a', long));
        let lengths = |d: &[u8]| -> Vec<usize> { defined(d, 0).map(|s| s.name.len()).collect() };
        assert_eq!(lengths(&d), [LONGEST, 4]);
    }
}

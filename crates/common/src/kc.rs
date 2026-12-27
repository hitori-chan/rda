//! Kernelcaches: an `MH_FILESET` Mach-O (macOS 11+, iOS 15+ Apple silicon)
//! that holds the kernel and its kexts, a fileset entry each: a Mach-O
//! header whose segments lie where the cache put them, its symbols in the
//! cache's `__LINKEDIT`. An error is what of the file can't be read.

use std::collections::{HashMap, HashSet};
use std::io::{Error, ErrorKind, Result};
use std::path::Path;

use crate::macho::{
    CPU_TYPE_ARM64, MH_MAGIC_64, Symbol, defined, load_commands, segments, u32_le, u64_le,
    until_nul,
};

pub const MH_FILESET: u32 = 0xc;
pub const LC_FILESET_ENTRY: u32 = 0x8000_0035;

fn bad(why: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, why.into())
}

/// The first bytes of the file at `path`, when it is a kernelcache.
#[must_use]
pub fn head(path: &Path) -> Option<[u8; 32]> {
    let mut head = [0u8; 32];
    let mut f = std::fs::File::open(path).ok()?;
    std::io::Read::read_exact(&mut f, &mut head).ok()?;
    is(&head).then_some(head)
}

/// `d` starts as a kernelcache does.
#[must_use]
pub fn is(d: &[u8]) -> bool {
    u32_le(d, 0) == MH_MAGIC_64 && u32_le(d, 12) == MH_FILESET
}

/// The images of a kernelcache (the kernel, the kexts with code): each
/// one's bundle id, and where its Mach-O header is in the file.
pub fn images(d: &[u8]) -> Result<Vec<(String, usize)>> {
    if !is(d) {
        return Err(bad("not an MH_FILESET Mach-O"));
    }
    if u32_le(d, 4) != CPU_TYPE_ARM64 {
        return Err(bad("only arm64 kernelcaches are read"));
    }
    if load_commands(d, 0).count() != u32_le(d, 16) as usize {
        return Err(bad("a load command runs past the file"));
    }
    let entries = load_commands(d, 0).filter(|&(cmd, _, _)| cmd == LC_FILESET_ENTRY);
    let images: Vec<(String, usize)> = entries
        .map(|(_, off, size)| {
            let name = bundle(&d[off..off + size])
                .ok_or_else(|| bad("a kext's name isn't in its load command"))?;
            let at = usize::try_from(u64_le(d, off + 16)).unwrap_or(usize::MAX);
            if at >= d.len() {
                return Err(bad(format!("{name} is past the file's end")));
            }
            Ok((name, at))
        })
        .collect::<Result<_>>()?;
    if images.is_empty() {
        return Err(bad("it has no images"));
    }
    Ok(images)
}

/// The bundle id in a fileset entry's load command.
fn bundle(command: &[u8]) -> Option<String> {
    let at = u32_le(command, 24) as usize;
    let name = command.get(at..).filter(|_| at >= 32)?; // what comes before it
    Some(String::from_utf8_lossy(until_nul(name)).into_owned())
}

/// What a kernelcache's images name each of `wanted`, and whether it is
/// code: an external symbol before a local one at the same address.
pub fn names(d: &[u8], wanted: &HashSet<u64>) -> Result<HashMap<u64, (String, bool)>> {
    let found = first(d, &images(d)?, |a| wanted.contains(&a));
    Ok(found
        .into_iter()
        .map(|(a, s)| (a, (s.name().into_owned(), s.code)))
        .collect())
}

/// The symbol of each address that `wanted` takes, as `names` prefers them.
pub(crate) fn first<'a>(
    d: &'a [u8],
    images: &[(String, usize)],
    wanted: impl Fn(u64) -> bool,
) -> HashMap<u64, Symbol<'a>> {
    let mut found: HashMap<u64, Symbol> = HashMap::new();
    for (_, at) in images {
        for s in defined(d, *at).filter(|s| wanted(s.address)) {
            let was = found.get(&s.address);
            if was.is_none_or(|was| s.external && !was.external) {
                found.insert(s.address, s);
            }
        }
    }
    found
}

/// Where a kernelcache's chained pointers count from: the file's own
/// `__TEXT`, whose header is at the file's start.
#[must_use]
pub fn base(d: &[u8]) -> u64 {
    segments(d, 0)
        .iter()
        .find(|s| s.offset == 0 && s.size > 0)
        .map_or(0, |s| s.address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::LC_SYMTAB;

    fn put32(d: &mut [u8], at: usize, v: u32) {
        d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put64(d: &mut [u8], at: usize, v: u64) {
        d[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// A fileset of two entries, each with a symbol table in one shared
    /// string table: the kernel's `_panic` (external) and `_lck` (local, at
    /// the address a kext's external `_kext_lock` names too), a stab.
    fn two() -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        put32(&mut d, 0, MH_MAGIC_64);
        put32(&mut d, 4, CPU_TYPE_ARM64);
        put32(&mut d, 12, MH_FILESET);
        put32(&mut d, 16, 2);
        for (i, (at, name)) in [
            (0x100usize, b"com.apple.kernel" as &[u8]), // it fills its command
            (0x180, b"com.apple.k"),
        ]
        .into_iter()
        .enumerate()
        {
            let c = 32 + i * 48;
            put32(&mut d, c, LC_FILESET_ENTRY);
            put32(&mut d, c + 4, 48);
            put64(&mut d, c + 16, at as u64);
            put32(&mut d, c + 24, 32);
            d[c + 32..c + 32 + name.len()].copy_from_slice(name);
            put32(&mut d, at, MH_MAGIC_64);
            put32(&mut d, at + 16, 1);
            put32(&mut d, at + 32, LC_SYMTAB);
            put32(&mut d, at + 36, 24);
            put32(&mut d, at + 40, 0x200 + 0x40 * i as u32); // symoff
            put32(&mut d, at + 44, if i == 0 { 3 } else { 1 });
            put32(&mut d, at + 48, 0x300); // stroff
            put32(&mut d, at + 52, 0x40);
        }
        d[0x300..0x31b].copy_from_slice(b"\0_panic\0_lck\0_kext_lock\0_s\0");
        for (at, name, kind, value) in [
            (0x200, 1u32, 0x0fu8, 0xffff_fe00_0700_1000u64),
            (0x210, 8, 0x0e, 0xffff_fe00_0700_2000),
            (0x220, 24, 0x24, 0xffff_fe00_0700_1000), // a stab
            (0x240, 13, 0x0f, 0xffff_fe00_0700_2000),
        ] {
            put32(&mut d, at, name);
            d[at + 4] = kind;
            put64(&mut d, at + 8, value);
        }
        d
    }

    #[test]
    fn symbols_by_address() {
        let at = |n: u64| 0xffff_fe00_0700_0000 + n;
        let wanted = HashSet::from([at(0x1000), at(0x2000), at(0x3000)]);
        let found = names(&two(), &wanted).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[&at(0x1000)].0, "_panic");
        assert_eq!(found[&at(0x2000)].0, "_kext_lock");
    }

    #[test]
    fn what_cannot_be_read_is_said() {
        let named = |d: &[u8]| -> Vec<String> {
            let all = images(d).unwrap().into_iter();
            all.map(|(name, _)| name).collect()
        };
        assert_eq!(named(&two()), ["com.apple.kernel", "com.apple.k"]);
        let mut cases = vec![
            (12, 2, "not an MH_FILESET Mach-O"),
            (4, 7, "only arm64 kernelcaches are read"),
            (16, 0, "it has no images"),
            (16, 3, "a load command runs past the file"),
            (36, 0x1000, "a load command runs past the file"),
            (32 + 16, 0x400, "com.apple.kernel is past the file's end"),
        ];
        let name = [0, 8, 31, 0xffff].map(|at| (32 + 24, at, "a kext's name isn't in"));
        cases.extend(name);
        for (at, value, why) in cases {
            let mut d = two();
            put32(&mut d, at, value);
            let e = images(&d).unwrap_err().to_string();
            assert!(e.contains(why), "{value:#x} at {at:#x}: {e}");
        }
    }
}

//! A kernelcache file's images, and their functions.

use rustc_hash::FxHashMap as HashMap;
use std::collections::BTreeMap;
use std::io::{Error, Result};
use std::path::Path;

use super::code::{masked, page_of};
use crate::kc;
use crate::macho::{self, load_commands, u32_le, u64_le};
use crate::matching::symbols::{numbered, symbol_key};

const LC_FUNCTION_STARTS: u32 = 0x26;

/// S_SYMBOL_STUBS, a section's type.
const SYMBOL_STUBS: u32 = 8;

/// A kernelcache file, read.
pub struct Cache {
    pub(super) data: Vec<u8>,
    /// Its images (the kernel, the kexts) and where their headers are.
    pub(super) images: BTreeMap<String, usize>,
    /// Where its chained pointers count from.
    pub(super) base: u64,
    /// Every image's symbols by address.
    pub(super) names: HashMap<u64, String>,
}

/// A function of an image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Function {
    pub address: u64,
    pub name: Option<String>,
    /// Its symbol as both builds have it (`key`).
    pub(super) key: Option<String>,
    /// Its instructions, addresses masked.
    pub(super) words: Vec<u32>,
    /// What it calls or jumps to outside itself, in order, by `key`; None:
    /// no symbol.
    pub(super) calls: Vec<Option<String>>,
}

/// A section with bytes in the file.
pub(super) struct Section {
    pub(super) address: u64,
    pub(super) offset: usize,
    pub(super) size: usize,
    /// Its type (`S_CSTRING_LITERALS`).
    pub(super) kind: u32,
    /// It holds instructions.
    pub(super) code: bool,
}

impl Section {
    fn stubs(&self) -> bool {
        self.code && self.kind == SYMBOL_STUBS
    }
}

pub(super) struct Segment {
    address: u64,
    offset: usize,
    size: usize,
}

impl Cache {
    /// The kernelcache file at `path`; an error names it.
    pub fn read(path: &Path) -> Result<Cache> {
        std::fs::read(path)
            .and_then(Cache::parse)
            .map_err(|e| Error::new(e.kind(), format!("{}: {e}", path.display())))
    }

    pub(super) fn parse(data: Vec<u8>) -> Result<Cache> {
        let images = kc::images(&data)?;
        let names = kc::first(&data, &images, |_| true);
        Ok(Cache {
            base: kc::base(&data),
            names: names
                .into_iter()
                .map(|(a, s)| (a, s.name().into_owned()))
                .collect(),
            images: images.into_iter().collect(),
            data,
        })
    }

    /// Its images' bundle ids.
    pub fn images(&self) -> impl Iterator<Item = &str> {
        self.images.keys().map(String::as_str)
    }

    /// The functions of the image `name`, by address; none when it has no
    /// such image.
    #[must_use]
    pub fn functions(&self, name: &str) -> Vec<Function> {
        let Some(&at) = self.images.get(name) else {
            return Vec::new();
        };
        let (sections, segments) = layout(&self.data, at);
        let function = |(a, words): (u64, Vec<u32>)| {
            let (words, targets) = masked(words, a);
            Function {
                address: a,
                name: self.names.get(&a).cloned(),
                key: self.names.get(&a).and_then(|n| key(n)),
                words,
                calls: targets
                    .into_iter()
                    .map(|t| self.callee(t, &sections, &segments))
                    .collect(),
            }
        };
        self.ranges(at, &sections, &segments)
            .into_iter()
            .map(function)
            .collect()
    }

    /// Where each function of the image at `at` starts, and its
    /// instructions, by address.
    pub(super) fn ranges(
        &self,
        at: usize,
        sections: &[Section],
        segments: &[Segment],
    ) -> Vec<(u64, Vec<u32>)> {
        let starts = self.starts(at, segments);
        let mut out = Vec::new();
        for s in sections.iter().filter(|s| s.code && !s.stubs()) {
            let end = s.address + s.size as u64;
            let from = starts.partition_point(|&a| a < s.address);
            let to = starts.partition_point(|&a| a < end);
            for i in from..to {
                let a = starts[i];
                let b = if i + 1 < to { starts[i + 1] } else { end };
                let at = s.offset + (a - s.address) as usize;
                let bytes = self.data.get(at..at + (b - a) as usize).unwrap_or(&[]);
                let words = bytes.as_chunks::<4>().0.iter();
                out.push((a, words.map(|w| u32::from_le_bytes(*w)).collect()));
            }
        }
        out.sort_by_key(|(a, _)| *a);
        out
    }

    /// Where the functions of the image at `at` start: as the linker lists
    /// them, else its symbols.
    fn starts(&self, at: usize, segments: &[Segment]) -> Vec<u64> {
        let d = &self.data;
        let mut out = Vec::new();
        for (_, off, _) in load_commands(d, at).filter(|&(cmd, _, _)| cmd == LC_FUNCTION_STARTS) {
            let (from, size) = (u32_le(d, off + 8) as usize, u32_le(d, off + 12) as usize);
            let bytes = d.get(from..from.saturating_add(size)).unwrap_or(&[]);
            // each as far past the last as a ULEB128 says, the first past __TEXT
            let mut a = segments.first().map_or(0, |s| s.address);
            let (mut v, mut shift) = (0u64, 0u32);
            for b in bytes {
                v |= u64::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
                shift += 7;
                if b & 0x80 == 0 {
                    if v == 0 {
                        break;
                    }
                    a = a.wrapping_add(v);
                    out.push(a);
                    (v, shift) = (0, 0);
                }
            }
        }
        if out.is_empty() {
            out = macho::defined(d, at).map(|s| s.address).collect();
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The symbol of what a call reaches: at `target`, or, through a stub,
    /// at what its slot points to.
    fn callee(&self, target: u64, sections: &[Section], segments: &[Segment]) -> Option<String> {
        let target = self.through(target, sections, segments)?;
        self.names.get(&target).and_then(|n| key(n))
    }

    /// `target`, or what the stub there jumps to; None: a stub that can't
    /// be read.
    pub(super) fn through(
        &self,
        target: u64,
        sections: &[Section],
        segments: &[Segment],
    ) -> Option<u64> {
        let stub = sections
            .iter()
            .find(|s| s.stubs() && (s.address..s.address + s.size as u64).contains(&target));
        match stub {
            Some(s) => self.slot(target, s, segments),
            None => Some(target),
        }
    }

    /// What the stub at `at` jumps to: `ADRP X17` and `ADD` make its slot's
    /// address, or `ADRP X16` and `LDR` read it; the slot holds a chained
    /// pointer, whose low 30 bits count from the file's base.
    fn slot(&self, at: u64, stub: &Section, segments: &[Segment]) -> Option<u64> {
        let from = stub.offset + (at - stub.address) as usize;
        let (adrp, next) = (u32_le(&self.data, from), u32_le(&self.data, from + 4));
        if adrp & 0x9f00_0000 != 0x9000_0000 {
            return None;
        }
        let page = page_of(adrp, at);
        let low = u64::from(next >> 10 & 0xfff);
        let slot = match next & 0xffc0_0000 {
            0x9100_0000 => page.wrapping_add(low),
            0xf940_0000 => page.wrapping_add(low * 8),
            _ => return None,
        };
        let s = segments
            .iter()
            .find(|s| (s.address..s.address + s.size as u64).contains(&slot))?;
        let value = u64_le(&self.data, s.offset + (slot - s.address) as usize);
        Some(self.base.wrapping_add(value & 0x3fff_ffff))
    }
}

/// The sections and the segments of the Mach-O header at `at`,
/// `__TEXT` first; without one that runs past the file or the addresses.
pub(super) fn layout(d: &[u8], at: usize) -> (Vec<Section>, Vec<Segment>) {
    let inside = |address: u64, offset: usize, size: usize| {
        offset.checked_add(size).is_some_and(|end| end <= d.len())
            && address.checked_add(size as u64).is_some()
    };
    let (mut sections, mut segments) = (Vec::new(), Vec::new());
    for (_, off, size) in load_commands(d, at).filter(|&(cmd, _, _)| cmd == macho::LC_SEGMENT_64) {
        let segment = Segment {
            address: u64_le(d, off + 24),
            offset: u64_le(d, off + 40) as usize,
            size: u64_le(d, off + 48) as usize,
        };
        if !inside(segment.address, segment.offset, segment.size) {
            continue;
        }
        if d.get(off + 8..off + 15) == Some(b"__TEXT\0") {
            segments.insert(0, segment);
        } else {
            segments.push(segment);
        }
        let count = (u32_le(d, off + 64) as usize).min(size.saturating_sub(72) / 80);
        for s in (0..count).map(|i| off + 72 + 80 * i) {
            let flags = u32_le(d, s + 64);
            let section = Section {
                address: u64_le(d, s + 32),
                offset: u32_le(d, s + 48) as usize,
                size: u64_le(d, s + 40) as usize,
                kind: flags & 0xff,
                code: flags & macho::INSTRUCTIONS != 0,
            };
            let zeros = matches!(section.kind, 0x1 | 0xc | 0x12); // nothing in the file
            if !zeros && inside(section.address, section.offset, section.size) {
                sections.push(section);
            }
        }
    }
    (sections, segments)
}

/// A symbol as both builds have it: without the number a link gives a local
/// one's copy (`….4105`). None for one that is only a number: a sequence
/// the compiler shares (`_OUTLINED_FUNCTION_12`).
pub(super) fn key(name: &str) -> Option<String> {
    let name = symbol_key(name);
    (!name.is_empty() && !numbered(name)).then(|| name.to_string())
}

//! Two kernelcaches compared image by image, from the files alone: which
//! of the kernel and its kexts another build changed, and which of their
//! functions. No IDA: `LC_FUNCTION_STARTS` bounds the functions, the symbol
//! tables name them, and a function is its instructions with what a link
//! places (addresses) masked.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::path::Path;

use crate::error::{Error, Result};
use crate::kc::{self, load_commands, u32_le, u64_le};

const LC_FUNCTION_STARTS: u32 = 0x26;
/// A section's flags: it holds instructions; its type is stubs.
const INSTRUCTIONS: u32 = 0x8000_0400;
const SYMBOL_STUBS: u32 = 8;
const NOP: u32 = 0xd503_201f;

/// A kernelcache file, read.
pub struct Cache {
    data: Vec<u8>,
    /// Its images (the kernel, the kexts) and where their headers are.
    images: BTreeMap<String, usize>,
    /// Where its chained pointers count from.
    base: u64,
    /// Every image's symbols by address.
    names: HashMap<u64, String>,
}

/// A function of an image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Function {
    pub address: u64,
    pub name: Option<String>,
    /// Its symbol as both builds have it (`key`).
    key: Option<String>,
    /// Its instructions, addresses masked.
    words: Vec<u32>,
    /// What it calls or jumps to outside itself, in order, by `key`; None:
    /// no symbol.
    calls: Vec<Option<String>>,
}

/// How a function differs from its match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Its instructions.
    Code,
    /// What it calls, with the same instructions.
    Calls,
    /// The constants it moves into registers alone (a source line's number,
    /// a size, a flag): each once, here and there.
    Numbers(Vec<(String, String)>),
}

/// An image's functions in both, paired.
#[derive(Debug, Default)]
pub struct Compared {
    /// Those that differ.
    pub changed: Vec<(Function, Function, Change)>,
    pub only_a: Vec<Function>,
    pub only_b: Vec<Function>,
    /// How many are the same.
    pub same: usize,
}

struct Section {
    address: u64,
    offset: usize,
    size: usize,
    stubs: bool,
}

struct Segment {
    address: u64,
    offset: usize,
    size: usize,
}

impl Cache {
    pub fn read(path: &Path) -> Result<Cache> {
        let data =
            std::fs::read(path).map_err(|e| Error::Usage(format!("{}: {e}", path.display())))?;
        Cache::parse(data).map_err(|e| Error::Usage(format!("{}: {e}", path.display())))
    }

    fn parse(data: Vec<u8>) -> Result<Cache> {
        let images: BTreeMap<String, usize> = kc::entries(&data)?.into_iter().collect();
        let (_, segments) = layout(&data, 0);
        // the file's own __TEXT: its header is at the file's start
        let base = segments
            .iter()
            .find(|s| s.offset == 0 && s.size > 0)
            .map_or(0, |s| s.address);
        let mut names: HashMap<u64, (bool, String)> = HashMap::new();
        for &at in images.values() {
            for s in kc::defined(&data, at) {
                if names
                    .get(&s.address)
                    .is_none_or(|(ext, _)| s.external && !ext)
                {
                    names.insert(s.address, (s.external, s.name().into_owned()));
                }
            }
        }
        Ok(Cache {
            images,
            base,
            names: names.into_iter().map(|(a, (_, n))| (a, n)).collect(),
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
        let starts = self.starts(at, &segments);
        let mut out = Vec::new();
        for s in sections.iter().filter(|s| !s.stubs) {
            let end = s.address + s.size as u64;
            let from = starts.partition_point(|&a| a < s.address);
            let to = starts.partition_point(|&a| a < end);
            for i in from..to {
                let a = starts[i];
                let b = if i + 1 < to { starts[i + 1] } else { end };
                let at = s.offset + (a - s.address) as usize;
                let bytes = self.data.get(at..at + (b - a) as usize).unwrap_or(&[]);
                let words: Vec<u32> = bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|w| u32::from_le_bytes(*w))
                    .collect();
                let (words, targets) = masked(words, a);
                out.push(Function {
                    address: a,
                    name: self.names.get(&a).cloned(),
                    key: self.names.get(&a).and_then(|n| key(n)),
                    words,
                    calls: targets
                        .into_iter()
                        .map(|t| self.callee(t, &sections, &segments))
                        .collect(),
                });
            }
        }
        out.sort_by_key(|f| f.address);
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
            out = kc::defined(d, at).map(|s| s.address).collect();
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The symbol of what a call reaches: at `target`, or, through a stub,
    /// at what its slot points to.
    fn callee(&self, target: u64, sections: &[Section], segments: &[Segment]) -> Option<String> {
        let stub = sections
            .iter()
            .find(|s| s.stubs && (s.address..s.address + s.size as u64).contains(&target));
        let target = match stub {
            Some(s) => self.slot(target, s, segments)?,
            None => target,
        };
        self.names.get(&target).and_then(|n| key(n))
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
        let pages = (i64::from(adrp >> 5 & 0x7_ffff) << 2 | i64::from(adrp >> 29 & 3)) << 43 >> 43;
        let page = (at & !0xfff).wrapping_add_signed(pages << 12);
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

/// The code sections and the segments of the Mach-O header at `at`,
/// `__TEXT` first; without one that runs past the file or the addresses.
fn layout(d: &[u8], at: usize) -> (Vec<Section>, Vec<Segment>) {
    let inside = |address: u64, offset: usize, size: usize| {
        offset.checked_add(size).is_some_and(|end| end <= d.len())
            && address.checked_add(size as u64).is_some()
    };
    let (mut sections, mut segments) = (Vec::new(), Vec::new());
    for (_, off, size) in load_commands(d, at).filter(|&(cmd, _, _)| cmd == kc::LC_SEGMENT_64) {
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
                stubs: flags & 0xff == SYMBOL_STUBS,
            };
            if flags & INSTRUCTIONS != 0 && inside(section.address, section.offset, section.size) {
                sections.push(section);
            }
        }
    }
    (sections, segments)
}

/// A symbol as both builds have it: without the number a link gives a local
/// one's copy (`….4105`). None for one that is only a number: a sequence
/// the compiler shares (`_OUTLINED_FUNCTION_12`).
fn key(name: &str) -> Option<String> {
    let name = symbol_key(name);
    (!name.is_empty() && !name.starts_with("_OUTLINED_FUNCTION_")).then(|| name.to_string())
}

/// `name` without the number a link gives a local symbol's copy (`….4105`),
/// another in each build.
#[must_use]
pub fn symbol_key(name: &str) -> &str {
    name.rsplit_once('.')
        .filter(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .map_or(name, |(s, _)| s)
}

/// Where a branch at instruction `i` goes, in instructions, and the bits
/// its offset takes. None: `w` is no branch with an offset.
fn branch(w: u32, i: usize) -> Option<(i64, u32)> {
    let (shift, bits) = if w & 0x7c00_0000 == 0x1400_0000 {
        (0, 26) // B, BL
    } else if w & 0xff00_0000 == 0x5400_0000 || w & 0x7e00_0000 == 0x3400_0000 {
        (5, 19) // B.cond, CBZ, CBNZ
    } else if w & 0x7e00_0000 == 0x3600_0000 {
        (5, 14) // TBZ, TBNZ
    } else {
        return None;
    };
    let mask = ((1u32 << bits) - 1) << shift;
    let offset = i64::from((w & mask) >> shift) << (64 - bits) >> (64 - bits);
    Some((i as i64 + offset, mask))
}

/// A function's instructions with every address masked, and where its
/// branches out of it go. An address is a branch's offset out of the
/// function, a page (`ADRP`), an offset in one, or one from the PC.
fn masked(mut words: Vec<u32>, at: u64) -> (Vec<u32>, Vec<u64>) {
    while words.last().is_some_and(|&w| w == NOP || w == 0) {
        words.pop(); // what aligns the next function
    }
    let pages = pages(&words);
    let mut out = Vec::new();
    let n = words.len() as i64;
    for (i, w) in words.iter_mut().enumerate() {
        if let Some((to, mask)) = branch(*w, i) {
            if !(0..n).contains(&to) {
                out.push(at.wrapping_add_signed(to * 4));
                *w &= !mask;
            }
        } else if *w & 0x1f00_0000 == 0x1000_0000 {
            *w &= 0x9f00_001f; // ADR, ADRP
        } else if *w & 0x3b00_0000 == 0x1800_0000 {
            *w &= 0xff00_001f; // LDR of a literal
        } else if in_page(*w) && pages[i] & 1 << (*w >> 5 & 31) != 0 {
            *w &= !(0xfff << 10);
        }
    }
    (words, out)
}

/// `w` takes the low 12 bits of an address: `ADD X, X, #imm`, or a load or
/// store with an unsigned offset.
fn in_page(w: u32) -> bool {
    w & 0xffc0_0000 == 0x9100_0000 || w & 0x3b00_0000 == 0x3900_0000
}

/// The registers (a bit each) that hold a page's address (`ADRP`) as each
/// instruction runs. The branches are followed: a register read holds one
/// on every way there or on none, so one way that says so is enough. The
/// way out of a call isn't taken where a branch leads too: the call may be
/// to `panic`, and what follows it another block.
fn pages(words: &[u32]) -> Vec<u32> {
    let n = words.len();
    let mut at = vec![0u32; n];
    loop {
        let mut again = false;
        // what falls into the next instruction, and what a BR leaves for the
        // cases of its switch
        let (mut live, mut falls, mut cases) = (0u32, true, 0u32);
        let mut reached = vec![false; n];
        let mut called = false;
        for i in 0..n {
            if falls && !(called && reached[i]) {
                at[i] |= live;
            } else if !reached[i] {
                at[i] |= cases;
            }
            let w = words[i];
            live = after(w, at[i]);
            if let Some((to, _)) = branch(w, i)
                && w & 0xfc00_0000 != 0x9400_0000
                && let Ok(to) = usize::try_from(to)
                && to < n
            {
                reached[to] = true;
                if at[to] | live != at[to] {
                    at[to] |= live;
                    again |= to <= i;
                }
            }
            let through = through_register(w);
            called = w & 0xfc00_0000 == 0x9400_0000 || through == Some(1);
            if through == Some(0) {
                cases |= live;
            }
            // a call comes back; B, BR, RET and ERET don't
            falls = through.is_none_or(|op| op == 1) && w & 0xfc00_0000 != 0x1400_0000;
        }
        if !again {
            return at;
        }
    }
}

/// What a branch through a register is, by its bits: 0 a jump (BR, BRAA),
/// 1 a call (BLR, BLRAA), else a return (RET, RETAB, ERET).
fn through_register(w: u32) -> Option<u32> {
    (w & 0xfe00_0000 == 0xd600_0000).then_some(w >> 21 & 7)
}

/// The registers of `pages` that hold a page's address once `w` ran.
fn after(w: u32, pages: u32) -> u32 {
    let (rd, rn, rm) = (1 << (w & 31), 1 << (w >> 5 & 31), 1 << (w >> 16 & 31));
    if w & 0x9f00_0000 == 0x9000_0000 {
        return (pages | rd) & !(1 << 31); // ADRP
    }
    if pages == 0 {
        return 0;
    }
    if w & 0xffe0_ffe0 == 0xaa00_03e0 {
        // MOV Xd, Xm
        return if pages & rm != 0 {
            (pages | rd) & !(1 << 31)
        } else {
            pages & !rd
        };
    }
    if w & 0xfc00_0000 == 0x9400_0000 || through_register(w) == Some(1) {
        return pages & !0x4007_ffff; // a call: X0 to X18, X30
    }
    let vector = w & 1 << 26 != 0;
    let load = w & 1 << 22 != 0;
    let written = match w >> 25 & 15 {
        8 | 9 => rd,
        // CCMP and CCMN set flags alone
        5 | 13 if w & 0x3fe0_0000 != 0x3a40_0000 => rd,
        // a vector's lane, a float or its bits to a register
        7 | 15 if w & 0xbfe0_fc00 == 0x0e00_3c00 || to_general(w) => rd,
        10 if w & 0xfff0_0000 == 0xd530_0000 => rd, // MRS
        4 | 6 | 12 | 14 => match w >> 27 & 7 {
            // a pair, and its base when it moves
            5 => {
                let pair = if load && !vector {
                    rd | 1 << (w >> 10 & 31)
                } else {
                    0
                };
                pair | if w & 1 << 23 != 0 { rn } else { 0 }
            }
            3 if !vector => rd, // of a literal, or a tag
            1 if vector => {
                if w & 1 << 23 != 0 {
                    rn
                } else {
                    0
                }
            } // LD1, ST1
            1 if load => rd | 1 << (w >> 10 & 31),
            1 => rm | rm << 1, // whether an exclusive store did, what CASP read
            7 => {
                let unsigned = w & 1 << 24 != 0;
                // LDADD, SWP and the like (00) and LDRAA (x1) load, whatever
                // the bits that tell a load from a store say
                let other = !unsigned && w & 1 << 21 != 0 && w >> 10 & 3 != 2;
                let base = !unsigned && w & 0x400 != 0 && (!other || w & 0x800 != 0);
                let hint = w & 0xffc0_0000 == 0xf980_0000; // PRFM
                let value = !vector && !hint && (other || w >> 22 & 3 != 0);
                (if value { rd } else { 0 }) | if base { rn } else { 0 }
            }
            _ => 0,
        },
        _ => 0,
    };
    pages & !written
}

/// `w` moves a float, or its integer value, to a general register.
fn to_general(w: u32) -> bool {
    let what = w >> 16 & 7;
    w & 0x5f20_fc00 == 0x1e20_0000 && !matches!(what, 2 | 3 | 7)
        || w & 0x5f20_0000 == 0x1e00_0000 && what < 2 // a fixed point's
}

impl Function {
    /// How `other`, its match, differs.
    fn change(&self, other: &Function) -> Option<Change> {
        // a callee with no symbol on a side says nothing; `b .` is what a
        // masked `B` out of the function is, but calls nothing
        let calls = self.calls.len() == other.calls.len()
            && (self.calls.iter().zip(&other.calls))
                .all(|(a, b)| a.is_none() || b.is_none() || a == b);
        if self.words == other.words {
            return (!calls).then_some(Change::Calls);
        }
        if !calls || self.words.len() != other.words.len() {
            return Some(Change::Code);
        }
        let mut numbers = Vec::new();
        for (&a, &b) in self.words.iter().zip(&other.words).filter(|(a, b)| a != b) {
            const IMM16: u32 = 0xffff << 5;
            // MOVN, MOVZ, MOVK
            if a & 0x1f80_0000 != 0x1280_0000 || a & !IMM16 != b & !IMM16 {
                return Some(Change::Code);
            }
            let pair = (number(a), number(b));
            if !numbers.contains(&pair) {
                numbers.push(pair);
            }
        }
        Some(Change::Numbers(numbers))
    }

    /// How alike two functions are: the share of their instructions both
    /// have, whatever the order and where their branches go.
    #[must_use]
    pub fn similarity(&self, other: &Function) -> f64 {
        let all = self.words.len() + other.words.len();
        if all == 0 {
            return 1.0;
        }
        let kind = |w: u32| branch(w, 0).map_or(w, |(_, mask)| w & !mask);
        let mut count: HashMap<u32, i32> = HashMap::new();
        for &w in &self.words {
            *count.entry(kind(w)).or_default() += 1;
        }
        let mut both = 0;
        for &w in &other.words {
            if let Some(n) = count.get_mut(&kind(w)).filter(|n| **n > 0) {
                *n -= 1;
                both += 2;
            }
        }
        f64::from(both) / all as f64
    }

    /// Its size in bytes, without what aligns the next.
    #[must_use]
    pub fn size(&self) -> usize {
        self.words.len() * 4
    }
}

/// The number a `MOV` moves: a part of one above bit 15 as `0x12<<16`.
fn number(w: u32) -> String {
    let n = w >> 5 & 0xffff;
    match w >> 21 & 3 {
        0 if w & 0x6000_0000 == 0 => format!("-{}", n + 1), // MOVN
        0 => n.to_string(),
        part => format!("{n:#x}<<{}", part * 16),
    }
}

/// Pairs an image's functions in two builds: by symbol and code, by symbol,
/// by code, then by place, one between two functions paired already.
#[must_use]
pub fn compare(a: Vec<Function>, b: Vec<Function>) -> Compared {
    let mut to = vec![None; a.len()];
    let mut taken = vec![false; b.len()];
    alike(&a, &b, &mut to, &mut taken, false, |f| {
        f.key.as_ref().map(|k| (k, &f.words))
    });
    // the compiler numbers a function's cold parts, in order
    alike(&a, &b, &mut to, &mut taken, false, |f| {
        f.name.as_ref().filter(|n| n.contains(".cold."))
    });
    alike(&a, &b, &mut to, &mut taken, false, |f| f.key.as_ref());
    alike(&a, &b, &mut to, &mut taken, false, |f| {
        Some((&f.words, &f.calls))
    });
    placed(&a, &b, &mut to, &mut taken);
    // copies of the same code, more of them on one side
    alike(&a, &b, &mut to, &mut taken, true, |f| Some(&f.words));
    let mut out = Compared::default();
    let mut there: Vec<Option<Function>> = b.into_iter().map(Some).collect();
    for (f, j) in a.into_iter().zip(to) {
        match j.and_then(|j: usize| there[j].take()) {
            None => out.only_a.push(f),
            Some(g) => match f.change(&g) {
                None => out.same += 1,
                Some(c) => out.changed.push((f, g, c)),
            },
        }
    }
    out.only_b = there.into_iter().flatten().collect();
    out
}

/// Pairs, in order, the functions left that have the same `key`, as many
/// on both sides (`any`: however many).
fn alike<'a, K: Eq + Hash>(
    a: &'a [Function],
    b: &'a [Function],
    to: &mut [Option<usize>],
    taken: &mut [bool],
    any: bool,
    key: impl Fn(&'a Function) -> Option<K>,
) {
    let mut left: HashMap<K, (Vec<usize>, Vec<usize>)> = HashMap::new();
    for (i, f) in a.iter().enumerate().filter(|(i, _)| to[*i].is_none()) {
        if let Some(k) = key(f) {
            left.entry(k).or_default().0.push(i);
        }
    }
    for (j, f) in b.iter().enumerate().filter(|(j, _)| !taken[*j]) {
        if let Some(here) = key(f).and_then(|k| left.get_mut(&k)) {
            here.1.push(j);
        }
    }
    for (here, there) in left.into_values() {
        if any || here.len() == there.len() {
            for (i, j) in here.into_iter().zip(there) {
                to[i] = Some(j);
                taken[j] = true;
            }
        }
    }
}

/// Pairs the functions left between two neighbours whose matches are
/// neighbours too, as many on both sides and half alike or more.
fn placed(a: &[Function], b: &[Function], to: &mut [Option<usize>], taken: &mut [bool]) {
    let mut i = 0;
    while i < a.len() {
        if to[i].is_some() {
            i += 1;
            continue;
        }
        let end = (i..a.len()).find(|&k| to[k].is_some()).unwrap_or(a.len());
        let from = if i == 0 {
            0
        } else {
            to[i - 1].map_or(0, |j| j + 1)
        };
        let until = if end == a.len() {
            b.len()
        } else {
            to[end].unwrap_or(0)
        };
        if until.checked_sub(from) == Some(end - i) && !taken[from..until].contains(&true) {
            for (i, j) in (i..end).zip(from..until) {
                if a[i].similarity(&b[j]) >= 0.5 {
                    to[i] = Some(j);
                    taken[j] = true;
                }
            }
        }
        i = end;
    }
}

/// The images of two caches: those both have, and each one's own.
#[must_use]
pub fn images<'a>(a: &'a Cache, b: &'a Cache) -> (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>) {
    let (x, y): (HashSet<&str>, HashSet<&str>) = (a.images().collect(), b.images().collect());
    (
        a.images().filter(|n| y.contains(n)).collect(),
        a.images().filter(|n| !y.contains(n)).collect(),
        b.images().filter(|n| !x.contains(n)).collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &[u8] = include_bytes!("../tests/fixtures/kc_old");
    const NEW: &[u8] = include_bytes!("../tests/fixtures/kc_new");

    fn one(d: &[u8]) -> Vec<Function> {
        Cache::parse(d.to_vec()).unwrap().functions("com.test.one")
    }

    #[test]
    fn two_builds_of_an_image() {
        let c = compare(one(OLD), one(NEW));
        let mut changed: Vec<(String, &Change)> = c
            .changed
            .iter()
            .map(|(f, _, how)| (f.name.clone().unwrap(), how))
            .collect();
        changed.sort_by(|x, y| x.0.cmp(&y.0));
        let numbers = |a: &str, b: &str| Change::Numbers(vec![(a.into(), b.into())]);
        assert_eq!(
            changed,
            [
                ("__ZN3Foo3barEi".to_string(), &Change::Code),
                ("_callee".into(), &Change::Calls),
                ("_f.cold.2".into(), &numbers("22", "24")),
                ("_field".into(), &Change::Code),
                ("_line".into(), &numbers("100", "103")),
            ]
        );
        let names =
            |v: &[Function]| -> Vec<String> { v.iter().filter_map(|f| f.name.clone()).collect() };
        assert_eq!(names(&c.only_a), ["_gone"]);
        assert_eq!(names(&c.only_b), ["__ZN3Foo5addedEv"]);
        // a page read in another block, a jump table's cases, a link's
        // number, no symbol, a cold part
        assert_eq!(c.same, 5);
    }

    #[test]
    fn a_page_is_followed_through_the_code() {
        // ADRP X20; CBZ X0, +3; LDR X1, [X20,#8]; RET; LDR X2, [X20,#8]
        let code = [
            0x9000_0014,
            0xb400_0060,
            0xf940_0681,
            0xd65f_03c0,
            0xf940_0682,
        ];
        assert_eq!(pages(&code).map_mask(20), [false, true, true, true, true]);
        // a loop's page comes round: B back to a read before the ADRP
        let code = [0xf940_0681, 0x9000_0014, 0x17ff_fffe];
        assert_eq!(pages(&code).map_mask(20), [true, true, true]);
        // CBZ X0, +3; ADRP X20; BL panic; then a block of the CBZ's alone
        let code = [0xb400_0060, 0x9000_0014, 0x9400_0100, 0xf940_0681];
        assert_eq!(pages(&code).map_mask(20), [false, false, true, false]);
        // written since: X20 is an object's address, its offset stays
        let code = [0x9000_0014, 0xf940_0294, 0xf940_0681];
        assert_eq!(pages(&code).map_mask(20), [false, true, false]);
        let (words, _) = masked(code.to_vec(), 0);
        assert_eq!(words, [0x9000_0014, 0xf940_0294, 0xf940_0681]);
        // a call keeps X19 to X29 alone
        assert_eq!(after(0x9400_0010, u32::MAX >> 1), 0x3ff8_0000);
    }

    #[test]
    fn a_loop_on_itself_is_no_call() {
        // MOV W0, #1, then `b .` or `b +0x100`
        let f = |branch: u32, callee: Option<&str>| {
            let (words, out) = masked(vec![0x5280_0020, branch], 0);
            Function {
                words,
                calls: out.iter().map(|_| callee.map(str::to_string)).collect(),
                ..Function::default()
            }
        };
        let (hang, jump) = (f(0x1400_0000, None), f(0x1400_0040, Some("_reboot")));
        assert_eq!(hang.words, jump.words);
        for (a, b) in [(&hang, &jump), (&jump, &hang)] {
            let c = compare(vec![a.clone()], vec![b.clone()]);
            assert_eq!((c.same, &c.changed[0].2), (0, &Change::Calls));
        }
        assert_eq!(hang.change(&f(0x1400_0040, None)), Some(Change::Calls));
        assert_eq!(jump.change(&f(0x1400_0080, Some("_reboot"))), None);
    }

    trait Mask {
        fn map_mask(&self, register: u32) -> Vec<bool>;
    }
    impl Mask for Vec<u32> {
        fn map_mask(&self, register: u32) -> Vec<bool> {
            self.iter().map(|m| m & 1 << register != 0).collect()
        }
    }

    /// The registers of X0 to X30 each instruction writes.
    #[test]
    fn what_an_instruction_writes() {
        let all = u32::MAX >> 1;
        for (word, registers) in [
            (0xf940_0841, &[1u32][..]), // LDR X1, [X2,#16]
            (0xf900_0841, &[]),         // STR X1, [X2,#16]
            (0xf841_0c41, &[1, 2]),     // LDR X1, [X2,#16]!
            (0xf801_0441, &[2]),        // STR X1, [X2],#16
            (0xfd40_0841, &[]),         // LDR D1, [X2,#16]
            (0xf980_2111, &[]),         // PRFM
            (0xa941_0c41, &[1, 3]),     // LDP X1, X3, [X2,#16]
            (0xa8c1_0c41, &[1, 2, 3]),  // LDP X1, X3, [X2],#16
            (0xa901_0c41, &[]),         // STP X1, X3, [X2,#16]
            (0xf829_0108, &[8]),        // LDADD X9, X8, [X8]
            (0xf820_0441, &[1]),        // LDRAA X1, [X2]
            (0x88a2_fd5f, &[2, 3]),     // CASL W2, WZR, [X10] (CASP's pair)
            (0x4cdf_a8f4, &[7]),        // LD1 {V20,V21}, [X7],#32
            (0x9100_4041, &[1]),        // ADD X1, X2, #16
            (0xeb11_021f, &[]),         // CMP X16, X17
            (0xfa41_1044, &[]),         // CCMP X2, X1, #4, NE
            (0x1e58_c109, &[9]),        // FCVTZS W9, D8, #16
            (0x9e66_0041, &[1]),        // FMOV X1, D2
            (0x1e62_0041, &[]),         // SCVTF D1, W2
            (0xd53b_d041, &[1]),        // MRS X1, TPIDR_EL0
            (0xd65f_03c0, &[]),         // RET
        ] {
            let written = registers.iter().fold(0, |m, r| m | 1 << r);
            assert_eq!(all & !after(word, all), written, "{word:#x}");
        }
        // MOV X1, X2 copies a page's address, or what isn't one
        assert_eq!(after(0xaa02_03e1, 1 << 2), 0b110);
        assert_eq!(after(0xaa02_03e1, 1 << 1), 0);
    }

    #[test]
    fn a_broken_file_is_read_without_a_panic() {
        for at in (0..0x400).chain(0x8000..0x8400).chain(0xb000..0xb200) {
            for value in [0, 0x7f, 0xff] {
                let mut d = OLD.to_vec();
                d[at] = value;
                if let Ok(c) = Cache::parse(d) {
                    let names: Vec<String> = c.images().map(str::to_string).collect();
                    for n in names {
                        let f = c.functions(&n);
                        assert_eq!(compare(f.clone(), f).only_a, []);
                    }
                }
            }
        }
        assert!(Cache::parse(OLD[..0x100].to_vec()).is_err());
        assert!(Cache::parse(b"\x7fELF".to_vec()).is_err());
    }
}

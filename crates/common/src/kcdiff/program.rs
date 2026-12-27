//! An image's fingerprint, read from the file: what `matching` matches its
//! functions by.

use rustc_hash::FxHashSet as HashSet;

use super::cache::{Cache, Section, Segment, layout};
use super::code::{branch, in_page, masked, page_of, pages};
use crate::macho::{u64_le, until_nul};
use crate::matching::fingerprint::{Datum, Function, Insn, Program, Slot, Vtable};

/// The types of a section of C strings, and of pointers a loader fills.
const CSTRINGS: u32 = 2;
const POINTERS: u32 = 6;

/// A vtable's most slots, and how much of a text tells it from others.
const SLOTS: usize = 1 << 12;
const TEXT: usize = 1 << 12;

impl Cache {
    /// The image `name` as the matcher takes it, its functions as
    /// `functions` gives them.
    #[must_use]
    pub fn program(&self, name: &str) -> Program {
        let Some(&at) = self.images.get(name) else {
            return Program::default();
        };
        let (sections, segments) = layout(&self.data, at);
        let ranges = self.ranges(at, &sections, &segments);
        let starts: HashSet<u64> = ranges.iter().map(|r| r.0).collect();
        let mut p = Program {
            name: name.to_string(),
            ..Program::default()
        };
        for (a, words) in ranges {
            let refs = self.refs(&words, a, &sections, &segments);
            for (_, to) in &refs {
                if !starts.contains(to) && !p.data.contains_key(to) {
                    p.data.insert(*to, self.datum(*to, &sections));
                }
            }
            let (words, _) = masked(words, a);
            let symbol = self.names.get(&a).cloned();
            p.functions.push(Function {
                at: a,
                name: symbol.clone().unwrap_or_default(),
                symbols: symbol.into_iter().collect(),
                hash: words.iter().fold(0, |h, w| mix(h, *w)),
                loose: words.iter().fold(0, |h, w| mix(h, unnumbered(*w))),
                code: (words.iter().enumerate())
                    .map(|(i, &w)| {
                        let exact = branch(w, 0).map_or(w, |(_, mask)| w & !mask);
                        Insn {
                            at: a + 4 * i as u64,
                            exact,
                            shape: shape(unnumbered(exact)),
                        }
                    })
                    .collect(),
                refs,
                ..Function::default()
            });
        }
        for s in sections.iter().filter(|s| !s.code) {
            for i in 0..s.size / 8 {
                let v = u64_le(&self.data, s.offset + 8 * i);
                let to = self.pointee(v);
                if v != 0 && starts.contains(&to) {
                    p.pointers.push((s.address + 8 * i as u64, to));
                }
            }
        }
        p.pointers.sort_unstable();
        p.vtables = self.vtables(&sections, &starts);
        p
    }

    /// What a chained pointer points to: its low 30 bits count from the
    /// file's base.
    fn pointee(&self, v: u64) -> u64 {
        self.base.wrapping_add(v & 0x3fff_ffff)
    }

    /// What the code refers to outside itself, by instruction: the callee
    /// behind a stub, the address an `ADRP` and what follows it make.
    fn refs(
        &self,
        words: &[u32],
        at: u64,
        sections: &[Section],
        segments: &[Segment],
    ) -> Vec<(u32, u64)> {
        let n = words.len() as i64;
        let on = pages(words);
        let mut page = [0u64; 32];
        let mut out = Vec::new();
        for (i, &w) in words.iter().enumerate() {
            let pc = at + 4 * i as u64;
            let (rd, rn, rm) = (w & 31, w >> 5 & 31, w >> 16 & 31);
            let to = if let Some((to, _)) = branch(w, i) {
                if (0..n).contains(&to) {
                    continue;
                }
                let to = at.wrapping_add_signed(to * 4);
                self.through(to, sections, segments).unwrap_or(to)
            } else if w & 0x9f00_0000 == 0x9000_0000 {
                page[rd as usize] = page_of(w, pc);
                continue;
            } else if w & 0x9f00_0000 == 0x1000_0000 {
                let by = i64::from((w >> 5 & 0x7_ffff) << 2 | w >> 29 & 3) << 43 >> 43;
                pc.wrapping_add_signed(by)
            } else if w & 0xffe0_ffe0 == 0xaa00_03e0 {
                page[rd as usize] = page[rm as usize];
                continue;
            } else if in_page(w) && on[i] & 1 << rn != 0 {
                let scale = if w & 0x3b00_0000 == 0x3900_0000 {
                    // Q registers: size 0, and the high bit of opc
                    w >> 30 | if w & 0x0480_0000 == 0x0480_0000 { 4 } else { 0 }
                } else {
                    0
                };
                page[rn as usize] + (u64::from(w >> 10 & 0xfff) << scale)
            } else {
                continue;
            };
            out.push((i as u32, to));
        }
        out
    }

    fn datum(&self, at: u64, sections: &[Section]) -> Datum {
        let mut symbols: Vec<String> = self.names.get(&at).cloned().into_iter().collect();
        let mut text = None;
        if let Some(s) = sections
            .iter()
            .find(|s| (s.address..s.address + s.size as u64).contains(&at))
        {
            let from = s.offset + (at - s.address) as usize;
            if s.kind == CSTRINGS {
                let to = (s.offset + s.size).min(from + TEXT);
                let b = self.data.get(from..to).unwrap_or(&[]);
                let b = until_nul(b);
                if b.len() >= 4 {
                    text = Some(b.iter().fold(0, |h, c| mix(h, u32::from(*c))) as u32);
                }
            } else if s.kind == POINTERS && symbols.is_empty() {
                let to = self.pointee(u64_le(&self.data, from));
                symbols.extend(self.names.get(&to).cloned());
            }
        }
        Datum { symbols, text }
    }

    /// The vtables the image has symbols for: their slots start behind two
    /// cells (what `this` is off by, the type's information).
    fn vtables(&self, sections: &[Section], starts: &HashSet<u64>) -> Vec<Vtable> {
        let mut out = Vec::new();
        for s in sections.iter().filter(|s| !s.code) {
            let named = |i: usize| -> Option<&str> {
                let name = self.names.get(&(s.address + 8 * i as u64))?;
                name.strip_prefix("__ZTV")
            };
            for i in 0..s.size / 8 {
                let Some(class) = named(i) else { continue };
                let slot = |k: usize| -> Option<Slot> {
                    let v = u64_le(&self.data, s.offset + 8 * (i + k));
                    let to = self.pointee(v);
                    let signed = v >> 63 != 0;
                    (v != 0).then(|| {
                        (
                            starts.contains(&to).then_some(to),
                            signed.then_some((v >> 32) as u16),
                        )
                    })
                };
                let most = (s.size / 8 - i).min(SLOTS);
                out.push(Vtable {
                    class: class.to_string(),
                    slots: (2..most)
                        .take_while(|k| named(i + k).is_none())
                        .map_while(slot)
                        .collect(),
                });
            }
        }
        out
    }
}

fn mix(h: u64, v: u32) -> u64 {
    let h = (h ^ u64::from(v)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^ h >> 29
}

/// `w` without the number it moves. A discriminator (`MOVK X17, #…,
/// LSL#48`) names a method: no mere number.
fn unnumbered(w: u32) -> u32 {
    if w & 0x1f80_0000 == 0x1280_0000 && w & 0x7fe0_0000 != 0x72e0_0000 {
        w & !(0xffff << 5)
    } else {
        w
    }
}

/// The instruction without its registers and numbers: what it does, and to
/// what kinds of operand.
fn shape(w: u32) -> u16 {
    let zero = |r: u32| u32::from(w >> r & 31 == 31); // MOV, CMP and the like are others' with XZR
    let keep = match w >> 25 & 15 {
        8 | 9 => match w >> 23 & 7 {
            0 | 1 => 0x9f00_0000,
            _ => 0xff80_0000,
        },
        10 | 11 => match w >> 29 & 3 {
            0 => 0xfc00_0000,
            1 => 0xff00_0000,
            _ if w & 0xff00_0000 == 0xd500_0000 => 0xffff_f000,
            _ if w & 0xfe00_0000 == 0xd600_0000 => 0xffff_fc00,
            _ if w & 0xff00_0000 == 0x5400_0000 => 0xff00_001f,
            _ => 0xffe0_001f,
        },
        4 | 6 | 12 | 14 => match w >> 28 & 3 {
            1 => 0xff00_0000,
            2 => 0xffc0_0000,
            3 if w >> 24 & 1 == 1 => 0xffc0_0000,
            3 if w >> 21 & 1 == 1 => 0xffe0_fc00,
            3 => 0xffe0_0c00,
            _ => 0xffe0_fc00,
        },
        5 | 13 => match w >> 21 & 15 {
            6 if w >> 28 & 1 == 1 && w >> 30 & 1 == 0 => 0xffe0_fc00,
            6 if w >> 28 & 1 == 1 => 0xffff_fc00,
            _ if w >> 24 & 31 == 0x1b => 0xffe0_8000,
            4 if w >> 28 & 1 == 1 => 0xffe0_0c00,
            _ => 0xffe0_0000,
        },
        _ => 0xffe0_fc00,
    };
    let h = mix(u64::from(zero(0) << 1 | zero(5)), w & keep);
    (h >> 40) as u16
}

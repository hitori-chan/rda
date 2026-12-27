//! A program's fingerprint, as a tool's `fingerprints` gives it: every
//! function's code with what a link places masked, what the code refers
//! to, and the tables of functions the data holds.
//!
//! The JSON (`Program::read`): addresses are offsets from `base`, numbers
//! alone and hex in a list that is one string.
//!
//! ```json
//! {"program": "k", "sha256": "ab…", "base": "0xfffffe0007000000", "prefix": "",
//!  "functions": [
//!    {"at": 16, "name": "f", "symbols": ["_f"], "given": true, "image": "com.apple.x",
//!     "chunks": "10:2 30:1", "size": 4, "code": "…", "hash": "ff", "loose": "f0", "refs": "0:40 2:100"},
//!    {"at": 64, "name": "g", "import": "_g"}],
//!  "data": [[256, ["_d"], 7], [264]],
//!  "pointers": "200:10 208:40",
//!  "vtables": [{"class": "C", "slots": "10/5a17 - 40"}],
//!  "imports": [["_Znwm", "operator.new", 4096], ["g"]], "elsewhere": ["_h"]}
//! ```
//!
//! - `chunks`: the runs of instructions that lie together, `start:count`,
//!   the entry's first. `size`: an instruction's bytes, or `sizes`, a digit
//!   each (base 36), when they differ.
//! - `code`: base64 of six bytes an instruction, the hash of it with
//!   addresses masked (4) and of its mnemonic and its operands' kinds (2).
//! - `hash`, `loose`: all the code, and without the numbers it moves.
//! - `refs`: `instruction:address`, outside the function's own code.
//! - `data`: what the code refers to that is no function here: its symbols,
//!   and a hash of the text there.
//! - `pointers`: `cell:function`; `vtables`' slots: `function/discriminator`.
//! - `imports`: a symbol, then what is known of it: its name, its offset,
//!   its image; `elsewhere`: what images left out of this import.

use rustc_hash::FxHashMap as HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

/// An instruction: its address, its hash with addresses masked, and that
/// of its mnemonic and its operands' kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub at: u64,
    pub exact: u32,
    pub shape: u16,
}

#[derive(Debug, Clone, Default)]
pub struct Function {
    pub at: u64,
    pub name: String,
    /// The file's symbols, mangled, and a name someone gave it.
    pub symbols: Vec<String>,
    /// Its name is one someone gave it.
    pub given: bool,
    /// An import's symbol: the function is its stub.
    pub import: Option<String>,
    /// The image that holds it, in a file of many (a kext, a library).
    pub image: Option<String>,
    /// All the code: equal for the same code.
    pub hash: u64,
    /// The same, but for the numbers it moves into registers or
    /// memory.
    pub loose: u64,
    pub code: Vec<Insn>,
    /// What an instruction (its index) refers to outside the function.
    pub refs: Vec<(u32, u64)>,
}

/// What the code refers to that is no function: its symbols, and the hash
/// of the text there.
#[derive(Debug, Clone, Default)]
pub struct Datum {
    pub symbols: Vec<String>,
    pub text: Option<u32>,
}

/// A vtable's slot: the function here it holds, and the discriminator that
/// signs it (arm64e).
pub type Slot = (Option<u64>, Option<u16>);

#[derive(Debug, Clone, Default)]
pub struct Vtable {
    pub class: String,
    pub slots: Vec<Slot>,
}

#[derive(Debug, Clone, Default)]
pub struct Program {
    pub name: String,
    pub sha256: String,
    /// What an address prints before its digits (`ram:`), if anything.
    pub prefix: String,
    /// By address.
    pub functions: Vec<Function>,
    pub data: HashMap<u64, Datum>,
    /// The function pointers in the data, by address: (cell, function).
    pub pointers: Vec<(u64, u64)>,
    pub vtables: Vec<Vtable>,
    /// What it imports, functions and data, by symbol.
    pub imports: Vec<Import>,
    /// The symbols imported by images left out of this: no import is the
    /// other program's alone for that.
    pub elsewhere: Vec<String>,
}

/// Something another file has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    pub symbol: String,
    pub name: String,
    /// Where this program has a place for it.
    pub at: Option<u64>,
    /// The image that imports it, in a file of many.
    pub image: Option<String>,
}

impl Program {
    /// A tool's reply; None: not one.
    #[must_use]
    pub fn read(v: &Json) -> Option<Self> {
        let text = |v: &Json, k: &str| v[k].as_str().unwrap_or_default().to_string();
        let base = hex(v["base"].as_str()?.trim_start_matches("0x"))?;
        let function = |f: &Json| -> Option<Function> {
            let code = match f["code"].as_str() {
                Some(c) => instructions(
                    base,
                    f["chunks"].as_str()?,
                    f["size"].as_u64(),
                    f["sizes"].as_str().unwrap_or_default(),
                    &base64(c)?,
                )?,
                None => Vec::new(),
            };
            Some(Function {
                at: base.wrapping_add(offset(&f["at"])?),
                name: text(f, "name"),
                symbols: strings(&f["symbols"]),
                given: f["given"] == true,
                import: f["import"].as_str().map(str::to_string),
                image: f["image"].as_str().map(str::to_string),
                hash: hex(f["hash"].as_str().unwrap_or("0"))?,
                loose: hex(f["loose"].as_str().unwrap_or("0"))?,
                code,
                refs: pairs(f["refs"].as_str().unwrap_or_default())
                    .map(|(i, at)| Some((u32::try_from(i).ok()?, base.wrapping_add(at))))
                    .collect::<Option<_>>()?,
            })
        };
        let datum = |d: &Json| -> Option<(u64, Datum)> {
            let datum = Datum {
                symbols: strings(&d[1]),
                text: d[2].as_u64().and_then(|t| u32::try_from(t).ok()),
            };
            Some((base.wrapping_add(offset(&d[0])?), datum))
        };
        let vtable = |t: &Json| -> Option<Vtable> {
            let slot = |s: &str| -> Slot {
                let (f, disc) = s.split_once('/').unwrap_or((s, ""));
                (
                    hex(f).map(|f| base.wrapping_add(f)),
                    u16::from_str_radix(disc, 16).ok(),
                )
            };
            Some(Vtable {
                class: text(t, "class"),
                slots: t["slots"].as_str()?.split(' ').map(slot).collect(),
            })
        };
        let import = |i: &Json| -> Option<Import> {
            let symbol = i[0].as_str()?;
            Some(Import {
                symbol: symbol.into(),
                name: i[1].as_str().unwrap_or(symbol).into(),
                at: offset(&i[2]).map(|at| base.wrapping_add(at)),
                image: i[3].as_str().map(str::to_string),
            })
        };
        let mut functions: Vec<Function> = v["functions"]
            .as_array()?
            .iter()
            .map(function)
            .collect::<Option<_>>()?;
        functions.sort_by_key(|f| f.at);
        Some(Self {
            name: text(v, "program"),
            sha256: text(v, "sha256"),
            prefix: text(v, "prefix"),
            functions,
            data: v["data"]
                .as_array()?
                .iter()
                .map(datum)
                .collect::<Option<_>>()?,
            pointers: pairs(v["pointers"].as_str()?)
                .map(|(cell, f)| (base.wrapping_add(cell), base.wrapping_add(f)))
                .collect(),
            vtables: v["vtables"]
                .as_array()?
                .iter()
                .map(vtable)
                .collect::<Option<_>>()?,
            imports: v["imports"]
                .as_array()?
                .iter()
                .map(import)
                .collect::<Option<_>>()?,
            elsewhere: strings(&v["elsewhere"]),
        })
    }
}

/// An offset from the base: an address below it (or no address of the
/// program's, which code can refer to) has a negative one.
fn offset(v: &Json) -> Option<u64> {
    v.as_i64().map(i64::cast_unsigned).or_else(|| v.as_u64())
}

fn hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s, 16).ok()
}

fn strings(v: &Json) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(str::to_string))
        .collect()
}

/// `a:b a:b …`, in hex.
fn pairs(s: &str) -> impl Iterator<Item = (u64, u64)> {
    s.split(' ').filter_map(|p| {
        let (a, b) = p.split_once(':')?;
        Some((hex(a)?, hex(b)?))
    })
}

/// The instructions of `chunks` (`start:count`, hex and decimal), `size`
/// bytes each or as many as `sizes` has a digit for (base 36), with their
/// hashes: four bytes and two each.
fn instructions(
    base: u64,
    chunks: &str,
    size: Option<u64>,
    sizes: &str,
    hashes: &[u8],
) -> Option<Vec<Insn>> {
    let mut sizes = sizes
        .chars()
        .map(|c| c.to_digit(36).map_or(0, u64::from))
        .chain(std::iter::repeat(0));
    let mut hashes = hashes.as_chunks::<6>().0.iter();
    let mut out = Vec::with_capacity(hashes.len());
    for chunk in chunks.split(' ') {
        let (start, n) = chunk.split_once(':')?;
        let mut at = base.wrapping_add(hex(start)?);
        for _ in 0..n.parse::<usize>().ok()? {
            let [a, b, c, d, e, f] = *hashes.next()?;
            out.push(Insn {
                at,
                exact: u32::from_le_bytes([a, b, c, d]),
                shape: u16::from_le_bytes([e, f]),
            });
            at = at.wrapping_add(size.unwrap_or_else(|| sizes.next().unwrap_or(0)));
        }
    }
    Some(out)
}

fn base64(s: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for four in s.chunks(4) {
        let mut v = 0;
        for i in 0..4 {
            v = v << 6 | four.get(i).map_or(Some(0), |c| digit(*c))?;
        }
        out.extend_from_slice(&v.to_be_bytes()[1..four.len()]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_reply_is_read() {
        let v = json!({
            "program": "k", "sha256": "ab", "base": "0xfffffe0007000000", "prefix": "",
            "functions": [
                {"at": 0x40, "name": "g", "import": "_g"},
                // two chunks, instructions of 1, 2 and 10 bytes
                {"at": 0x10, "name": "f", "symbols": ["_f"], "given": true, "image": "i", "chunks": "10:2 30:1", "sizes": "12a",
                 "code": "AQAAAAIAAwAAAAQABQAAAAYA", "hash": "ff", "loose": "f0", "refs": "0:40 2:100"},
            ],
            "data": [[0x100, ["_d"], 7], [-0x108]],
            "pointers": "200:10 208:40",
            "vtables": [{"class": "C", "slots": "10/5a17 - 40"}],
            "imports": [["_Znwm", "operator.new"], ["g", "g", 0x80, "lib"]],
        });
        let p = Program::read(&v).unwrap();
        let base = 0xffff_fe00_0700_0000;
        let f = &p.functions[0];
        assert_eq!((f.at, f.hash, f.loose), (base + 0x10, 0xff, 0xf0));
        assert!(f.given && !p.functions[1].given);
        assert_eq!(f.image.as_deref(), Some("i"));
        let insns: Vec<_> = f
            .code
            .iter()
            .map(|i| (i.at - base, i.exact, i.shape))
            .collect();
        assert_eq!(insns, [(0x10, 1, 2), (0x11, 3, 4), (0x30, 5, 6)]);
        assert_eq!(f.refs, [(0, base + 0x40), (2, base + 0x100)]);
        assert_eq!(p.functions[1].import.as_deref(), Some("_g"));
        assert_eq!(p.data[&(base + 0x100)].text, Some(7));
        assert!(p.data.contains_key(&(base - 0x108)));
        assert_eq!(p.pointers[1], (base + 0x208, base + 0x40));
        assert_eq!(
            p.vtables[0].slots,
            [
                (Some(base + 0x10), Some(0x5a17)),
                (None, None),
                (Some(base + 0x40), None)
            ]
        );
        let import = |symbol: &str, name: &str, at: Option<u64>, image: Option<&str>| Import {
            symbol: symbol.into(),
            name: name.into(),
            at,
            image: image.map(str::to_string),
        };
        assert_eq!(
            p.imports,
            [
                import("_Znwm", "operator.new", None, None),
                import("g", "g", Some(base + 0x80), Some("lib"))
            ]
        );
        assert!(Program::read(&json!({"base": "0x0"})).is_none());
    }

    #[test]
    fn base64_of_any_length() {
        for (s, b) in [
            ("", &b""[..]),
            ("Zg==", b"f"),
            ("Zm8=", b"fo"),
            ("Zm9v", b"foo"),
            ("+/8=", b"\xfb\xff"),
        ] {
            assert_eq!(base64(s).as_deref(), Some(b), "{s}");
        }
        assert!(base64("a b").is_none());
    }
}

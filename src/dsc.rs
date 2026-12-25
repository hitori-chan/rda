//! Dyld shared caches: an Apple OS's system libraries and frameworks
//! (images) in one cache, a top-level file (`dyld_shared_cache_arm64e`)
//! and its subcaches beside it (`.01`, `.25.dylddata`, `.symbols`). rda
//! reads the top-level file's header itself (no IDA needed) for the images
//! it holds, by install path.
//!
//! One subcache holds what every image shares and none needs whole: the
//! Objective-C tables with each selector's string (libobjc's `__OBJC_RO`)
//! and a `__LINKEDIT`, 180 MB. IDA loads both, at four bytes more a byte.
//! So the store has a stand-in for it ([`stand_in`]), and `dsc.py` reads
//! what an image refers to from the file itself.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

const MAGIC: &[u8] = b"dyld_v1 ";

/// The header's fields rda reads: the mappings' offset (its size, in
/// effect: newer fields follow older ones), the images' offset and count
/// (the old pair is 0 in a cache that has the new one).
const MAPPING_OFFSET: usize = 0x10;
const IMAGES_OLD: usize = 0x18;
const IMAGES: usize = 0x1c0;
const IMAGE_INFO: usize = 32;
/// The mappings with their slide info (offset, count), and the Objective-C
/// optimizations' table (its offset from the cache's address, its size).
const SLID: usize = 0x138;
const OBJC: usize = 0x1d0;
/// A subcache's header at most, and an image's.
const HEAD: u64 = 0x1_0000;
/// The shared data worth a stand-in.
const LARGE: u64 = 16 << 20;
/// What a stand-in's name has after it: a link to the file it stands for.
pub const WHOLE: &str = ".whole";

#[derive(Debug, Clone)]
pub struct DyldCache {
    /// The loader IDA opens the cache with (`-T`): its header alone, images
    /// on demand.
    pub loader: String,
    /// The images' install paths, in the cache's order.
    pub images: Vec<String>,
}

/// The loader IDA opens `path` with when it is a dyld shared cache's
/// top-level file (its first bytes only: cheap), else None.
#[must_use]
pub fn loader(path: &Path) -> Option<String> {
    let mut head = [0u8; 16];
    let mut f = std::fs::File::open(path).ok()?;
    std::io::Read::read_exact(&mut f, &mut head).ok()?;
    loader_name(&head)
}

fn loader_name(head: &[u8]) -> Option<String> {
    let rest = head.strip_prefix(MAGIC)?;
    let arch: String = String::from_utf8_lossy(rest)
        .trim_start_matches(' ')
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!arch.is_empty()).then(|| format!("Apple DYLD shared cache for {arch}"))
}

/// The dyld shared cache `path` is, or None when it isn't one.
pub fn read(path: &Path) -> Result<Option<DyldCache>> {
    if loader(path).is_none() {
        return Ok(None);
    }
    let data = std::fs::read(path).map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    parse(&data).map(Some)
}

fn u32_le(b: &[u8], at: usize) -> Option<usize> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

fn u64_le(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap_or_default()))
}

/// A part of a cache file mapped at an address.
#[derive(Debug, Clone, Copy)]
struct Mapping {
    address: u64,
    size: u64,
    offset: u64,
    read_only: bool,
}

impl Mapping {
    fn holds(&self, ea: u64) -> bool {
        (self.address..self.address.saturating_add(self.size)).contains(&ea)
    }
}

fn mappings(head: &[u8]) -> Vec<Mapping> {
    let (Some(off), Some(n)) = (
        u32_le(head, MAPPING_OFFSET),
        u32_le(head, MAPPING_OFFSET + 4),
    ) else {
        return Vec::new();
    };
    (0..n.min(64))
        .map_while(|i| {
            let at = off + i * 32;
            Some(Mapping {
                address: u64_le(head, at)?,
                size: u64_le(head, at + 8)?,
                offset: u64_le(head, at + 16)?,
                read_only: u32_le(head, at + 28)? == 1,
            })
        })
        .collect()
}

/// `n` bytes at most of `path` from `at`.
fn part(path: &Path, at: u64, n: u64) -> Option<Vec<u8>> {
    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(at)).ok()?;
    let mut out = Vec::new();
    f.take(n).read_to_end(&mut out).ok()?;
    Some(out)
}

/// The segment `name` of the Mach-O whose header `d` starts with: its
/// address and size.
fn segment(d: &[u8], name: &[u8]) -> Option<(u64, u64)> {
    let mut at = 32;
    for _ in 0..u32_le(d, 16)? {
        let (cmd, size) = (u32_le(d, at)?, u32_le(d, at + 4)?);
        let called = d.get(at + 8..at + 24)?;
        if cmd == 0x19
            && called
                .strip_prefix(name)
                .is_some_and(|r| r.iter().all(|&c| c == 0))
        {
            return Some((u64_le(d, at + 24)?, u64_le(d, at + 32)?));
        }
        at += size.max(8);
    }
    None
}

/// The subcache of `top` (a cache's top-level file, `subs` beside it) that
/// holds libobjc's `__OBJC_RO`, and what the store has in its place: its
/// header, with the one mapping that matters cut to the Objective-C
/// table just before the segment, and that table. None: a cache with no
/// such segment, or laid out another way (IDA then loads it all).
#[must_use]
pub fn stand_in(top: &Path, subs: &[PathBuf]) -> Option<(PathBuf, Vec<u8>)> {
    let head = std::fs::read(top).ok()?;
    if u32_le(&head, MAPPING_OFFSET)? < OBJC + 16 {
        return None; // an older header
    }
    let files: Vec<(&Path, Vec<u8>)> = std::iter::once(top)
        .chain(subs.iter().map(PathBuf::as_path))
        .filter_map(|p| Some((p, part(p, 0, HEAD)?)))
        .filter(|(_, h)| h.starts_with(MAGIC))
        .collect();
    let find = |ea: u64| {
        files.iter().find_map(|(p, h)| {
            let m = mappings(h).into_iter().find(|m| m.holds(ea))?;
            Some((*p, h, m))
        })
    };
    let base = mappings(&head).first()?.address;
    let table = base.checked_add(u64_le(&head, OBJC)?)?;
    let end = table.checked_add(u64_le(&head, OBJC + 8)?)?;
    let images = parse(&head).ok()?.images;
    let i = images
        .iter()
        .position(|i| i == "/usr/lib/libobjc.A.dylib")?;
    let objc = u64_le(&head, u32_le(&head, IMAGES)? + i * IMAGE_INFO)?;
    let (at, _, m) = find(objc)?;
    let macho = part(at, m.offset + (objc - m.address), HEAD)?;
    let (start, size) = segment(&macho, b"__OBJC_RO")?;
    let (file, head, m) = find(start)?;
    let keep = table & !0x3fff; // its page: other images' small segments are in it too
    let first = usize::try_from(m.offset).ok()?;
    if file == top
        || !m.read_only
        || size < LARGE
        || !m.holds(table)
        || !m.holds(start.checked_add(size)? - 1)
        || end > start
        || start - keep > 0x1_0000
        || first > head.len()
        || mappings(head) // another's bytes, past those kept
            .iter()
            .any(|o| o.address != m.address && o.offset + o.size > m.offset)
    {
        return None;
    }
    let mut out = head[..first].to_vec();
    for (at, step) in [(MAPPING_OFFSET, 32), (SLID, 56)] {
        let (off, n) = (u32_le(head, at)?, u32_le(head, at + 4)?);
        for q in (0..n.min(64)).map(|i| off + i * step) {
            if u64_le(head, q)? == m.address {
                if step == 56 && u64_le(head, q + 32)? != 0 {
                    return None; // pointers to slide: its bytes aren't what IDA would load
                }
                out.get_mut(q..q + 8)?.copy_from_slice(&keep.to_le_bytes());
                out.get_mut(q + 8..q + 16)?
                    .copy_from_slice(&(start - keep).to_le_bytes());
            }
        }
    }
    out.extend(part(file, m.offset + (keep - m.address), start - keep)?);
    Some((file.to_path_buf(), out))
}

/// Whether the header's database `idb` holds what the store's stand-in
/// leaves out (an earlier rda made it), and so would each copy of it: it is
/// larger than the whole file, where one without takes a tenth of that.
#[must_use]
pub fn before_stand_in(idb: &Path) -> bool {
    let size = |p: &Path| std::fs::metadata(p).ok().map(|m| m.len());
    let whole = idb.parent().and_then(|d| {
        std::fs::read_dir(d)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().ends_with(WHOLE))
    });
    matches!((size(idb), whole.and_then(|w| size(&w))), (Some(a), Some(b)) if a > b)
}

fn bad(msg: &str) -> Error {
    Error::Usage(format!("not a dyld shared cache rda can read: {msg}"))
}

fn parse(d: &[u8]) -> Result<DyldCache> {
    let loader = loader_name(d).ok_or_else(|| bad("no dyld_v1 magic"))?;
    let header = u32_le(d, MAPPING_OFFSET).ok_or_else(|| bad("a short header"))?;
    let (off, count) = if header >= IMAGES + 8 {
        (u32_le(d, IMAGES), u32_le(d, IMAGES + 4))
    } else {
        (u32_le(d, IMAGES_OLD), u32_le(d, IMAGES_OLD + 4))
    };
    let (Some(off), Some(count)) = (off, count) else {
        return Err(bad("a short header"));
    };
    let mut images = Vec::new();
    for i in 0..count {
        let at = off + i * IMAGE_INFO;
        let path = u32_le(d, at + 24)
            .and_then(|p| d.get(p..))
            .and_then(|s| s.iter().position(|&c| c == 0).map(|n| &s[..n]))
            .ok_or_else(|| bad("an image's path is past the file's end"))?;
        images.push(String::from_utf8_lossy(path).into_owned());
    }
    if images.is_empty() {
        return Err(bad(
            "no images in its header (a subcache, not the top-level file?)",
        ));
    }
    Ok(DyldCache { loader, images })
}

/// An install path's last part (`BiometricSupport`, `libobjc.A.dylib`).
#[must_use]
pub fn short(image: &str) -> &str {
    image.rsplit('/').next().unwrap_or(image)
}

impl DyldCache {
    /// The image `name` names: its install path, its last part
    /// (`BiometricSupport`, `libobjc.A.dylib`, `libobjc.A`), else the one
    /// image whose last part contains it.
    pub fn find(&self, name: &str) -> Result<&str> {
        if let Some(i) = self.images.iter().find(|i| *i == name) {
            return Ok(i);
        }
        let low = name.to_lowercase();
        let last = |i: &String| short(i).to_lowercase();
        let stem = |i: &String| {
            let l = last(i);
            l.strip_suffix(".dylib").map(str::to_string).unwrap_or(l)
        };
        let mut hits: Vec<&String> = self.images.iter().filter(|i| last(i) == low).collect();
        if hits.is_empty() {
            hits = self.images.iter().filter(|i| stem(i) == low).collect();
        }
        if hits.is_empty() {
            hits = self
                .images
                .iter()
                .filter(|i| last(i).contains(&low))
                .collect();
        }
        match hits.as_slice() {
            [i] => Ok(i),
            [] => Err(Error::Usage(format!(
                "the dyld shared cache has no image {name:?} ({} images: --image takes an install path or its last part, as BiometricSupport)",
                self.images.len()
            ))),
            many => Err(Error::Usage(format!(
                "{} images match {name:?}: {}",
                many.len(),
                many.iter()
                    .take(8)
                    .map(|i| i.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }
}

/// The subcaches beside the top-level file `path` (`.01`, `.25.dylddata`,
/// `.symbols`): IDA reads them from the top-level file's directory.
#[must_use]
pub fn subcaches(path: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Vec::new();
    };
    let prefix = format!("{}.", name.to_string_lossy());
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.strip_prefix(&prefix).is_some_and(|s| {
                (s == "symbols" || s.starts_with(|c: char| c.is_ascii_digit()))
                    && !s.ends_with(WHOLE)
            })
        })
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A top-level file's header, with `images` at the new fields' offset.
    fn cache(images: &[&str]) -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[..16].copy_from_slice(b"dyld_v1  arm64e\0");
        d[MAPPING_OFFSET..MAPPING_OFFSET + 4].copy_from_slice(&0x238u32.to_le_bytes());
        let off = 0x240usize;
        d[IMAGES..IMAGES + 4].copy_from_slice(&(off as u32).to_le_bytes());
        d[IMAGES + 4..IMAGES + 8].copy_from_slice(&(images.len() as u32).to_le_bytes());
        for (i, p) in images.iter().enumerate() {
            let at = off + i * IMAGE_INFO;
            let path = d.len() as u32;
            d[at + 24..at + 28].copy_from_slice(&path.to_le_bytes());
            d.extend_from_slice(p.as_bytes());
            d.push(0);
        }
        d
    }

    #[test]
    fn images_by_install_path_or_last_part() {
        let c = parse(&cache(&[
            "/usr/lib/libobjc.A.dylib",
            "/System/Library/PrivateFrameworks/BiometricKit.framework/Versions/A/BiometricKit",
            "/System/Library/PrivateFrameworks/BiometricSupport.framework/Versions/A/BiometricSupport",
        ]))
        .unwrap();
        assert_eq!(c.loader, "Apple DYLD shared cache for arm64e");
        assert_eq!(c.images.len(), 3);
        let support = c.images[2].as_str();
        assert_eq!(c.find("BiometricSupport").unwrap(), support);
        assert_eq!(c.find("biometricsupport").unwrap(), support);
        assert_eq!(c.find(support).unwrap(), support);
        assert_eq!(c.find("libobjc.A").unwrap(), c.images[0]);
        assert_eq!(c.find("libobjc.A.dylib").unwrap(), c.images[0]);
        // the exact last part before one containing it
        assert_eq!(c.find("BiometricKit").unwrap(), c.images[1]);
        let many = c.find("Biometric").unwrap_err().to_string();
        assert!(many.contains("2 images match"), "{many}");
        assert!(c.find("Foundation").is_err());
    }

    /// A cache of three files: libobjc in the first subcache, its
    /// `__OBJC_RO` of `size` bytes after 0x2000 of a `__LINKEDIT` in the
    /// second, the table between them.
    fn objc_cache(dir: &Path, size: u64) -> (PathBuf, Vec<PathBuf>) {
        const BASE: u64 = 0x1_8000_0000;
        let head = |maps: &[(u64, u64, u64, u32)]| {
            let mut d = vec![0u8; 0x4000];
            d[..16].copy_from_slice(b"dyld_v1  arm64e\0");
            let mut put = |at: usize, v: &[u8]| d[at..at + v.len()].copy_from_slice(v);
            let n = maps.len() as u32;
            for (field, off) in [(MAPPING_OFFSET, 0x238u32), (SLID, 0x300)] {
                put(field, &off.to_le_bytes());
                put(field + 4, &n.to_le_bytes());
            }
            for (i, (a, s, o, prot)) in maps.iter().enumerate() {
                for (at, prots) in [(0x238 + i * 32, 24), (0x300 + i * 56, 48)] {
                    put(at, &a.to_le_bytes());
                    put(at + 8, &s.to_le_bytes());
                    put(at + 16, &o.to_le_bytes());
                    put(at + prots, &prot.to_le_bytes());
                    put(at + prots + 4, &prot.to_le_bytes());
                }
            }
            d
        };
        let (objc, shared) = (BASE + 0x8000, BASE + 0x10_0000);
        let (table, start) = (shared + 0x2b80, shared + 0x2c08);
        let mut top = head(&[(BASE, 0x4000, 0, 5)]);
        top[OBJC..OBJC + 8].copy_from_slice(&(table - BASE).to_le_bytes());
        top[OBJC + 8..OBJC + 16].copy_from_slice(&0x88u64.to_le_bytes());
        top[IMAGES..IMAGES + 4].copy_from_slice(&0x400u32.to_le_bytes());
        top[IMAGES + 4..IMAGES + 8].copy_from_slice(&1u32.to_le_bytes());
        top[0x400..0x408].copy_from_slice(&objc.to_le_bytes());
        top[0x418..0x41c].copy_from_slice(&0x500u32.to_le_bytes());
        top[0x500..0x518].copy_from_slice(b"/usr/lib/libobjc.A.dylib");
        let mut text = head(&[(BASE + 0x4000, 0x8000, 0, 5)]);
        text.resize(0x8000, 0);
        let m = 0x4000;
        text[m + 16..m + 20].copy_from_slice(&1u32.to_le_bytes());
        text[m + 32..m + 36].copy_from_slice(&0x19u32.to_le_bytes());
        text[m + 36..m + 40].copy_from_slice(&72u32.to_le_bytes());
        text[m + 40..m + 49].copy_from_slice(b"__OBJC_RO");
        text[m + 56..m + 64].copy_from_slice(&start.to_le_bytes());
        text[m + 64..m + 72].copy_from_slice(&size.to_le_bytes());
        let mut ro = head(&[
            (shared - 0x4000, 0x4000, 0, 5),
            (shared, 0x2c08 + size, 0x4000, 1),
        ]);
        ro.resize(0x4000 + 0x2b80, b'L');
        ro.resize(0x4000 + 0x2c08, b'T');
        ro.resize(0x4000 + 0x2c08 + 64, b'S'); // the rest: only its size is read
        let paths = ["", ".01", ".26.dyldreadonly"]
            .map(|s| dir.join(format!("dyld_shared_cache_arm64e{s}")));
        for (p, d) in paths.iter().zip([&top, &text, &ro]) {
            std::fs::write(p, d).unwrap();
        }
        (paths[0].clone(), paths[1..].to_vec())
    }

    #[test]
    fn a_stand_in_keeps_the_table_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (top, subs) = objc_cache(dir.path(), 64 << 20);
        let (file, d) = stand_in(&top, &subs).unwrap();
        assert_eq!(file, subs[1]);
        assert_eq!(d.len(), 0x4000 + 0x2c08);
        assert!(d[0x4000..0x6b80].iter().all(|&c| c == b'L'));
        assert!(d[0x6b80..].iter().all(|&c| c == b'T'));
        let was = std::fs::read(&file).unwrap();
        for at in [0x238, 0x300] {
            let step = if at == 0x238 { 32 } else { 56 };
            assert_eq!(d[at..at + step], was[at..at + step]); // the header's own mapping
            assert_eq!(u64_le(&d, at + step), Some(0x1_8010_0000));
            assert_eq!(u64_le(&d, at + step + 8), Some(0x2c08));
            assert_eq!(u64_le(&d, at + step + 16), Some(0x4000));
        }
        // a header's database from before it is made again
        let store = tempfile::tempdir().unwrap();
        let at = |n: &str| store.path().join(n);
        std::fs::write(at("c.i64"), b"").unwrap();
        assert!(!before_stand_in(&at("c.i64")));
        std::fs::write(at("c.26"), &d).unwrap();
        std::os::unix::fs::symlink(&file, at("c.26.whole")).unwrap();
        assert!(!before_stand_in(&at("c.i64"))); // smaller than the file
        let size = std::fs::metadata(&file).unwrap().len();
        let idb = std::fs::File::create(at("c.i64")).unwrap();
        idb.set_len(size + 1).unwrap(); // it holds it, whenever it was saved
        assert!(before_stand_in(&at("c.i64")));
        // a stand-in in the file's place has none of its own
        std::fs::write(&file, &d).unwrap();
        assert!(stand_in(&top, &subs).is_none());
    }

    #[test]
    fn no_stand_in_for_a_cache_laid_out_another_way() {
        let dir = tempfile::tempdir().unwrap();
        let (top, subs) = objc_cache(dir.path(), LARGE - 1);
        assert!(stand_in(&top, &subs).is_none()); // too small to matter
        let (_, subs) = objc_cache(dir.path(), LARGE);
        assert!(stand_in(&top, &subs).is_some());
        let change = |file: &Path, at: usize, v: &[u8]| {
            let was = std::fs::read(file).unwrap();
            let mut d = was.clone();
            d[at..at + v.len()].copy_from_slice(v);
            std::fs::write(file, d).unwrap();
            assert!(
                stand_in(&top, &subs).is_none(),
                "{} {at:#x}",
                file.display()
            );
            std::fs::write(file, was).unwrap();
        };
        change(&subs[1], 0x258 + 28, &3u32.to_le_bytes()); // written to
        change(&subs[1], 0x338 + 32, &8u64.to_le_bytes()); // its pointers slide
        change(&top, OBJC, &0u64.to_le_bytes()); // the table is elsewhere
        change(&subs[0], 0x4000 + 47, b"X"); // no such segment
        change(&top, 0x500, b"/opt"); // no libobjc
        assert!(stand_in(&top, &subs[..1]).is_none()); // the file is missing
        assert!(stand_in(&top, &subs).is_some());
    }

    #[test]
    fn not_a_cache() {
        assert!(loader_name(b"\xcf\xfa\xed\xfe").is_none());
        assert!(parse(b"dyld_v1  arm64e\0").is_err());
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().join("dyld_shared_cache_arm64e");
        std::fs::write(&top, cache(&["/usr/lib/libobjc.A.dylib"])).unwrap();
        for s in [".01", ".25.dylddata", ".symbols", ".map", ".atlas"] {
            std::fs::write(dir.path().join(format!("dyld_shared_cache_arm64e{s}")), b"").unwrap();
        }
        assert_eq!(
            loader(&top).as_deref(),
            Some("Apple DYLD shared cache for arm64e")
        );
        let subs: Vec<String> = subcaches(&top)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            subs,
            [
                "dyld_shared_cache_arm64e.01",
                "dyld_shared_cache_arm64e.25.dylddata",
                "dyld_shared_cache_arm64e.symbols"
            ]
        );
        assert!(
            read(&dir.path().join("dyld_shared_cache_arm64e.01"))
                .unwrap()
                .is_none()
        );
    }
}

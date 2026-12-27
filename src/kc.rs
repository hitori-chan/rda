//! Kernelcaches: an MH_FILESET Mach-O (macOS 11+, iOS 15+ Apple silicon)
//! holding the kernel and its kexts, each a fileset entry, and in
//! `__PRELINK_INFO` an XML plist with every kext's `Info.plist`. rda reads
//! the file itself (no IDA needed) to know which kexts it holds and what
//! each one links against (`OSBundleLibraries`).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use rda_common::kc::{head, images, names};
use rda_common::macho::{CPU_TYPE_ARM64, segments, u32_le};

use crate::error::{Error, Result};

const CPU_SUBTYPE_ARM64E: u32 = 2;

/// A kext of the kernelcache: its bundle id, whether its code is in the
/// cache (a fileset entry; a codeless kext has only a plist), and the
/// bundles it links against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kext {
    pub bundle: String,
    pub code: bool,
    pub libraries: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Kernelcache {
    /// The loader IDA opens the kernelcache with (`-T`): its kcu plugin
    /// loads the kernel alone, kexts on demand.
    pub loader: String,
    pub kexts: Vec<Kext>,
}

/// The loader IDA opens `path` with when it is a kernelcache (its
/// header only: cheap), else None.
#[must_use]
pub fn loader(path: &Path) -> Option<String> {
    loader_name(&head(path)?)
}

/// The same for the kernelcache that starts with `d`; None: not arm64.
fn loader_name(d: &[u8]) -> Option<String> {
    let of = match u32_le(d, 8) & 0x00ff_ffff {
        CPU_SUBTYPE_ARM64E => "ARM64e",
        _ => "ARM64",
    };
    (u32_le(d, 4) == CPU_TYPE_ARM64).then(|| format!("Apple XNU kernelcache for {of}"))
}

/// The kernelcache `path` is, or None when it isn't one (any other file).
pub fn read(path: &Path) -> Result<Option<Kernelcache>> {
    std::fs::File::open(path).map_err(|e| Error::Usage(format!("{}: {e}", path.display())))?;
    if head(path).is_none() {
        return Ok(None);
    }
    let data = std::fs::read(path).map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    parse(&data).map(Some)
}

fn bad(why: impl std::fmt::Display) -> Error {
    Error::Usage(format!("not a kernelcache rda can read: {why}"))
}

fn parse(d: &[u8]) -> Result<Kernelcache> {
    let entries: BTreeSet<String> = images(d).map_err(bad)?.into_iter().map(|i| i.0).collect();
    let loader = loader_name(d).ok_or_else(|| bad("only arm64 kernelcaches are read"))?;
    if !entries.contains("com.apple.kernel") {
        return Err(bad("no com.apple.kernel fileset entry"));
    }
    let prelink = segments(d, 0)
        .into_iter()
        .find(|s| s.name == b"__PRELINK_INFO")
        .and_then(|s| d.get(s.offset..s.offset.saturating_add(s.size)));
    let mut kexts = Vec::new();
    if let Some(xml) = prelink {
        let text = String::from_utf8_lossy(xml);
        let root = plist::parse(&text).map_err(|e| bad(format!("__PRELINK_INFO: {e}")))?;
        if let Some(plist::Value::Array(items)) = root.get("_PrelinkInfoDictionary") {
            for item in items {
                let Some(bundle) = item
                    .get("CFBundleIdentifier")
                    .and_then(plist::Value::as_str)
                else {
                    continue;
                };
                let libraries = match item.get("OSBundleLibraries") {
                    Some(plist::Value::Dict(d)) => d.iter().map(|(k, _)| k.clone()).collect(),
                    _ => Vec::new(),
                };
                kexts.push(Kext {
                    bundle: bundle.to_string(),
                    code: entries.contains(bundle),
                    libraries,
                });
            }
        }
    }
    // A fileset entry the plist doesn't describe still has code.
    for e in &entries {
        if e != "com.apple.kernel" && !kexts.iter().any(|k| &k.bundle == e) {
            kexts.push(Kext {
                bundle: e.clone(),
                code: true,
                libraries: Vec::new(),
            });
        }
    }
    kexts.sort_by(|a, b| a.bundle.cmp(&b.bundle));
    Ok(Kernelcache { loader, kexts })
}

impl Kernelcache {
    /// The kext `name` names: its bundle id, or the one bundle id ending in
    /// `.name` or containing it.
    pub fn find(&self, name: &str) -> Result<&Kext> {
        named(&self.kexts, |k| &k.bundle, name)
    }

    /// What a database of `kexts` loads beside the kernel: the kexts and the
    /// ones they link against directly, with code in the cache (the kernel's
    /// `com.apple.kpi.*` interfaces are the kernel itself).
    pub fn set(&self, kexts: &[String]) -> Result<Vec<String>> {
        let mut out = BTreeSet::new();
        for name in kexts {
            let k = self.find(name)?;
            if !k.code {
                return Err(Error::Usage(format!(
                    "{} has no code in the kernelcache (a codeless kext)",
                    k.bundle
                )));
            }
            out.insert(k.bundle.clone());
            for lib in &k.libraries {
                if lib.starts_with("com.apple.kpi.") || lib == "com.apple.kernel" {
                    continue;
                }
                if self.kexts.iter().any(|x| &x.bundle == lib && x.code) {
                    out.insert(lib.clone());
                }
            }
        }
        Ok(out.into_iter().collect())
    }
}

/// The names a kernelcache's symbol tables give `wanted` addresses. Read
/// from the file: no database of it.
pub fn symbols(path: &Path, wanted: &[u64]) -> Result<HashMap<u64, String>> {
    let d = std::fs::read(path).map_err(|e| Error::Usage(format!("{}: {e}", path.display())))?;
    let found = names(&d, &wanted.iter().copied().collect()).map_err(bad)?;
    Ok(found
        .into_iter()
        .map(|(at, (name, _))| (at, name))
        .collect())
}

/// The one of `kexts` that `name` names: by its bundle id, or the one
/// bundle id ending in `.name` or containing it.
pub(crate) fn named<'a, T>(
    kexts: &'a [T],
    bundle: impl Fn(&T) -> &str,
    name: &str,
) -> Result<&'a T> {
    if let Some(k) = kexts.iter().find(|k| bundle(k) == name) {
        return Ok(k);
    }
    let low = name.to_lowercase();
    let those = |f: &dyn Fn(&str) -> bool| -> Vec<&'a T> {
        kexts
            .iter()
            .filter(|k| f(&bundle(k).to_lowercase()))
            .collect()
    };
    let mut hits = those(&|b| b.ends_with(&format!(".{low}")));
    if hits.is_empty() {
        hits = those(&|b| b.contains(&low));
    }
    match hits.as_slice() {
        [k] => Ok(k),
        [] => Err(Error::Usage(format!(
            "the kernelcache has no kext {name:?} ({} kexts: `rda open KC --kext` takes a bundle id, com.apple.…)",
            kexts.len()
        ))),
        many => Err(Error::Usage(format!(
            "{} kexts match {name:?}: {}",
            many.len(),
            many.iter()
                .take(8)
                .map(|k| bundle(k))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// The XML plists Apple writes, read as far as rda needs them: dict, array,
/// key, string, integer, data, true, false (an `ID` attribute and an
/// `IDREF` to it allowed, as IOKit's serializer writes them).
pub mod plist {
    use std::collections::HashMap;
    use std::rc::Rc;

    /// What is in another value is shared with each `IDREF` to it: arrays
    /// that name one another twice would double at each.
    #[derive(Debug, PartialEq)]
    pub enum Value {
        Dict(Vec<(String, Rc<Value>)>),
        Array(Vec<Rc<Value>>),
        String(String),
        Integer(i64),
        Data(String),
        Bool(bool),
    }

    impl Value {
        #[must_use]
        pub fn get(&self, key: &str) -> Option<&Value> {
            match self {
                Value::Dict(d) => d.iter().find(|(k, _)| k == key).map(|(_, v)| &**v),
                _ => None,
            }
        }

        #[must_use]
        pub fn as_str(&self) -> Option<&str> {
            match self {
                Value::String(s) => Some(s),
                _ => None,
            }
        }
    }

    struct Parser<'a> {
        s: &'a str,
        i: usize,
        ids: HashMap<String, Rc<Value>>,
        /// How many values the one read now is in: each is a call deeper.
        depth: usize,
    }

    /// Deeper than any plist of Apple's.
    const MAX_DEPTH: usize = 64;

    /// The plist's top value.
    pub fn parse(s: &str) -> Result<Rc<Value>, String> {
        let mut p = Parser {
            s,
            i: 0,
            ids: HashMap::new(),
            depth: 0,
        };
        let start = s.find("<plist").ok_or("no <plist>")?;
        p.i = s[start..].find('>').ok_or("unterminated <plist>")? + start + 1;
        p.value()
    }

    impl Parser<'_> {
        fn skip(&mut self) {
            while let Some(c) = self.s[self.i..].chars().next() {
                if c.is_whitespace() {
                    self.i += c.len_utf8();
                } else if self.s[self.i..].starts_with("<!--") {
                    self.i += self.s[self.i..]
                        .find("-->")
                        .map_or(self.s.len() - self.i, |e| e + 3);
                } else {
                    break;
                }
            }
        }

        /// The next tag: its name, attributes, and whether it closes itself.
        fn tag(&mut self) -> Result<(String, String, bool), String> {
            self.skip();
            if !self.s[self.i..].starts_with('<') {
                return Err(format!("expected a tag at {}", self.i));
            }
            let end = self.s[self.i..].find('>').ok_or("unterminated tag")? + self.i;
            let inner = &self.s[self.i + 1..end];
            self.i = end + 1;
            let empty = inner.ends_with('/');
            let inner = inner.trim_end_matches('/');
            let (name, attrs) = inner.split_once(char::is_whitespace).unwrap_or((inner, ""));
            Ok((name.to_string(), attrs.to_string(), empty))
        }

        fn text(&mut self, name: &str) -> Result<String, String> {
            let close = format!("</{name}>");
            let end = self.s[self.i..]
                .find(&close)
                .ok_or_else(|| format!("no {close}"))?
                + self.i;
            let t = unescape(&self.s[self.i..end]);
            self.i = end + close.len();
            Ok(t)
        }

        fn value(&mut self) -> Result<Rc<Value>, String> {
            if self.depth == MAX_DEPTH {
                return Err(format!("values nested over {MAX_DEPTH} deep"));
            }
            self.depth += 1;
            let v = self.read();
            self.depth -= 1;
            v
        }

        fn read(&mut self) -> Result<Rc<Value>, String> {
            let (name, attrs, empty) = self.tag()?;
            if let Some(r) = attr(&attrs, "IDREF") {
                return self
                    .ids
                    .get(&r)
                    .cloned()
                    .ok_or_else(|| format!("IDREF {r} before its ID"));
            }
            let v = match (name.as_str(), empty) {
                ("dict", true) => Value::Dict(Vec::new()),
                ("array", true) => Value::Array(Vec::new()),
                ("string", true) => Value::String(String::new()),
                ("true", _) => Value::Bool(true),
                ("false", _) => Value::Bool(false),
                ("dict", false) => {
                    let mut out = Vec::new();
                    loop {
                        self.skip();
                        if self.s[self.i..].starts_with("</dict>") {
                            self.i += 7;
                            break;
                        }
                        let (k, _, _) = self.tag()?;
                        if k != "key" {
                            return Err(format!("expected <key> in a dict, got <{k}>"));
                        }
                        let key = self.text("key")?;
                        out.push((key, self.value()?));
                    }
                    Value::Dict(out)
                }
                ("array", false) => {
                    let mut out = Vec::new();
                    loop {
                        self.skip();
                        if self.s[self.i..].starts_with("</array>") {
                            self.i += 8;
                            break;
                        }
                        out.push(self.value()?);
                    }
                    Value::Array(out)
                }
                ("string", false) => Value::String(self.text("string")?),
                ("data", false) => Value::Data(self.text("data")?.split_whitespace().collect()),
                ("integer", false) => {
                    let t = self.text("integer")?;
                    let t = t.trim();
                    let v = if let Some(h) = t.strip_prefix("0x") {
                        i64::from_str_radix(h, 16).map_err(|e| e.to_string())?
                    } else {
                        t.parse::<i64>().map_err(|e| e.to_string())?
                    };
                    Value::Integer(v)
                }
                (other, _) => return Err(format!("<{other}> is not read")),
            };
            let v = Rc::new(v);
            if let Some(id) = attr(&attrs, "ID") {
                self.ids.insert(id, Rc::clone(&v));
            }
            Ok(v)
        }
    }

    fn attr(attrs: &str, name: &str) -> Option<String> {
        let at = attrs.find(&format!("{name}=\""))? + name.len() + 2;
        let end = attrs[at..].find('"')? + at;
        Some(attrs[at..end].to_string())
    }

    fn unescape(s: &str) -> String {
        s.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&")
    }
}

#[cfg(test)]
mod tests {
    use rda_common::kc::{LC_FILESET_ENTRY, MH_FILESET};
    use rda_common::macho::{LC_SEGMENT_64, MH_MAGIC_64};

    use super::*;

    const PRELINK: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>_PrelinkInfoDictionary</key>
	<array>
		<dict>
			<key>CFBundleIdentifier</key>
			<string>com.apple.AGXG15C</string>
			<key>OSBundleLibraries</key>
			<dict>
				<key>com.apple.iokit.IOGPUFamily</key>
				<string ID="1">2.0.0</string>
				<key>com.apple.kpi.iokit</key>
				<string IDREF="1"/>
				<key>com.apple.iokit.Codeless</key>
				<string>1.0</string>
			</dict>
			<key>OSBundleUUID</key>
			<data>
			1RgP50sgMYyf82gdw7OiUg==
			</data>
			<key>_PrelinkExecutableSize</key>
			<integer>16384</integer>
			<key>Neg</key>
			<integer>-2198904750080</integer>
			<key>Flag</key>
			<true/>
		</dict>
		<dict>
			<key>CFBundleIdentifier</key>
			<string>com.apple.iokit.IOGPUFamily</string>
			<key>Empty</key>
			<dict/>
		</dict>
		<dict>
			<key>CFBundleIdentifier</key>
			<string>com.apple.iokit.Codeless</string>
		</dict>
	</array>
</dict>
</plist>"#;

    #[test]
    fn plist_reads_apples_xml() {
        let v = plist::parse(PRELINK).unwrap();
        let items = match v.get("_PrelinkInfoDictionary") {
            Some(plist::Value::Array(a)) => a,
            other => panic!("{other:?}"),
        };
        assert_eq!(items.len(), 3);
        let agx = &items[0];
        assert_eq!(
            agx.get("CFBundleIdentifier").unwrap().as_str(),
            Some("com.apple.AGXG15C")
        );
        let libs = agx.get("OSBundleLibraries").unwrap();
        assert_eq!(
            libs.get("com.apple.kpi.iokit").unwrap().as_str(),
            Some("2.0.0"),
            "IDREF"
        );
        assert_eq!(
            agx.get("Neg"),
            Some(&plist::Value::Integer(-2_198_904_750_080))
        );
        assert_eq!(agx.get("Flag"), Some(&plist::Value::Bool(true)));
        assert_eq!(
            agx.get("OSBundleUUID"),
            Some(&plist::Value::Data("1RgP50sgMYyf82gdw7OiUg==".into()))
        );
        assert!(plist::parse("<plist><dict><key>a</key><nope/></dict></plist>").is_err());
        // each array names the one before twice: 2^60 integers, written out
        let mut twice =
            String::from("<plist><dict><key>0</key><array ID=\"0\"><integer>7</integer></array>");
        for i in 1..=60 {
            let r = format!("<array IDREF=\"{}\"/>", i - 1);
            twice += &format!("<key>{i}</key><array ID=\"{i}\">{r}{r}</array>");
        }
        let v = plist::parse(&(twice + "</dict></plist>")).unwrap();
        assert!(matches!(v.get("60"), Some(plist::Value::Array(a)) if a.len() == 2));
    }

    /// A fileset Mach-O: the header, fileset entries, a __PRELINK_INFO segment.
    fn fileset(entries: &[&str], prelink: &str) -> Vec<u8> {
        let mut cmds: Vec<Vec<u8>> = Vec::new();
        for e in entries {
            let mut c = Vec::new();
            let size = (32 + e.len() + 1).div_ceil(8) * 8;
            c.extend(LC_FILESET_ENTRY.to_le_bytes());
            c.extend((size as u32).to_le_bytes());
            c.extend(0u64.to_le_bytes()); // vmaddr
            c.extend(0u64.to_le_bytes()); // fileoff
            c.extend(32u32.to_le_bytes()); // entry_id offset
            c.extend(0u32.to_le_bytes());
            c.extend(e.as_bytes());
            c.resize(size, 0);
            cmds.push(c);
        }
        let header_size = 32 + cmds.iter().map(Vec::len).sum::<usize>() + 72;
        let mut seg = Vec::new();
        seg.extend(LC_SEGMENT_64.to_le_bytes());
        seg.extend(72u32.to_le_bytes());
        let mut name = *b"__PRELINK_INFO\0\0";
        name[14] = 0;
        seg.extend(name);
        seg.extend(0u64.to_le_bytes()); // vmaddr
        seg.extend((prelink.len() as u64).to_le_bytes());
        seg.extend((header_size as u64).to_le_bytes()); // fileoff
        seg.extend((prelink.len() as u64).to_le_bytes()); // filesize
        seg.extend([0u8; 16]);
        cmds.push(seg);
        let mut d = Vec::new();
        d.extend(MH_MAGIC_64.to_le_bytes());
        d.extend(CPU_TYPE_ARM64.to_le_bytes());
        d.extend((CPU_SUBTYPE_ARM64E | 0x8000_0000).to_le_bytes());
        d.extend(MH_FILESET.to_le_bytes());
        d.extend((cmds.len() as u32).to_le_bytes());
        d.extend(((header_size - 32) as u32).to_le_bytes());
        d.extend(0u64.to_le_bytes());
        for c in cmds {
            d.extend(c);
        }
        d.extend(prelink.as_bytes());
        d
    }

    #[test]
    fn a_kext_set_is_the_kext_and_its_libraries_with_code() {
        let d = fileset(
            &[
                "com.apple.kernel",
                "com.apple.AGXG15C",
                "com.apple.iokit.IOGPUFamily",
                "com.apple.driver.Other",
            ],
            PRELINK,
        );
        let kc = parse(&d).unwrap();
        assert_eq!(kc.loader, "Apple XNU kernelcache for ARM64e");
        assert_eq!(kc.kexts.len(), 4, "{:?}", kc.kexts);
        assert!(!kc.find("com.apple.iokit.Codeless").unwrap().code);
        assert_eq!(
            kc.set(&["AGXG15C".into()]).unwrap(),
            ["com.apple.AGXG15C", "com.apple.iokit.IOGPUFamily"],
            "kpi.* is the kernel; a codeless library has nothing to load"
        );
        assert_eq!(kc.find("agxg15c").unwrap().bundle, "com.apple.AGXG15C");
        assert!(kc.set(&["Codeless".into()]).is_err());
        assert!(kc.find("nope").is_err());
        assert!(kc.find("com.apple").is_err(), "several match");
    }
}

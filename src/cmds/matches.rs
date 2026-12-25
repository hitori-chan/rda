//! Two databases' functions matched by BinDiff, for `diff prog`, `diff
//! addr` and `export --for`: BinExport in each database's IDA, the
//! BinDiff program on the two exports, a symbol both have over what
//! BinDiff made of it, and the result kept on disk until either database
//! changes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value as Json, json};

use super::Sessions;
use crate::app::App;
use crate::error::{Error, Result};
use crate::kcdiff::symbol_key;
use crate::session::{self, Session};
use crate::store::{self, Db};

/// One function matched: its address in each program, how alike and how
/// sure, the step that matched it, whether its code changed, and its
/// instructions' places.
pub struct Match {
    pub a: u64,
    pub b: u64,
    pub similarity: f64,
    pub confidence: f64,
    pub step: String,
    pub changed: bool,
    /// It changed in numbers it moves into registers alone.
    pub numbers: bool,
    /// Both have a symbol, and not the same: a rename, or a wrong match.
    pub renamed: bool,
    /// The symbol of the function there.
    pub symbol: Option<String>,
    /// Matched instructions, as runs the same distance apart in both:
    /// the first and the last here, the first there.
    pub runs: Vec<(u64, u64, u64)>,
}

impl Match {
    /// Matched by structure alone, and not sure of it.
    pub fn weak(&self) -> bool {
        self.confidence < 0.5 && !self.named()
    }

    /// Matched by its name.
    fn named(&self) -> bool {
        self.step == SYMBOL || self.step.starts_with("name hash")
    }

    /// Where the instruction at `ea` is there: in a run, at its distance.
    pub fn instruction(&self, ea: u64) -> Option<u64> {
        at(&self.runs, ea)
    }

    /// The matched instruction nearest before `ea`, there; the function's
    /// entry when none is.
    pub fn near(&self, ea: u64) -> u64 {
        match self.runs.partition_point(|r| r.0 <= ea) {
            0 => self.b,
            i => {
                let (first, last, there) = self.runs[i - 1];
                there + (last - first)
            }
        }
    }
}

/// The step of a match rda made: both have the symbol.
const SYMBOL: &str = "symbol";

/// The matched instructions of every function, by address: where one is
/// there whichever function holds it.
pub struct Code(Vec<(u64, u64, u64)>);

impl Code {
    pub fn new(matches: &[Match]) -> Code {
        let mut runs: Vec<_> = matches
            .iter()
            .filter(|m| !m.weak())
            .flat_map(|m| m.runs.iter().copied())
            .collect();
        runs.sort_unstable();
        Code(runs)
    }

    pub fn there(&self, ea: u64) -> Option<u64> {
        at(&self.0, ea)
    }
}

/// Where `ea` is there, by the run (sorted) that holds it.
fn at(runs: &[(u64, u64, u64)], ea: u64) -> Option<u64> {
    let i = runs.partition_point(|r| r.0 <= ea).checked_sub(1)?;
    let (first, last, there) = runs[i];
    (ea <= last).then(|| there + (ea - first))
}

/// A function or an import: its name, whether it is an import, the image
/// holding it (a cache's database), and an import's symbol, where the name
/// is another (an overload prints as the others do).
#[derive(Debug, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub import: bool,
    pub image: Option<String>,
    pub symbol: Option<String>,
}

impl Item {
    /// The import's name in the file: one both databases have is the same.
    pub fn imported(&self) -> Option<&str> {
        self.import
            .then(|| self.symbol.as_deref().unwrap_or(&self.name))
    }

    /// An import of an image other than `images`, those compared: there to
    /// say what is imported at all.
    pub fn outside(&self, images: &[String]) -> bool {
        let image = self.image.as_ref();
        self.import && !images.is_empty() && image.is_some_and(|i| !images.contains(i))
    }
}

pub type Items = BTreeMap<u64, Item>;

/// Two databases compared: the functions matched, and each one's
/// functions and imports by address.
pub struct Pair {
    pub matches: Vec<Match>,
    pub here: Items,
    pub there: Items,
}

/// A virtual method: its function, its class, its slot's discriminator.
pub type VKey = (u64, String, u64);

/// The virtual methods of a database (`vtable_keys`): none where its
/// vtables' pointers aren't authenticated (not arm64e).
pub fn vtable_keys(s: &Session) -> Result<Vec<VKey>> {
    let r = s.call("vtable_keys", json!({}), Some(s.opts.open_timeout))?;
    Ok(r.value["data"].as_array().map_or_default(|v| {
        v.iter()
            .filter_map(|k| Some((k[0].as_u64()?, k[1].as_str()?.to_string(), k[2].as_u64()?)))
            .collect()
    }))
}

/// The pairs a setting moves through, (here, there, the code the same):
/// BinDiff's matches but those by structure alone, and the virtual methods
/// matched by their class and slot's discriminator, which stays when the
/// slot moves. One is matched so where its class has one method of that
/// discriminator each side, and BinDiff matched it, or what it matched,
/// to another function only with code that changed; a match by name stays.
/// Also how many were.
pub fn moves(matches: &[Match], here: &[VKey], there: &[VKey]) -> (Vec<(u64, u64, bool)>, usize) {
    fn index(keys: &[VKey]) -> HashMap<(&str, u64), HashSet<u64>> {
        let mut m: HashMap<(&str, u64), HashSet<u64>> = HashMap::new();
        for (f, c, d) in keys {
            m.entry((c.as_str(), *d)).or_default().insert(*f);
        }
        m
    }
    fn only(of: &HashSet<u64>) -> Option<u64> {
        of.iter().next().copied().filter(|_| of.len() == 1)
    }
    let (ia, ib) = (index(here), index(there));
    let mut pick: HashMap<u64, Option<u64>> = HashMap::new(); // None: two keys disagree
    for (k, fa) in &ia {
        let (Some(a), Some(b)) = (only(fa), ib.get(k).and_then(only)) else {
            continue;
        };
        pick.entry(a)
            .and_modify(|v| {
                if *v != Some(b) {
                    *v = None;
                }
            })
            .or_insert(Some(b));
    }
    let mut takers: HashMap<u64, usize> = HashMap::new();
    for b in pick.values().flatten() {
        *takers.entry(*b).or_default() += 1;
    }
    let mut by_a: HashMap<u64, (u64, bool)> = matches
        .iter()
        .filter(|m| !m.weak())
        .map(|m| (m.a, (m.b, !m.changed)))
        .collect();
    let named: HashSet<u64> = matches
        .iter()
        .filter(|m| m.named())
        .flat_map(|m| [m.a, !m.b])
        .collect(); // `!b`: there, apart from here
    let mut by_b: HashMap<u64, u64> = by_a.iter().map(|(a, (b, _))| (*b, *a)).collect();
    let mut pairs: Vec<(u64, u64)> = pick
        .into_iter()
        .filter_map(|(a, b)| Some((a, b?)))
        .collect();
    pairs.sort_unstable();
    let mut n = 0;
    for (a, b) in pairs {
        if takers[&b] > 1
            || by_a.get(&a).map(|x| x.0) == Some(b)
            || named.contains(&a)
            || named.contains(&!b)
        {
            continue;
        }
        let same = |x: Option<&(u64, bool)>| x.is_some_and(|x| x.1);
        if same(by_a.get(&a)) || same(by_b.get(&b).and_then(|x| by_a.get(x))) {
            continue; // BinDiff found the same code elsewhere
        }
        if let Some((old, _)) = by_a.remove(&a) {
            by_b.remove(&old);
        }
        if let Some(old) = by_b.remove(&b) {
            by_a.remove(&old);
        }
        by_a.insert(a, (b, false));
        by_b.insert(b, a);
        n += 1;
    }
    let mut out: Vec<(u64, u64, bool)> = by_a
        .into_iter()
        .map(|(a, (b, same))| (a, b, same))
        .collect();
    out.sort_unstable();
    (out, n)
}

/// BinDiff's log (`--output_format log`), after `--------- matched`: a
/// function's line, `a\tb\tsimilarity\tconfidence\tmd\tmd\tlib\tlib\tstep\t"name"\t"name"`,
/// its blocks' (`\ta\tb\tbasicBlock: step`), and their instructions'
/// (`\t\ta\tb`).
fn parse_log(text: &str) -> Vec<Match> {
    fn hex(s: &str) -> Option<u64> {
        u64::from_str_radix(s, 16).ok()
    }
    let mut out: Vec<Match> = Vec::new();
    let mut insns: Vec<(u64, u64)> = Vec::new();
    let mut lines = text
        .lines()
        .skip_while(|l| !l.starts_with(" --------- matched"));
    lines.next();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        if let ["", "", a, b] = f[..] {
            if let (Some(a), Some(b)) = (hex(a), hex(b)) {
                insns.push((a, b));
            }
            continue;
        }
        if f.len() < 9 || f[0].is_empty() {
            continue;
        }
        let (Some(a), Some(b)) = (hex(f[0]), hex(f[1])) else {
            continue;
        };
        if let Some(m) = out.last_mut() {
            m.runs = runs(std::mem::take(&mut insns));
        }
        insns.clear();
        out.push(Match {
            a,
            b,
            similarity: f[2].parse().unwrap_or(0.0),
            confidence: f[3].parse().unwrap_or(0.0),
            step: f[8].trim_start_matches("function: ").to_string(),
            changed: false,
            numbers: false,
            renamed: false,
            symbol: None,
            runs: Vec::new(),
        });
    }
    if let Some(m) = out.last_mut() {
        m.runs = runs(insns);
    }
    out
}

/// Instruction pairs as runs the same distance apart: one BinDiff left
/// out between two of them is in the run too, at its place.
fn runs(mut pairs: Vec<(u64, u64)>) -> Vec<(u64, u64, u64)> {
    pairs.sort_unstable();
    let mut out: Vec<(u64, u64, u64)> = Vec::new();
    for (a, b) in pairs {
        match out.last_mut() {
            Some((first, last, there)) if b.wrapping_sub(a) == there.wrapping_sub(*first) => {
                *last = a;
            }
            _ => out.push((a, a, b)),
        }
    }
    out
}

/// The functions both have by symbol (here, there): one of that name each
/// side, else one of it without its link's number.
fn by_symbol(here: &HashMap<u64, String>, there: &HashMap<u64, String>) -> Vec<(u64, u64)> {
    fn one<'a>(
        names: &'a HashMap<u64, String>,
        key: impl Fn(&'a str) -> &'a str,
    ) -> HashMap<&'a str, Option<u64>> {
        let mut m = HashMap::new();
        for (a, n) in names {
            m.entry(key(n))
                .and_modify(|v| *v = None)
                .or_insert(Some(*a));
        }
        m
    }
    let mut to: BTreeMap<u64, u64> = BTreeMap::new();
    let mut taken = HashSet::new();
    for key in [|n| n, symbol_key] as [fn(&str) -> &str; 2] {
        let b = one(there, key);
        for (n, a) in one(here, key) {
            if let (Some(a), Some(Some(b))) = (a, b.get(n))
                && !to.contains_key(&a)
                && !taken.contains(b)
            {
                to.insert(a, *b);
                taken.insert(*b);
            }
        }
    }
    to.into_iter().collect()
}

/// Two functions' instructions (address, hash) paired: the common start
/// and end, then every run of `K` alike that occurs once in each, in
/// order, grown both ways.
fn align(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    const K: usize = 4;
    fn once(v: &[(u64, u64)]) -> HashMap<Vec<u64>, Option<usize>> {
        let mut m = HashMap::new();
        for (i, w) in v.windows(K).enumerate() {
            m.entry(w.iter().map(|x| x.1).collect())
                .and_modify(|v| *v = None)
                .or_insert(Some(i));
        }
        m
    }
    let same = |i: usize, j: usize| a[i].1 == b[j].1;
    let mut anchors: Vec<(usize, usize)> = {
        let ob = once(b);
        once(a)
            .into_iter()
            .filter_map(|(w, i)| Some((i?, (*ob.get(&w)?)?)))
            .collect()
    };
    anchors.sort_unstable();
    // the longest chain of them that goes forward in both
    let mut tails: Vec<usize> = Vec::new(); // the last anchor of the best chain of each length
    let mut prev: Vec<Option<usize>> = vec![None; anchors.len()];
    for (n, &(_, j)) in anchors.iter().enumerate() {
        let len = tails.partition_point(|&t| anchors[t].1 < j);
        prev[n] = len.checked_sub(1).map(|l| tails[l]);
        if len == tails.len() {
            tails.push(n);
        } else {
            tails[len] = n;
        }
    }
    let mut chain = Vec::new();
    let mut at = tails.last().copied();
    while let Some(n) = at {
        chain.push(anchors[n]);
        at = prev[n];
    }
    chain.reverse();
    // each part between two anchors: its common start, then its common end
    let mut out: Vec<(usize, usize)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    for (ni, nj) in chain.into_iter().chain([(a.len(), b.len())]) {
        if ni < i || nj < j {
            continue; // inside a run already grown over it
        }
        while i < ni && j < nj && same(i, j) {
            out.push((i, j));
            (i, j) = (i + 1, j + 1);
        }
        let (mut e, mut f) = (ni, nj);
        while e > i && f > j && same(e - 1, f - 1) {
            (e, f) = (e - 1, f - 1);
        }
        out.extend((e..ni).zip(f..nj));
        (i, j) = (ni, nj);
        while i < a.len() && j < b.len() && same(i, j) {
            out.push((i, j));
            (i, j) = (i + 1, j + 1);
        }
    }
    out.into_iter().map(|(i, j)| (a[i].0, b[j].0)).collect()
}

/// What BinDiff needs that isn't there: both of its parts looked for
/// before either database opens.
pub fn tools(
    app: &App,
) -> [(
    &'static str,
    &'static str,
    std::result::Result<String, String>,
); 2] {
    let plugin = app.config.text("diff.binexport");
    let program = app.config.text("diff.bindiff");
    [
        (
            "BinExport",
            "diff.binexport",
            if Path::new(&plugin).is_file() {
                Ok(plugin)
            } else {
                Err(format!("no IDA plugin at {plugin}"))
            },
        ),
        ("BinDiff", "diff.bindiff", super::tools::version(&program)),
    ]
}

fn need_tools(app: &App) -> Result<()> {
    let missing: Vec<String> = tools(app)
        .into_iter()
        .filter_map(|(what, key, r)| Some(format!("{what}: {} ({key})", r.err()?)))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(Error::NoIda(format!(
        "matching two databases needs BinDiff and its BinExport plugin for IDA; missing: {}. Install them (docs/INSTALL.md, \"BinDiff and llvm-mc\"), or name where they are: `rda cfg set KEY PATH`",
        missing.join("; ")
    )))
}

/// A directory of this run's, gone with it.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What tells a database's functions and names from another state's: its
/// save, while the database in memory is that save (or none is), else the
/// IDA process's own count of changes.
fn state(app: &App, sessions: &mut Sessions, db: &Db) -> Result<Json> {
    if crate::nexus::find(&db.idb)?.is_none() {
        return Ok(store::save_stamp(&db.idb).unwrap_or(Json::Null));
    }
    Ok(revision(app, sessions, db)?["state"].take())
}

/// An open database's `state`, and its `count` of changes.
fn revision(app: &App, sessions: &mut Sessions, db: &Db) -> Result<Json> {
    let mut r = sessions
        .get_db(app, db)?
        .call("revision", json!({}), None)?;
    Ok(r.value["data"].take())
}

/// `<cache>/rda/diff/<key>-<key>/`: the last result of this pair, in this
/// order; of some `images` alone, in a folder of its own.
fn folder(here: &Db, there: &Db, images: &[String]) -> PathBuf {
    let key = |db: &Db| crate::nexus::idb_key(&db.idb);
    let mut name = format!("{}-{}", key(here), key(there));
    if !images.is_empty() {
        name += &format!("-{}", crate::nexus::idb_key(Path::new(&images.join("\n"))));
    }
    crate::pkg::cache_dir().join("diff").join(name)
}

/// The images either database was opened for, as its segments name them:
/// what of two caches' databases is worth matching unasked (each holds
/// the kernel, or libraries, beside them). None: they hold no images.
pub fn opened(here: &Db, there: &Db) -> Vec<String> {
    let mut out: Vec<String> = [here, there]
        .into_iter()
        .flat_map(store::opened_images)
        .map(|i| crate::dsc::short(&i).to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The functions of `here` matched with `there`'s (`images`: only those
/// images', of two caches' databases): what the last run on this pair
/// found while neither database changed, else found now.
pub fn pair(
    app: &App,
    sessions: &mut Sessions,
    here: &Db,
    there: &Db,
    images: &[String],
) -> Result<Pair> {
    let dir = folder(here, there, images);
    // what else a result rests on: the package (its passes, the hashes)
    let by = json!([
        crate::pkg::module(),
        app.config.text("diff.binexport"),
        app.config.text("diff.bindiff"),
        images
    ]);
    let states = [state(app, sessions, here)?, state(app, sessions, there)?];
    if !states.iter().any(Json::is_null)
        && let Some(p) = read(&dir, &states, &by)
    {
        return Ok(p);
    }
    need_tools(app)?;
    // a first open and the passes a new rda runs come before the exports
    for db in [here, there] {
        let s = sessions.get_db(app, db)?;
        s.call("fn_code", json!({"of": []}), Some(s.opts.open_timeout))?;
    }
    let before = [
        revision(app, sessions, here)?,
        revision(app, sessions, there)?,
    ];
    let p = find(
        app,
        sessions,
        here,
        there,
        images,
        [&before[0]["state"], &before[1]["state"]],
    )?;
    let after = [
        revision(app, sessions, here)?,
        revision(app, sessions, there)?,
    ];
    // another command's change in between: what was read may be from before it
    let same = (0..2).all(|i| before[i]["count"] == after[i]["count"]);
    let states = after.map(|mut r| r["state"].take());
    if same && !states.iter().any(Json::is_null) {
        let meta = json!({"idb": here.idb, "stamp": states[0], "other": there.idb, "other_stamp": states[1], "by": by});
        write(&dir, &meta, &p);
    }
    Ok(p)
}

fn read(dir: &Path, states: &[Json; 2], by: &Json) -> Option<Pair> {
    let load = |name: &str| -> Option<Json> {
        serde_json::from_slice(&std::fs::read(dir.join(name)).ok()?).ok()
    };
    let meta = load("meta.json")?;
    if meta["stamp"] != states[0] || meta["other_stamp"] != states[1] || meta["by"] != *by {
        return None;
    }
    let v = load(meta["part"].as_str()?)?;
    let items = |v: &Json| -> Option<Items> {
        v.as_array()?
            .iter()
            .map(|i| {
                Some((
                    i[0].as_u64()?,
                    Item {
                        name: i[1].as_str()?.to_string(),
                        import: i[2].as_bool()?,
                        image: i[3].as_str().map(str::to_string),
                        symbol: i[4].as_str().map(str::to_string),
                    },
                ))
            })
            .collect()
    };
    let steps = v["steps"].as_array()?;
    let matches = v["matches"]
        .as_array()?
        .iter()
        .map(|m| {
            Some(Match {
                a: m[0].as_u64()?,
                b: m[1].as_u64()?,
                similarity: m[2].as_f64()?,
                confidence: m[3].as_f64()?,
                step: steps
                    .get(usize::try_from(m[4].as_u64()?).ok()?)?
                    .as_str()?
                    .to_string(),
                changed: m[5].as_bool()?,
                numbers: m[9].as_bool()?, // none: found again
                renamed: m[7].as_bool()?,
                symbol: m[8].as_str().map(str::to_string),
                runs: m[6]
                    .as_array()?
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .map(|[a, b, c]| Some((a.as_u64()?, b.as_u64()?, c.as_u64()?)))
                    .collect::<Option<_>>()?,
            })
        })
        .collect::<Option<_>>()?;
    Some(Pair {
        matches,
        here: items(&v["here"])?,
        there: items(&v["there"])?,
    })
}

/// Keeps `p` for the next run on the pair. One that can't be kept is found
/// again.
fn write(dir: &Path, meta: &Json, p: &Pair) {
    let mut steps: Vec<&str> = Vec::new();
    let matches: Vec<Json> = p
        .matches
        .iter()
        .map(|m| {
            let step = steps.iter().position(|s| *s == m.step).unwrap_or_else(|| {
                steps.push(&m.step);
                steps.len() - 1
            });
            let runs: Vec<u64> = m.runs.iter().flat_map(|r| [r.0, r.1, r.2]).collect();
            json!([
                m.a,
                m.b,
                m.similarity,
                m.confidence,
                step,
                m.changed,
                runs,
                m.renamed,
                m.symbol,
                m.numbers
            ])
        })
        .collect();
    let items = |m: &Items| -> Vec<Json> {
        m.iter()
            .map(|(a, i)| json!([a, i.name, i.import, i.image, i.symbol]))
            .collect()
    };
    let v = json!({"steps": steps, "matches": matches, "here": items(&p.here), "there": items(&p.there)});
    // the record last, naming its part: two runs at once each write a whole one
    let part = format!("{}.json", std::process::id());
    let mut meta = meta.clone();
    meta["part"] = json!(part);
    let put = |name: &str, v: &Json| -> std::io::Result<()> {
        let tmp = dir.join(format!("{name}.tmp-{}", std::process::id()));
        std::fs::write(&tmp, v.to_string())?;
        std::fs::rename(&tmp, dir.join(name))
    };
    let old = std::fs::read_dir(dir)
        .map(|d| d.flatten().map(|e| e.path()).collect::<Vec<_>>())
        .unwrap_or_default();
    if std::fs::create_dir_all(dir).is_ok()
        && put(&part, &v).is_ok()
        && put("meta.json", &meta).is_ok()
    {
        for f in old {
            if f.file_name()
                .is_some_and(|n| n != "meta.json" && n != part.as_str())
            {
                let _ = std::fs::remove_file(f);
            }
        }
    }
}

/// Each database's functions and imports (`images`: of those alone, in a
/// cache's; one of a single binary, which may be one of them, has none):
/// BinExport exports the imports too, and theirs name their matches.
fn items(s: &Session, images: &[String]) -> Result<Items> {
    let mut out = Items::new();
    for (cmd, import) in [("sym_ls", true), ("fn_ls", false)] {
        let r = s.call(cmd, json!({"limit": 0}), None)?;
        for f in r.value["rows"].as_array().into_iter().flatten() {
            if import && f["kind"] != "import" {
                continue;
            }
            let image = f["image"].as_str();
            if let (Some(a), Some(n)) = (
                f["address"]
                    .as_str()
                    .and_then(|a| u64::from_str_radix(a, 16).ok()),
                f["name"].as_str(),
            ) {
                // an import IDA made a function too stays one
                out.entry(a).or_insert_with(|| Item {
                    name: n.to_string(),
                    import,
                    image: image.map(str::to_string),
                    symbol: f["mangled"].as_str().filter(|_| import).map(str::to_string),
                });
            }
        }
    }
    if out.values().any(|i| i.image.is_some()) {
        let asked = |i: &Item| i.image.as_ref().is_some_and(|i| images.contains(i));
        out.retain(|_, i| images.is_empty() || asked(i) || i.import);
    }
    Ok(out)
}

/// The functions with a symbol, not a name made from an address: as the
/// file has it (mangled).
fn symbols(s: &Session) -> Result<HashMap<u64, String>> {
    let r = s.call("fn_symbols", json!({}), None)?;
    Ok(r.value["data"].as_array().map_or_default(|v| {
        v.iter()
            .filter_map(|x| Some((x[0].as_u64()?, x[1].as_str()?.to_string())))
            .collect()
    }))
}

/// Each function's instructions: (address, a hash with addresses masked).
fn code(s: &Session, of: impl Iterator<Item = u64>) -> Result<HashMap<u64, Vec<(u64, u64)>>> {
    let of: Vec<u64> = of.collect();
    let r = s.call("fn_code", json!({"of": of}), Some(s.opts.open_timeout))?;
    Ok(of
        .iter()
        .zip(r.value["data"].as_array().into_iter().flatten())
        .map(|(f, v)| {
            let each = v.as_array().map_or_default(|v| {
                v.iter()
                    .filter_map(|x| Some((x[0].as_u64()?, x[1].as_u64()?)))
                    .collect()
            });
            (*f, each)
        })
        .collect())
}

/// `a` is a function or an import of the images compared.
fn within(items: &Items, images: &[String], a: u64) -> bool {
    items.get(&a).is_some_and(|i| !i.outside(images))
}

/// Writes to `path` the export `file` with the code of `items` alone:
/// BinExport takes no part of a database, and BinDiff matches every
/// function it has.
fn cut(path: &Path, file: &[u8], items: &Items, images: &[String]) -> Result<()> {
    let bad = |e: String| Error::Other(format!("{}: {e}", path.display()));
    let (out, _) = crate::binexport::keep(file, |a| within(items, images, a))
        .ok_or_else(|| bad("not what BinExport writes".into()))?;
    std::fs::write(path, out).map_err(|e| bad(e.to_string()))
}

/// BinExport's file of `db` at `path`, and its bytes. Of a cache's
/// database (`state`: what tells its state from another) it is kept,
/// compressed, for the next images matched: it holds them all, and takes
/// IDA half a minute.
fn exported(app: &App, s: &Session, db: &Db, state: Option<&Json>, path: &Path) -> Result<Vec<u8>> {
    use std::io::{Read, Write};
    let bad = |e: std::io::Error| Error::Other(format!("{}: {e}", path.display()));
    let plugin = app.config.text("diff.binexport");
    let made = std::fs::metadata(&plugin).ok().and_then(|m| {
        let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH);
        Some(json!([plugin, m.len(), t.ok()?.as_secs()]))
    });
    let dir = crate::pkg::cache_dir()
        .join(EXPORTS)
        .join(crate::nexus::idb_key(&db.idb));
    let meta =
        state.map(|state| json!({"idb": db.idb, "stamp": state, "by": made, "part": "export.z"}));
    if let Some(meta) = &meta
        && std::fs::read(dir.join("meta.json"))
            .is_ok_and(|b| serde_json::from_slice::<Json>(&b).is_ok_and(|m| m == *meta))
        && let Ok(f) = std::fs::File::open(dir.join("export.z"))
    {
        let mut out = Vec::new();
        if flate2::read::ZlibDecoder::new(f)
            .read_to_end(&mut out)
            .is_ok()
        {
            return Ok(out);
        }
    }
    session::note(
        app.cli.quiet,
        &format!("exporting {} (BinExport)", db.name()),
    );
    s.call(
        "binexport",
        json!({"path": path.display().to_string(), "plugin": plugin}),
        Some(s.opts.open_timeout),
    )?;
    let out = std::fs::read(path).map_err(bad)?;
    if let Some(meta) = meta {
        // the record goes first and comes last: a write that stops leaves none
        let keep = || -> std::io::Result<()> {
            std::fs::create_dir_all(&dir)?;
            let _ = std::fs::remove_file(dir.join("meta.json"));
            let tmp = dir.join(format!("export.tmp-{}", std::process::id()));
            let mut z = flate2::write::ZlibEncoder::new(
                std::fs::File::create(&tmp)?,
                flate2::Compression::fast(),
            );
            z.write_all(&out)?;
            z.finish()?;
            std::fs::rename(&tmp, dir.join("export.z"))?;
            std::fs::write(dir.join("meta.json"), meta.to_string())
        };
        if keep().is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    Ok(out)
}

/// The folder of the exports kept, in rda's cache.
pub const EXPORTS: &str = "export";

fn find(
    app: &App,
    sessions: &mut Sessions,
    here: &Db,
    there: &Db,
    images: &[String],
    states: [&Json; 2],
) -> Result<Pair> {
    let ia = items(sessions.get_db(app, here)?, images)?;
    let ib = items(sessions.get_db(app, there)?, images)?;
    for (items, db) in [(&ia, here), (&ib, there)] {
        if !images.is_empty() && items.values().all(|i| i.outside(images)) {
            return Err(Error::Usage(format!(
                "{} has no function of {}: `rda -d {} info --fields images` lists its images",
                db.name(),
                images.join(" or "),
                session::shell_word(&db.idb.display().to_string())
            )));
        }
    }
    let dir = Scratch(
        crate::pkg::cache_dir()
            .join("diff")
            .join(format!("run-{}", std::process::id())),
    );
    let dir = &dir.0;
    std::fs::create_dir_all(dir).map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
    let mut files = Vec::new();
    for (db, items, state, name) in [
        (here, &ia, states[0], "primary"),
        (there, &ib, states[1], "secondary"),
    ] {
        let path = dir.join(format!("{name}.BinExport"));
        let cache = !images.is_empty() && items.values().any(|i| i.image.is_some());
        let state = Some(state).filter(|s| cache && !s.is_null());
        let file = exported(app, sessions.get_db(app, db)?, db, state, &path)?;
        if !images.is_empty() {
            cut(&path, &file, items, images)?;
        }
        files.push(path);
    }
    let bindiff = app.config.text("diff.bindiff");
    let out = Command::new(&bindiff)
        .args(["--output_format", "log", "--logo=false", "--output_dir"])
        .arg(dir)
        .args(&files)
        .output()
        .map_err(|e| Error::NoIda(format!("cannot run {bindiff}: {e}")))?;
    if !out.status.success() {
        return Err(Error::Other(format!(
            "bindiff failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let log = std::fs::read_dir(dir)
        .ok()
        .and_then(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .find(|p| p.extension().is_some_and(|x| x == "results"))
        })
        .ok_or_else(|| Error::Other("bindiff wrote no results".into()))?;
    let text = std::fs::read(&log).map_err(|e| Error::Other(format!("{}: {e}", log.display())))?;
    let mut matches = parse_log(&String::from_utf8_lossy(&text));
    // a symbol both have is the same function, whatever BinDiff made of it
    let mut sa = symbols(sessions.get_db(app, here)?)?;
    let mut sb = symbols(sessions.get_db(app, there)?)?;
    if !images.is_empty() {
        sa.retain(|a, _| within(&ia, images, *a));
        sb.retain(|b, _| within(&ib, images, *b));
        matches.retain(|m| within(&ia, images, m.a) && within(&ib, images, m.b));
    }
    let pairs = by_symbol(&sa, &sb);
    let have: HashSet<(u64, u64)> = matches.iter().map(|m| (m.a, m.b)).collect();
    let new: Vec<(u64, u64)> = pairs
        .iter()
        .copied()
        .filter(|p| !have.contains(p))
        .collect();
    let (ta, tb): (HashSet<u64>, HashSet<u64>) = new.iter().copied().unzip();
    matches.retain(|m| !ta.contains(&m.a) && !tb.contains(&m.b));
    let ca = code(sessions.get_db(app, here)?, new.iter().map(|p| p.0))?;
    let cb = code(sessions.get_db(app, there)?, new.iter().map(|p| p.1))?;
    let none = Vec::new();
    for (a, b) in new {
        let (x, y) = (ca.get(&a).unwrap_or(&none), cb.get(&b).unwrap_or(&none));
        let same = align(x, y);
        #[allow(clippy::cast_precision_loss)] // instructions of one function
        let similarity = if x.is_empty() && y.is_empty() {
            1.0
        } else {
            2.0 * same.len() as f64 / (x.len() + y.len()) as f64
        };
        matches.push(Match {
            a,
            b,
            similarity,
            confidence: 1.0,
            step: SYMBOL.into(),
            changed: false,
            numbers: false,
            renamed: false,
            symbol: None, // set below, as every match's
            runs: runs(same),
        });
    }
    matches.sort_by_key(|m| m.a);
    for m in &mut matches {
        let (x, y) = (sa.get(&m.a), sb.get(&m.b));
        m.symbol = y.cloned();
        m.renamed = x
            .zip(y)
            .is_some_and(|(x, y)| symbol_key(x) != symbol_key(y));
    }
    // BinDiff's similarity reads the instructions' kinds: a changed constant
    // keeps 1.0. The code itself, addresses masked, says whether it changed.
    let hashes = |s: &Session, addrs: Vec<String>| -> Result<HashMap<String, [String; 2]>> {
        let r = s.call(
            "fn_hashes",
            json!({"addrs": addrs}),
            Some(s.opts.open_timeout),
        )?;
        Ok(r.value["data"].as_object().map_or_default(|m| {
            m.iter()
                .filter_map(|(k, v)| {
                    let hash = |i: usize| v[i].as_str().map(str::to_string);
                    Some((k.clone(), [hash(0)?, hash(1)?]))
                })
                .collect()
        }))
    };
    let alike: Vec<&Match> = matches.iter().filter(|m| m.similarity >= 1.0).collect();
    let ha = hashes(
        sessions.get_db(app, here)?,
        alike.iter().map(|m| format!("{:08x}", m.a)).collect(),
    )?;
    let hb = hashes(
        sessions.get_db(app, there)?,
        alike.iter().map(|m| format!("{:08x}", m.b)).collect(),
    )?;
    for m in &mut matches {
        let hashes = ha
            .get(&format!("{:08x}", m.a))
            .zip(hb.get(&format!("{:08x}", m.b)));
        m.changed = m.similarity < 1.0 || hashes.is_some_and(|(x, y)| x[0] != y[0]);
        m.numbers = m.changed && hashes.is_some_and(|(x, y)| x[1] == y[1]);
    }
    Ok(Pair {
        matches,
        here: ia,
        there: ib,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines() {
        let log = "hello\nhello2\n\n --------- matched 2 of 1/1 (1/1) ------------ \n\
            00401000\t00401000\t1\t0.99\t0.24\t0.24\t0\t0\tfunction: name hash matching\t\".init_proc\"\t\".init_proc\"\n\
            \t3\t3\t3\n\
            \t00401000\t00401000\tbasicBlock: edges prime product\n\
            00401020\t00402020\t0.5\t0.25\t0\t0\t0\t0\tfunction: MD index matching (flowgraph MD index, top down)\t\"sub_401020\"\t\"sub_402020\"\n";
        let m = parse_log(log);
        assert_eq!(m.len(), 2);
        assert_eq!((m[1].a, m[1].b), (0x401020, 0x402020));
        assert!((m[1].similarity - 0.5).abs() < 1e-9 && (m[1].confidence - 0.25).abs() < 1e-9);
        assert_eq!(m[0].step, "name hash matching");
    }

    #[test]
    fn virtual_methods_move_by_discriminator() {
        let m = |a, b, confidence, changed| Match {
            a,
            b,
            similarity: 0.5,
            confidence,
            step: "MD index matching".into(),
            changed,
            numbers: false,
            renamed: false,
            symbol: None,
            runs: Vec::new(),
        };
        let k = |f, c: &str, d| (f, c.to_string(), d);
        // BinDiff: submit (4) to flush (4), changed; reset (0x14) to reset
        // (0x40) the same; a third method (0x20) to 0x50 the same
        let matches = [
            m(4, 4, 0.95, true),
            m(0x14, 0x40, 0.99, false),
            m(0x20, 0x50, 0.99, false),
        ];
        let here = [
            k(4, "Ring", 0x5a17),
            k(0x14, "Ring", 0x7c03),
            k(0x20, "Ring", 0x1111),
        ];
        let there = [
            k(4, "Ring", 0x1e2d),
            k(0xc, "Ring", 0x5a17),
            k(0x40, "Ring", 0x7c03),
            k(0x60, "Ring", 0x1111), // BinDiff's same code wins
        ];
        let (map, n) = moves(&matches, &here, &there);
        assert_eq!(
            map,
            [(4, 0xc, false), (0x14, 0x40, true), (0x20, 0x50, true)]
        );
        assert_eq!(n, 1);
        // a discriminator two methods of the class share matches neither
        let twice = [k(4, "Ring", 0x5a17), k(8, "Ring", 0x5a17)];
        assert_eq!(moves(&[], &twice, &[k(0xc, "Ring", 0x5a17)]), (vec![], 0));
    }

    #[test]
    fn instructions_by_their_runs() {
        // compute, whose fourth instruction is one byte longer there, and
        // one more after it that BinDiff matched to nothing (0x9)
        let log = " --------- matched 1 of 1/1 (1/1) ------------ \n\
            00001000\t00002000\t0.7\t0.98\t0\t0\t0\t0\tfunction: name hash matching\t\"c\"\t\"c\"\n\
            \t1\t1\t1\n\
            \t00001000\t00002000\tbasicBlock: call reference matching\n\
            \t\t5\t5\t6\n\
            \t\t00001000\t00002000\n\
            \t\t00001001\t00002001\n\
            \t\t00001004\t00002004\n\
            \t\t0000100C\t0000200F\n\
            \t\t0000100F\t00002012\n";
        let m = &parse_log(log)[0];
        assert_eq!(m.runs, [(0x1000, 0x1004, 0x2000), (0x100c, 0x100f, 0x200f)]);
        assert_eq!(m.instruction(0x1001), Some(0x2001));
        assert_eq!(m.instruction(0x100f), Some(0x2012));
        assert_eq!((m.instruction(0x1009), m.near(0x1009)), (None, 0x2004));
        assert_eq!((m.instruction(0xfff), m.near(0xfff)), (None, 0x2000));
    }

    #[test]
    fn functions_by_their_symbols() {
        let names = |v: &[(u64, &str)]| -> HashMap<u64, String> {
            v.iter().map(|(a, n)| (*a, (*n).to_string())).collect()
        };
        let here = names(&[
            (1, "_main"),
            (2, "__ZN1A1fEv.4105"),
            (3, "__ZN1A1gEv.17"), // two copies here: neither
            (4, "__ZN1A1gEv.18"),
            (5, "_gone"),
        ]);
        let there = names(&[
            (0x10, "_main"),
            (0x20, "__ZN1A1fEv.991"),
            (0x30, "__ZN1A1gEv.4"),
            (0x50, "_new"),
        ]);
        assert_eq!(by_symbol(&here, &there), [(1, 0x10), (2, 0x20)]);
        assert_eq!(symbol_key("v1.2.x"), "v1.2.x");
    }

    #[test]
    fn instructions_aligned() {
        let at = |base: u64, code: &str| -> Vec<(u64, u64)> {
            (0u64..)
                .zip(code.bytes())
                .map(|(i, c)| (base + 4 * i, u64::from(c)))
                .collect()
        };
        let pairs = |a: &str, b: &str| -> Vec<(u64, u64)> {
            align(&at(0, a), &at(0, b))
                .iter()
                .map(|(x, y)| (x / 4, y / 4))
                .collect()
        };
        let each = |v: &[(std::ops::Range<u64>, u64)]| -> Vec<(u64, u64)> {
            v.iter()
                .flat_map(|(r, to)| r.clone().map(move |i| (i, i + *to)))
                .collect()
        };
        assert_eq!(pairs("abcdef", "abcdef"), each(&[(0..6, 0)]));
        // two more there, one here changed
        assert_eq!(
            pairs("abcdefghijk", "abcXYdefgZijk"),
            each(&[(0..3, 0), (3..7, 2), (8..11, 2)])
        );
        // short ones: the start and the end alone
        assert_eq!(pairs("abz", "acz"), [(0, 0), (2, 2)]);
        assert_eq!(pairs("", "abc"), []);
        assert_eq!(pairs("aaaaaaaa", "aaaa"), each(&[(0..4, 0)]));
    }

    #[test]
    fn a_pair_kept_and_read_back() {
        let item = |name: &str, import, image: Option<&str>| Item {
            name: name.into(),
            import,
            image: image.map(Into::into),
            symbol: import.then(|| format!("_{name}")),
        };
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("key");
        let p = Pair {
            matches: parse_log(
                " --------- matched 1 of 1/1 (1/1) ------------ \n\
                fffffe0000001000\tfffffe0000002000\t0.123456789\t0.98\t0\t0\t0\t0\tfunction: s\t\"c\"\t\"c\"\n\
                \t\tfffffe0000001000\tfffffe0000002000\n",
            ),
            here: [(1, item("a \"b\"", false, None))].into(),
            there: [(2, item("printf", true, Some("com.apple.kernel")))].into(),
        };
        let (states, by) = ([json!([1, 2, 3]), json!(["x", 4])], json!("rda"));
        let meta = json!({"stamp": states[0], "other_stamp": states[1], "by": by});
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("older.json"), "{}").unwrap();
        write(&dir, &meta, &p);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            2,
            "the older one goes"
        );
        let q = read(&dir, &states, &by).unwrap();
        assert_eq!((q.here, q.there), (p.here, p.there));
        let (m, n) = (&p.matches[0], &q.matches[0]);
        assert_eq!((m.a, m.b, &m.step, &m.runs), (n.a, n.b, &n.step, &n.runs));
        assert!((m.similarity - n.similarity).abs() < 1e-12);
        // another state of either, or another rda: found again
        assert!(read(&dir, &[json!([1, 2, 4]), states[1].clone()], &by).is_none());
        assert!(read(&dir, &[states[0].clone(), json!(["x", 5])], &by).is_none());
        assert!(read(&dir, &states, &json!("newer")).is_none());
    }
}

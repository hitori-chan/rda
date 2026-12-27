//! Two programs matched, as `diff prog`, `diff addr` and `export --for`
//! read it, and as it is kept on disk.

use rustc_hash::FxHashSet as HashSet;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};

use super::align::Run;
use super::evidence::Step;
use super::fingerprint::{Function, Import, Program};
use super::matcher::matched;
use super::symbols::apart;

/// A function of one of the programs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub at: u64,
    pub name: String,
    /// The file's symbols, and a name someone gave it.
    pub symbols: Vec<String>,
    /// The symbol it only jumps to, in a library.
    pub import: Option<String>,
    /// Its name is one someone gave it.
    pub given: bool,
    /// The image that holds it, in a file of many (a kext, a library).
    pub image: Option<String>,
}

/// One program's side of the pair.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Side {
    pub program: String,
    pub sha256: String,
    /// What an address prints before its digits (`ram:`), if anything.
    pub prefix: String,
    /// By address.
    pub functions: Vec<Item>,
    pub imports: Vec<Import>,
    /// What images left out of this import.
    pub elsewhere: Vec<String>,
}

impl Side {
    fn new(p: &Program) -> Self {
        let item = |f: &Function| Item {
            at: f.at,
            name: f.name.clone(),
            symbols: f.symbols.clone(),
            import: f.import.clone(),
            given: f.given,
            image: f.image.clone(),
        };
        Self {
            program: p.name.clone(),
            sha256: p.sha256.clone(),
            prefix: p.prefix.clone(),
            functions: p.functions.iter().map(item).collect(),
            imports: p.imports.clone(),
            elsewhere: p.elsewhere.clone(),
        }
    }

    /// The imports `other` hasn't, by symbol.
    fn imports_alone<'a>(&'a self, other: &Self) -> BTreeMap<&'a str, &'a Import> {
        let theirs: HashSet<&str> = (other.imports.iter().map(|i| i.symbol.as_str()))
            .chain(other.elsewhere.iter().map(String::as_str))
            .collect();
        self.imports
            .iter()
            .map(|i| (i.symbol.as_str(), i))
            .filter(|(s, _)| !theirs.contains(s))
            .collect()
    }

    #[must_use]
    pub fn function(&self, at: u64) -> Option<&Item> {
        let i = self.functions.binary_search_by_key(&at, |f| f.at).ok()?;
        self.functions.get(i)
    }

    /// An address as it is printed.
    #[must_use]
    pub fn print(&self, at: u64) -> String {
        format!("{}{at:08x}", self.prefix)
    }

    /// The address a printed one is, in the space of this program's code.
    #[must_use]
    pub fn read(&self, printed: &str) -> Option<u64> {
        u64::from_str_radix(printed.strip_prefix(&self.prefix)?, 16).ok()
    }
}

/// One function matched: where it is in each, how it was found and how
/// sure that is, and what became of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Match {
    pub a: u64,
    pub b: u64,
    pub step: Step,
    /// The share of their instructions both have, addresses masked.
    pub similarity: f64,
    pub confidence: f64,
    pub changed: bool,
    /// It changed in numbers it moves into registers or memory alone.
    pub numbers: bool,
    /// Both have a symbol, and not the same: a rename, or a wrong match.
    pub renamed: bool,
    /// The instructions matched.
    pub runs: Vec<Run>,
}

impl Match {
    /// Less likely right than not: no address goes through it.
    #[must_use]
    pub fn weak(&self) -> bool {
        self.confidence < 0.5
    }

    /// Where the instruction at `at` is there.
    #[must_use]
    pub fn instruction(&self, at: u64) -> Option<u64> {
        let i = self.runs.partition_point(|r| r.0 <= at).checked_sub(1)?;
        let (first, last, there) = self.runs[i];
        (at <= last).then(|| there.wrapping_add(at - first))
    }

    /// The matched instruction nearest before `at`, there; the function's
    /// entry when none is.
    #[must_use]
    pub fn near(&self, at: u64) -> u64 {
        match self.runs.partition_point(|r| r.0 <= at).checked_sub(1) {
            None => self.b,
            Some(i) => {
                let (first, last, there) = self.runs[i];
                there.wrapping_add(last - first)
            }
        }
    }
}

/// Data matched: where it is here and there, and the share of the
/// references that say so.
pub type Data = (u64, u64, f64);

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Pair {
    pub here: Side,
    pub there: Side,
    /// By address here.
    pub matches: Vec<Match>,
    /// Data the matched code refers to in the same place, by address here.
    pub data: Vec<Data>,
}

/// What a pair comes to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub matched: usize,
    pub changed: usize,
    /// Of those changed, the ones that did in numbers alone.
    pub numbers: usize,
    pub weak: usize,
    pub here: usize,
    pub there: usize,
    /// The imports one side has alone.
    pub imports: [usize; 2],
}

impl Pair {
    #[must_use]
    pub fn new(a: &Program, b: &Program) -> Self {
        let m = matched(a, b);
        let mut matches: Vec<Match> = m
            .functions
            .into_iter()
            .map(|m| {
                let (f, g) = (&a.functions[m.a], &b.functions[m.b]);
                let changed = f.hash != g.hash;
                Match {
                    a: f.at,
                    b: g.at,
                    step: m.step,
                    similarity: m.similarity,
                    confidence: m.confidence,
                    changed,
                    numbers: changed && f.loose == g.loose,
                    renamed: apart(f, g),
                    runs: m.runs,
                }
            })
            .collect();
        matches.sort_by_key(|m| m.a);
        Self {
            here: Side::new(a),
            there: Side::new(b),
            matches,
            data: m.data,
        }
    }

    /// The match of the function at `at` here.
    #[must_use]
    pub fn of(&self, at: u64) -> Option<&Match> {
        let i = self.matches.binary_search_by_key(&at, |m| m.a).ok()?;
        self.matches.get(i)
    }

    /// The data at `at` here.
    #[must_use]
    pub fn data(&self, at: u64) -> Option<&Data> {
        let i = self.data.binary_search_by_key(&at, |d| d.0).ok()?;
        self.data.get(i)
    }

    #[must_use]
    pub fn counts(&self) -> Counts {
        let n = |f: fn(&Match) -> bool| self.matches.iter().filter(|m| f(m)).count();
        Counts {
            matched: self.matches.len(),
            changed: n(|m| m.changed),
            numbers: n(|m| m.numbers),
            weak: n(Match::weak),
            here: self.here.functions.len() - self.matches.len(),
            there: self.there.functions.len() - self.matches.len(),
            imports: [
                self.here.imports_alone(&self.there).len(),
                self.there.imports_alone(&self.here).len(),
            ],
        }
    }

    /// A row for each function of either: those of one alone first (and
    /// the imports one has alone), then the changed, those in numbers alone
    /// last, the least alike first.
    #[must_use]
    pub fn rows(&self) -> Vec<Json> {
        let name = |s: &Side, at: u64| s.function(at).map(|f| f.name.clone());
        let image = |s: &Side, at: u64| s.function(at).and_then(|f| f.image.clone());
        let (ta, tb): (HashSet<u64>, HashSet<u64>) =
            self.matches.iter().map(|m| (m.a, m.b)).unzip();
        let mut rows = Vec::with_capacity(self.here.functions.len());
        for (side, other, matched, only, name, address) in [
            (&self.here, &self.there, &ta, "this", "name", "address"),
            (
                &self.there,
                &self.here,
                &tb,
                "other",
                "other",
                "other_address",
            ),
        ] {
            let mut imports = side.imports_alone(other);
            for f in side.functions.iter().filter(|f| !matched.contains(&f.at)) {
                let mut r = json!({name: f.name, address: side.print(f.at), "image": f.image, "only": only});
                if let Some(i) = &f.import
                    && imports.remove(i.as_str()).is_some()
                {
                    r["import"] = json!(true);
                }
                rows.push(lean(r));
            }
            // Those no function here jumps to: data, and calls through a pointer.
            for i in imports.values() {
                let at = i.at.map(|at| side.print(at));
                rows.push(lean(json!({name: i.name, address: at, "image": i.image, "only": only, "import": true})));
            }
        }
        let mut order: Vec<&Match> = self.matches.iter().collect();
        order.sort_by(|x, y| {
            (!x.changed, x.numbers)
                .cmp(&(!y.changed, y.numbers))
                .then(x.similarity.total_cmp(&y.similarity))
        });
        let flag = |b: bool| b.then_some(true);
        rows.extend(order.into_iter().map(|m| {
            lean(json!({
                "name": name(&self.here, m.a),
                "address": self.here.print(m.a),
                "image": image(&self.here, m.a).or_else(|| image(&self.there, m.b)),
                "other": name(&self.there, m.b),
                "other_address": self.there.print(m.b),
                "similarity": round(m.similarity),
                "confidence": round(m.confidence),
                "changed": flag(m.changed),
                "numbers": flag(m.numbers),
                "renamed": flag(m.renamed),
                "step": m.step.name(),
            }))
        }));
        rows
    }
}

/// A row without the fields it has nothing for: a filter's `changed` alone
/// asks for the rows that have the field.
#[must_use]
pub fn lean(mut row: Json) -> Json {
    if let Json::Object(fields) = &mut row {
        fields.retain(|_, v| !v.is_null());
    }
    row
}

/// A similarity or a confidence, to three places: 1 only for what is whole.
#[must_use]
pub fn round(v: f64) -> f64 {
    if v >= 1.0 {
        1.0
    } else {
        ((v * 1000.0).round() / 1000.0).min(0.999)
    }
}

//! Two kernelcaches compared image by image, from the files alone: which
//! of the kernel and its kexts another build changed, and which of their
//! functions. `LC_FUNCTION_STARTS` bounds the functions, the symbol tables
//! name them, and a function is its instructions with what a link places
//! (addresses) masked.

mod cache;
mod code;
mod program;
mod rows;

pub use cache::{Cache, Function};
pub use rows::{Images, functions, images};

use crate::matching::fingerprint::Program;
use crate::matching::matcher::matched_from;
use code::{branch, number};
use rustc_hash::{FxHashMap as HashMap, FxHashSet as HashSet};
use std::collections::BTreeSet;
use std::hash::Hash;
use std::io::Result;
use std::path::Path;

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

/// A function that differs from its match.
#[derive(Debug)]
pub struct Changed {
    pub here: Function,
    pub there: Function,
    pub how: Change,
    /// How sure the match is, when neither a symbol nor the code says it.
    pub confidence: Option<f64>,
}

/// An image's functions in both, paired.
#[derive(Debug, Default)]
pub struct Compared {
    /// Those that differ.
    pub changed: Vec<Changed>,
    pub only_a: Vec<Function>,
    pub only_b: Vec<Function>,
    /// How many are the same.
    pub same: usize,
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
        let mut count: HashMap<u32, i32> = HashMap::default();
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

/// The functions of the image `name` in two builds, paired.
#[must_use]
pub fn compare(a: &Cache, b: &Cache, name: &str) -> Compared {
    let mut p = Pairs::new(a.functions(name), b.functions(name));
    if p.open() > 0 {
        p.matched(&a.program(name), &b.program(name));
    }
    p.done()
}

/// How many functions a key has on each side, for `Pairs::alike` to pair
/// them in order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Count {
    One,
    Equal,
    Any,
}

/// A match under this is a guess: `diff prog` marks it, no address goes
/// through it, and here it is none.
const SURE: f64 = 0.5;

/// An image's functions in two builds, on the way to being paired.
struct Pairs {
    a: Vec<Function>,
    b: Vec<Function>,
    /// For each of `a`, which of `b` it is; how sure, if only alike.
    to: Vec<Option<(usize, Option<f64>)>>,
    taken: Vec<bool>,
    /// The symbols both have, as `Function::key` has them.
    both: HashSet<String>,
}

impl Pairs {
    /// Those told by a symbol, or by code that no other function has.
    fn new(a: Vec<Function>, b: Vec<Function>) -> Self {
        let keys = |f: &[Function]| -> HashSet<String> {
            f.iter().filter_map(|f| f.key.clone()).collect()
        };
        let mut p = Self {
            both: keys(&a).intersection(&keys(&b)).cloned().collect(),
            to: vec![None; a.len()],
            taken: vec![false; b.len()],
            a,
            b,
        };
        p.take(p.alike(Count::One, |f| f.key.as_ref().map(|k| (k, &f.words))));
        // the compiler numbers a function's cold parts, in order
        p.take(p.alike(Count::Equal, |f| {
            f.name.as_ref().filter(|n| n.contains(".cold."))
        }));
        p.take(p.alike(Count::One, |f| f.key.as_ref()));
        p.take(p.code(Count::One));
        p
    }

    /// Pairs of the same code. A symbol both have tells its own function:
    /// another's of that code is a copy at most.
    fn code(&self, count: Count) -> Vec<(usize, usize)> {
        self.alike(count, |f| {
            let told = f.key.as_ref().filter(|k| self.both.contains(*k));
            Some((told, &f.words, &f.calls))
        })
    }

    /// How many more pairs there can be.
    fn open(&self) -> usize {
        let paired = self.to.iter().flatten().count();
        self.a.len().min(self.b.len()) - paired
    }

    /// Pairs, by all else the two fingerprints tell, what is left; then those
    /// of one symbol, and, in order, copies of the same code.
    fn matched(&mut self, a: &Program, b: &Program) {
        let known: Vec<(usize, usize)> = (self.to.iter().enumerate())
            .filter_map(|(i, j)| Some((i, (*j)?.0)))
            .collect();
        for m in matched_from(a, b, &known).functions {
            if self.to[m.a].is_none() && !self.taken[m.b] && m.confidence >= SURE {
                self.to[m.a] = Some((m.b, Some(m.confidence)));
                self.taken[m.b] = true;
            }
        }
        self.namesakes();
        self.take(self.code(Count::Any));
    }

    /// Pairs the functions left of a symbol that as many have in both (each
    /// file's own `init`), the most alike first.
    fn namesakes(&mut self) {
        for (here, there) in self.left(Count::Equal, |f| f.key.as_ref()) {
            let one =
                |of: &[Function], at: &[usize]| at.iter().all(|&i| of[i].words == of[at[0]].words);
            // copies on a side: the one is as good as the other
            let sure = one(&self.a, &here) || one(&self.b, &there);
            let mut all: Vec<(f64, usize, usize)> = (here.iter())
                .flat_map(|&i| there.iter().map(move |&j| (i, j)))
                .map(|(i, j)| (self.a[i].similarity(&self.b[j]), i, j))
                .filter(|(alike, ..)| sure || *alike >= SURE)
                .collect();
            all.sort_by(|x, y| y.0.total_cmp(&x.0).then((x.1, x.2).cmp(&(y.1, y.2))));
            for (alike, i, j) in all {
                if self.to[i].is_none() && !self.taken[j] {
                    self.to[i] = Some((j, (!sure).then_some(alike)));
                    self.taken[j] = true;
                }
            }
        }
    }

    /// Pairs, in order, the functions left that have the same `key`, when
    /// as many as `count` says do.
    fn alike<'a, K: Eq + Hash>(
        &'a self,
        count: Count,
        key: impl Fn(&'a Function) -> Option<K>,
    ) -> Vec<(usize, usize)> {
        (self.left(count, key).into_iter())
            .flat_map(|(here, there)| here.into_iter().zip(there))
            .collect()
    }

    fn take(&mut self, pairs: Vec<(usize, usize)>) {
        for (i, j) in pairs {
            self.to[i] = Some((j, None));
            self.taken[j] = true;
        }
    }

    /// The functions left, here and there, by `key`, where as many as
    /// `count` says have it.
    fn left<'a, K: Eq + Hash>(
        &'a self,
        count: Count,
        key: impl Fn(&'a Function) -> Option<K>,
    ) -> Vec<(Vec<usize>, Vec<usize>)> {
        let mut left: HashMap<K, (Vec<usize>, Vec<usize>)> = HashMap::default();
        for (i, f) in self.a.iter().enumerate() {
            if self.to[i].is_none()
                && let Some(k) = key(f)
            {
                left.entry(k).or_default().0.push(i);
            }
        }
        for (j, f) in self.b.iter().enumerate() {
            if !self.taken[j]
                && let Some(here) = key(f).and_then(|k| left.get_mut(&k))
            {
                here.1.push(j);
            }
        }
        (left.into_values())
            .filter(|(here, there)| match count {
                Count::One => here.len() == 1 && there.len() == 1,
                Count::Equal => here.len() == there.len(),
                Count::Any => true,
            })
            .collect()
    }

    fn done(self) -> Compared {
        let mut out = Compared::default();
        let mut there: Vec<Option<Function>> = self.b.into_iter().map(Some).collect();
        for (here, to) in self.a.into_iter().zip(self.to) {
            let Some((there, confidence)) = to.and_then(|(j, sure)| Some((there[j].take()?, sure)))
            else {
                out.only_a.push(here);
                continue;
            };
            match here.change(&there) {
                None => out.same += 1,
                Some(how) => out.changed.push(Changed {
                    here,
                    there,
                    how,
                    confidence,
                }),
            }
        }
        out.only_b = there.into_iter().flatten().collect();
        out
    }
}

/// The images that either has, by name.
#[must_use]
pub fn either<'a>(a: &'a Cache, b: &'a Cache) -> Vec<&'a str> {
    let all: BTreeSet<&str> = a.images().chain(b.images()).collect();
    all.into_iter().collect()
}

/// Two kernelcache files, read at once.
pub fn read(a: &Path, b: &Path) -> Result<(Cache, Cache)> {
    std::thread::scope(|s| {
        let a = s.spawn(|| Cache::read(a));
        let b = Cache::read(b);
        Ok((
            a.join().unwrap_or_else(|e| std::panic::resume_unwind(e))?,
            b?,
        ))
    })
}

#[cfg(test)]
mod tests;

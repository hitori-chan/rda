//! The functions tables and vtables hold at the same place.

use rustc_hash::FxHashMap as HashMap;

use super::side::Side;
use super::{Matcher, Taken};
use crate::matching::align;
use crate::matching::evidence::{Step, Votes, vote};
use crate::matching::fingerprint::{Program, Vtable};
use crate::matching::symbols::apart;

/// How sure a pair is that one discriminator signs in both vtables of a
/// class.
const SIGNED: f64 = 0.95;

/// Two runs of slots are matched by their code when they make no more pairs
/// than this.
const MANY: usize = 1 << 14;

impl Matcher<'_> {
    /// Votes for the functions two tables the same code refers to hold at
    /// the same place.
    pub(super) fn tables(&self) -> (Votes<usize>, Votes<usize>) {
        let mut out: (Votes<usize>, Votes<usize>) = Default::default();
        for (x, (y, _)) in self.data_pairs() {
            let next = |s: &Side, at: u64| {
                let i = s.starts.partition_point(|d| *d <= at);
                s.starts.get(i).copied().unwrap_or(u64::MAX) - at
            };
            let len = next(&self.a, x).min(next(&self.b, y)).min(1 << 14);
            let step = 4;
            let cells: Vec<(usize, usize, f64)> = (0..len / step)
                .map(|k| k * step)
                .take_while(|k| {
                    self.a.cells.contains_key(&(x + k)) == self.b.cells.contains_key(&(y + k))
                })
                .filter_map(|k| {
                    let (x, y) = (self.a.cells.get(&(x + k))?, self.b.cells.get(&(y + k))?);
                    Some((*x, *y, 1.0))
                })
                .collect();
            self.rows(&cells, &mut out);
        }
        out
    }

    /// Votes for the methods in the same slot of two vtables of one class.
    pub(super) fn slots(&self) -> (Votes<usize>, Votes<usize>) {
        let mut out: (Votes<usize>, Votes<usize>) = Default::default();
        for (a, b) in self.classes() {
            self.rows(&self.same_slots(a, b), &mut out);
        }
        out
    }

    /// The vtables of the classes both have.
    fn classes(&self) -> Vec<(&Vtable, &Vtable)> {
        fn once(p: &Program) -> HashMap<&str, Option<&Vtable>> {
            let mut m = HashMap::default();
            for v in &p.vtables {
                m.entry(v.class.as_str())
                    .and_modify(|v| *v = None)
                    .or_insert(Some(v));
            }
            m
        }
        let there = once(self.b.p);
        once(self.a.p)
            .into_iter()
            .filter_map(|(c, v)| Some((v?, (*there.get(c)?)?)))
            .collect()
    }

    /// The methods signed with one discriminator in both vtables of a
    /// class, whatever became of their code: it is a hash of the method's
    /// name. Not where two classes disagree, nor where the same code, once
    /// on each side, is another function.
    pub(super) fn signed(&mut self) {
        let mut pairs: [HashMap<usize, Option<usize>>; 2] = Default::default();
        for (a, b) in self.classes() {
            for (i, j) in signed_alike(a, b) {
                let at = |s: &Side, v: &Vtable, i: usize| s.at.get(&v.slots[i].0?).copied();
                let (Some(x), Some(y)) = (at(&self.a, a, i), at(&self.b, b, j)) else {
                    continue;
                };
                for (m, k, v) in [(0, x, y), (1, y, x)] {
                    pairs[m]
                        .entry(k)
                        .and_modify(|w| *w = w.filter(|w| *w == v))
                        .or_insert(Some(v));
                }
            }
        }
        let once = |s: &Side| -> HashMap<u64, Option<usize>> {
            let mut m = HashMap::default();
            for i in (0..s.len()).filter(|i| !s.f(*i).code.is_empty()) {
                m.entry(s.f(i).hash)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(i));
            }
            m
        };
        let (ha, hb) = (once(&self.a), once(&self.b));
        let mut found: Vec<Taken> = Vec::new();
        for (x, y) in &pairs[0] {
            let Some(y) = *y else { continue };
            let (f, g) = (self.a.f(*x), self.b.f(y));
            let elsewhere = |h: u64, other: &HashMap<u64, Option<usize>>, me: usize| matches!(other.get(&h), Some(Some(i)) if *i != me);
            let moved = ha.get(&f.hash) == Some(&Some(*x)) && elsewhere(f.hash, &hb, y)
                || hb.get(&g.hash) == Some(&Some(y)) && elsewhere(g.hash, &ha, *x);
            if self.open(*x, y) && pairs[1].get(&y) == Some(&Some(*x)) && !moved && !apart(f, g) {
                found.push((*x, y, Step::Slot, SIGNED));
            }
        }
        found.sort_unstable_by_key(|t| t.0);
        self.take(&found);
    }

    /// Votes for each pair of a table, as sure as each is of its place,
    /// when those matched already agree.
    fn rows(&self, cells: &[(usize, usize, f64)], out: &mut (Votes<usize>, Votes<usize>)) {
        let (mut agree, mut not) = (1.0, 0.0);
        for (x, y, _) in cells {
            match (self.to[*x], self.from[*y]) {
                (Some(t), _) if t == *y => agree += 1.0,
                (None, None) => {}
                _ => not += 1.0,
            }
        }
        for (x, y, w) in cells {
            if self.open(*x, *y) && agree > not {
                let w = w * agree / (agree + not);
                vote(&mut out.0, &mut out.1, *x, *y, w);
            }
        }
    }

    /// The slots of two vtables of a class that hold the same method: those
    /// signed with one discriminator, else those at the same place between
    /// two that are matched, or, where there are more on one side, those
    /// most alike in their order.
    fn same_slots(&self, a: &Vtable, b: &Vtable) -> Vec<(usize, usize, f64)> {
        let index = |s: &Side, v: &Vtable| -> Vec<Option<usize>> {
            v.slots
                .iter()
                .map(|(f, _)| f.and_then(|f| s.at.get(&f).copied()))
                .collect()
        };
        let (fa, fb) = (index(&self.a, a), index(&self.b, b));
        let mut known = signed_alike(a, b);
        if known.is_empty() {
            let at: HashMap<usize, usize> = fb
                .iter()
                .enumerate()
                .filter_map(|(j, f)| Some(((*f)?, j)))
                .collect();
            for (i, f) in fa.iter().enumerate() {
                if let Some(j) = f.and_then(|f| self.to[f]).and_then(|y| at.get(&y)) {
                    known.push((i, *j));
                }
            }
        }
        known.sort_unstable();
        let mut out = Vec::new();
        let (mut i, mut j) = (0, 0);
        for (ni, nj) in align::increasing(&known)
            .into_iter()
            .chain([(fa.len(), fb.len())])
        {
            // as many slots before the next one that is known
            if ni - i == nj - j {
                out.extend((i..ni).zip(j..nj).map(|(i, j)| (i, j, 1.0)));
            } else if (ni - i) * (nj - j) <= MANY {
                let like = |k: usize, l: usize| match (fa[i + k], fb[j + l]) {
                    (Some(x), Some(y)) => self.like(x, y),
                    (None, None) => 0.4,
                    _ => 0.0,
                };
                let pairs = align::in_order(ni - i, nj - j, like);
                out.extend(pairs.into_iter().map(|(k, l)| (i + k, j + l, 0.5)));
            }
            if ni < fa.len() && nj < fb.len() {
                out.push((ni, nj, 1.0));
            }
            (i, j) = (ni + 1, nj + 1);
        }
        out.into_iter()
            .filter_map(|(i, j, w)| Some((fa[i]?, fb[j]?, w)))
            .collect()
    }
}

/// The slots of two vtables signed with a discriminator each has once.
fn signed_alike(a: &Vtable, b: &Vtable) -> Vec<(usize, usize)> {
    let once = |v: &Vtable| {
        let mut m: HashMap<u16, Option<usize>> = HashMap::default();
        for (i, (_, d)) in v.slots.iter().enumerate() {
            if let Some(d) = d {
                m.entry(*d).and_modify(|v| *v = None).or_insert(Some(i));
            }
        }
        m
    };
    let there = once(b);
    once(a)
        .into_iter()
        .filter_map(|(d, i)| Some((i?, (*there.get(&d)?)?)))
        .collect()
}

//! What needs no evidence: imports, symbols and texts both programs have.

use rustc_hash::{FxHashMap as HashMap, FxHashSet as HashSet};

use super::Matcher;
use super::side::Side;
use crate::matching::evidence::{Step, vote};
use crate::matching::fingerprint::Program;
use crate::matching::symbols::{numbered, symbol_key};

impl Matcher<'_> {
    pub(super) fn imports(&mut self) {
        let by = |s: &Side| -> HashMap<String, Vec<usize>> {
            let mut m: HashMap<String, Vec<usize>> = HashMap::default();
            for (i, f) in s.p.functions.iter().enumerate() {
                if let Some(n) = &f.import {
                    m.entry(n.clone()).or_default().push(i);
                }
            }
            m
        };
        let there = by(&self.b);
        let mut found = Vec::new();
        for (n, xs) in by(&self.a) {
            let ys = there.get(&n).into_iter().flatten();
            found.extend(xs.iter().zip(ys).map(|(x, y)| (*x, *y, Step::Symbol, 1.0)));
        }
        self.take(&found);
    }

    /// The functions with a symbol both programs have once, then those with
    /// one but for the number a link adds to a local one's (`….4105`).
    pub(super) fn symbols(&mut self) {
        fn once<'s>(
            p: &'s Program,
            open: &[Option<usize>],
            key: fn(&str) -> &str,
        ) -> HashMap<&'s str, Option<usize>> {
            let mut m: HashMap<&str, Option<usize>> = HashMap::default();
            for (i, f) in p.functions.iter().enumerate() {
                if open[i].is_some() {
                    continue;
                }
                let keys: HashSet<&str> = f
                    .symbols
                    .iter()
                    .filter(|s| !numbered(s))
                    .map(|s| key(s))
                    .collect();
                for k in keys {
                    m.entry(k).and_modify(|v| *v = None).or_insert(Some(i));
                }
            }
            m
        }
        for key in [|s| s, symbol_key] as [fn(&str) -> &str; 2] {
            let there = once(self.b.p, &self.from, key);
            let mut pairs: Vec<(usize, usize)> = once(self.a.p, &self.to, key)
                .into_iter()
                .filter_map(|(n, i)| Some((i?, (*there.get(n)?)?)))
                .collect();
            pairs.sort_unstable();
            let mut found = Vec::new();
            let mut taken = HashSet::default();
            for (x, y) in pairs {
                // two symbols of one function can be two's there
                if self.open(x, y) && !taken.contains(&(0, x)) && !taken.contains(&(1, y)) {
                    taken.extend([(0, x), (1, y)]);
                    found.push((x, y, Step::Symbol, 1.0));
                }
            }
            self.take(&found);
        }
    }

    /// The data both have a symbol for, or the only copy of a text.
    pub(super) fn known_data(&mut self) {
        fn once(p: &Program) -> HashMap<(Option<u32>, &str), Option<u64>> {
            let mut m: HashMap<(Option<u32>, &str), Option<u64>> = HashMap::default();
            for (at, d) in &p.data {
                let keys = d
                    .symbols
                    .iter()
                    .map(|s| (None, symbol_key(s)))
                    .chain(d.text.map(|t| (Some(t), "")));
                for k in keys {
                    m.entry(k).and_modify(|v| *v = None).or_insert(Some(*at));
                }
            }
            m
        }
        let there = once(self.b.p);
        for (k, x) in once(self.a.p) {
            if let (Some(x), Some(Some(y))) = (x, there.get(&k)) {
                vote(&mut self.data.0, &mut self.data.1, x, *y, 50.0);
            }
        }
    }
}

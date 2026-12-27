//! The functions at the same place between matched neighbours.

use rustc_hash::FxHashMap as HashMap;

use super::Matcher;
use super::side::{Side, dice};
use crate::matching::align;

impl Matcher<'_> {
    /// The open functions between two matched ones that are as near each
    /// other there: pairs in their order, and how sure that is.
    pub(super) fn order(&self) -> Vec<(usize, usize, f64)> {
        let mut out = Vec::new();
        let real = |s: &Side, i: usize| !s.f(i).code.is_empty();
        let sa: Vec<usize> = (0..self.a.len()).filter(|i| real(&self.a, *i)).collect();
        let sb: Vec<usize> = (0..self.b.len()).filter(|i| real(&self.b, *i)).collect();
        let place: HashMap<usize, usize> = sb.iter().enumerate().map(|(k, y)| (*y, k)).collect();
        let anchors: Vec<(usize, usize)> = sa
            .iter()
            .enumerate()
            .filter_map(|(k, x)| Some((k, *place.get(&self.to[*x]?)?)))
            .collect();
        let gap = |s: &[usize], open: &[Option<usize>], from: usize, by: isize| -> usize {
            // how many open functions follow
            let mut n = 0;
            let mut k = from.checked_add_signed(by);
            while let Some(i) = k.and_then(|k| s.get(k)) {
                if open[*i].is_some() {
                    break;
                }
                n += 1;
                k = k.and_then(|k| k.checked_add_signed(by));
            }
            n
        };
        for (n, (k, l)) in anchors.iter().enumerate() {
            let (ga, gb) = (gap(&sa, &self.to, *k, 1), gap(&sb, &self.from, *l, 1));
            if ga == 0 || gb == 0 {
                continue;
            }
            let bounded = anchors
                .get(n + 1)
                .is_some_and(|(k2, l2)| *k2 == k + ga + 1 && *l2 == l + gb + 1);
            if bounded && ga == gb {
                for d in 1..=ga {
                    out.push((sa[k + d], sb[l + d], 1.0));
                }
            } else if bounded && ga * gb <= 400 {
                let like = |d: usize, e: usize| self.like(sa[k + d + 1], sb[l + e + 1]);
                let best = align::in_order(ga, gb, like);
                for d in 1..=ga {
                    for e in 1..=gb {
                        let w = if best.binary_search(&(d - 1, e - 1)).is_ok() {
                            0.6
                        } else {
                            0.3
                        };
                        out.push((sa[k + d], sb[l + e], w));
                    }
                }
            } else {
                for d in 1..=ga.min(gb).min(3) {
                    out.push((sa[k + d], sb[l + d], 0.6 / d as f64));
                }
            }
        }
        for (k, l) in &anchors {
            // and those before a matched one
            let (ga, gb) = (gap(&sa, &self.to, *k, -1), gap(&sb, &self.from, *l, -1));
            for d in 1..=ga.min(gb).min(3) {
                out.push((sa[k - d], sb[l - d], 0.6 / d as f64));
            }
        }
        out
    }

    /// How alike two functions look: matched, or their code.
    pub(super) fn like(&self, x: usize, y: usize) -> f64 {
        match (self.to[x], self.from[y]) {
            (Some(t), _) if t == y => 1.0,
            (None, None) if self.a.f(x).hash == self.b.f(y).hash => 1.0,
            (None, None) => 0.9 * dice(&self.a.grams[x], &self.b.grams[y]),
            _ => 0.0,
        }
    }
}

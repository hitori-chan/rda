//! A pair taken, and what it says of the functions and the data the two
//! refer to.

use rustc_hash::FxHashMap as HashMap;

use super::side::{Side, To};
use super::{Found, Matcher, Taken};
use crate::matching::align;
use crate::matching::evidence::{share, vote};

impl Matcher<'_> {
    /// Pairs found: (here, there, how, how sure).
    pub(super) fn take(&mut self, found: &[Taken]) {
        let aligned = crate::matching::each(found, |t| {
            align::align(&self.a.f(t.0).code, &self.b.f(t.1).code)
        });
        for (x, y, ..) in found {
            self.to[*x] = Some(*y);
            self.from[*y] = Some(*x);
        }
        for (t, pairs) in found.iter().zip(aligned) {
            self.learn(*t, &pairs);
        }
    }

    /// `x` is `y`: what they refer to at the same instructions is the same.
    fn learn(&mut self, (x, y, step, confidence): Taken, pairs: &[(usize, usize)]) {
        let (f, g) = (self.a.f(x), self.b.f(y));
        let similarity = align::similarity(&f.code, &g.code, pairs);
        let refs = |s: &Side, i: usize| -> HashMap<u32, Vec<To>> {
            let mut m: HashMap<u32, Vec<To>> = HashMap::default();
            for (i, t) in &s.refs[i] {
                m.entry(*i).or_default().push(*t);
            }
            m
        };
        let (ra, rb) = (refs(&self.a, x), refs(&self.b, y));
        let same = |k: Option<&(usize, usize)>| {
            k.is_some_and(|(i, j)| f.code[*i].exact == g.code[*j].exact)
        };
        for (k, (i, j)) in pairs.iter().enumerate() {
            let (Some(ta), Some(tb)) = (ra.get(&(*i as u32)), rb.get(&(*j as u32))) else {
                continue;
            };
            if ta.len() != tb.len() {
                continue;
            }
            // an instruction whose neighbours pair too is where it was
            let beside = |k: Option<usize>, by: isize| {
                let p = k.and_then(|k| pairs.get(k));
                same(p)
                    && p.is_some_and(|p| {
                        p.0 as isize + by == *i as isize && p.1 as isize + by == *j as isize
                    })
            };
            let context = u8::from(beside(k.checked_sub(1), 1)) + u8::from(beside(Some(k + 1), -1));
            let w = (0.25 + 0.375 * f64::from(context)) * (0.3 + 0.7 * similarity) * confidence;
            for (s, t) in ta.iter().zip(tb) {
                match (s, t) {
                    (To::Function(s), To::Function(t)) => {
                        vote(&mut self.calls.0, &mut self.calls.1, *s, *t, w)
                    }
                    (To::Data(s), To::Data(t)) => {
                        vote(&mut self.data.0, &mut self.data.1, *s, *t, w)
                    }
                    _ => {}
                }
            }
        }
        self.in_order(x, y, 0.3 * confidence);
        self.found.insert(
            x,
            Found {
                a: x,
                b: y,
                step,
                confidence,
                similarity,
                runs: align::runs(&f.code, &g.code, pairs),
            },
        );
    }

    /// The functions `x` and `y` call in order, where the instructions
    /// around the calls are others: as many between two that are matched.
    fn in_order(&mut self, x: usize, y: usize, w: f64) {
        let called = |s: &Side, i: usize| -> Vec<usize> {
            let mut v: Vec<usize> = s.refs[i]
                .iter()
                .filter_map(|(_, t)| match t {
                    To::Function(f) => Some(*f),
                    To::Data(_) => None,
                })
                .collect();
            v.dedup();
            v
        };
        let (ca, cb) = (called(&self.a, x), called(&self.b, y));
        let at: HashMap<usize, usize> = cb.iter().enumerate().map(|(j, f)| (*f, j)).collect();
        let known: Vec<(usize, usize)> = ca
            .iter()
            .enumerate()
            .filter_map(|(i, f)| Some((i, *at.get(&self.to[*f]?)?)))
            .collect();
        let (mut i, mut j) = (0, 0);
        for (ni, nj) in align::increasing(&known)
            .into_iter()
            .chain([(ca.len(), cb.len())])
        {
            if ni - i == nj - j {
                for (s, t) in ca[i..ni].iter().zip(&cb[j..nj]) {
                    if self.open(*s, *t) {
                        vote(&mut self.calls.0, &mut self.calls.1, *s, *t, w);
                    }
                }
            }
            (i, j) = (ni + 1, nj + 1);
        }
    }

    /// The data pairs most votes are for.
    pub(super) fn data_pairs(&self) -> HashMap<u64, (u64, f64)> {
        let best = |m: &HashMap<u64, f64>| {
            m.iter()
                .max_by(|x, y| x.1.total_cmp(y.1).then(y.0.cmp(x.0)))
                .map(|(k, v)| (*k, *v))
        };
        self.data
            .0
            .iter()
            .filter_map(|(x, m)| {
                let (y, v) = best(m)?;
                let (_, s) = share(&self.data.0, &self.data.1, *x, y);
                (s > 0.5 && v > 0.2).then_some((*x, (y, s)))
            })
            .collect()
    }
}

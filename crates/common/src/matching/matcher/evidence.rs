//! What speaks for each pair still open, gathered from everywhere.

use rustc_hash::{FxHashMap as HashMap, FxHashSet as HashSet};

use super::Matcher;
use super::side::{Side, To, dice};
use crate::matching::content::Links;
use crate::matching::evidence::{Evidence, share};
use crate::matching::fingerprint::Function;
use crate::matching::symbols::apart;

impl Matcher<'_> {
    /// The pairs of open functions anything speaks for, with all that does.
    pub(super) fn evidence(&mut self) -> Vec<((usize, usize), Evidence)> {
        let mut out: HashMap<(usize, usize), Evidence> = HashMap::default();
        // the same code
        let open_by = |s: &Side, open: &[Option<usize>], key: fn(&Function) -> u64| {
            let mut m: HashMap<u64, Vec<usize>> = HashMap::default();
            for i in (0..s.len()).filter(|i| open[*i].is_none() && !s.f(*i).code.is_empty()) {
                m.entry(key(s.f(i))).or_default().push(i);
            }
            m
        };
        let (ha, hb) = (
            open_by(&self.a, &self.to, |f| f.hash),
            open_by(&self.b, &self.from, |f| f.hash),
        );
        for (h, xs) in &ha {
            let Some(ys) = hb.get(h) else { continue };
            if xs.len() * ys.len() <= 64 {
                for x in xs {
                    for y in ys {
                        out.entry((*x, *y)).or_default();
                    }
                }
            }
        }
        // called at the same place
        for (x, m) in &self.calls.0 {
            for y in m.keys() {
                if self.open(*x, *y) {
                    out.entry((*x, *y)).or_default().calls =
                        share(&self.calls.0, &self.calls.1, *x, *y);
                }
            }
        }
        // held by a table at the same place
        let (slots, tables) = (self.slots(), self.tables());
        for (x, m) in &slots.0 {
            for y in m.keys() {
                out.entry((*x, *y)).or_default().slot = share(&slots.0, &slots.1, *x, *y);
            }
        }
        for (x, m) in &tables.0 {
            for y in m.keys() {
                out.entry((*x, *y)).or_default().table = share(&tables.0, &tables.1, *x, *y);
            }
        }
        // between the same neighbours
        for (x, y, near) in self.order() {
            let e = out.entry((x, y)).or_default();
            e.order = e.order.max(near);
        }
        // of the same rare things, or beside them
        let data: HashMap<u64, u64> = self
            .data_pairs()
            .into_iter()
            .map(|(x, (y, _))| (x, y))
            .collect();
        let all = self.unmatched(0).len() + self.unmatched(1).len();
        let (links, near) = Links::new([self.links(0, &data), self.links(1, &data)], all);
        for (x, y) in near.into_iter().chain(self.rare.iter().copied()) {
            if self.open(x, y) {
                out.entry((x, y)).or_default();
            }
        }
        self.content.compare(out.keys().copied());
        // how alike the code is stays, whatever else is found
        let new: Vec<(usize, usize)> = (out.keys().copied())
            .filter(|p| !self.alike.contains_key(p))
            .collect();
        let alike =
            crate::matching::each(&new, |(x, y)| dice(&self.a.grams[*x], &self.b.grams[*y]));
        self.alike.extend(new.into_iter().zip(alike));
        let pairs: Vec<((usize, usize), Evidence)> = out.into_iter().collect();
        crate::matching::each(&pairs, |((x, y), e)| {
            let mut e = *e;
            let (f, g) = (self.a.f(*x), self.b.f(*y));
            e.apart = apart(f, g);
            e.same = f.hash == g.hash && !f.code.is_empty();
            e.loose = f.loose == g.loose;
            e.size = f.code.len().min(g.code.len()) as f64;
            e.copies = if e.same {
                ha.get(&f.hash)
                    .map_or(0, Vec::len)
                    .max(hb.get(&g.hash).map_or(0, Vec::len))
            } else {
                0
            };
            e.code = if e.same { 1.0 } else { self.alike[&(*x, *y)] };
            let (c, (u, v)) = (self.content.of(*x, *y), links.of(*x, *y));
            let (s, t) = (c.both, c.all);
            e.weight = s + u;
            e.own = f64::from(c.own);
            e.against = f64::from(c.against);
            e.content = if t + v > 0.0 { (s + u) / (t + v) } else { 0.0 };
            ((*x, *y), e)
        })
    }

    /// What each open function refers to, or is referred to by, that is
    /// matched: each thing by the number it has there.
    fn links(&self, side: usize, data: &HashMap<u64, u64>) -> HashMap<usize, Vec<u64>> {
        let (s, open) = if side == 0 {
            (&self.a, &self.to)
        } else {
            (&self.b, &self.from)
        };
        let there: HashSet<u64> = data.values().copied().collect();
        let function = |f: usize| {
            if side == 0 {
                self.to[f]
            } else {
                self.from[f].map(|_| f)
            }
        };
        let datum = |d: u64| {
            if side == 0 {
                data.get(&d).copied()
            } else {
                there.contains(&d).then_some(d)
            }
        };
        let kind = |k: u64, v: u64| k << 62 | v & (u64::MAX >> 2);
        self.unmatched(side)
            .into_iter()
            .map(|i| {
                let used = s.refs[i].iter().filter_map(|(_, t)| match t {
                    To::Function(f) => Some(kind(0, function(*f)? as u64)),
                    // a text is content already
                    To::Data(d) if s.p.data.get(d).is_some_and(|d| d.text.is_some()) => None,
                    To::Data(d) => Some(kind(1, datum(*d)?)),
                });
                let users = s.users[i]
                    .iter()
                    .filter_map(|u| Some(kind(2, function(*u)? as u64)));
                let mut v: Vec<u64> = used.chain(users).collect();
                v.sort_unstable();
                v.dedup();
                debug_assert!(open[i].is_none());
                (i, v)
            })
            .collect()
    }
}

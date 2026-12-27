//! What a function is made of, to tell it from the others: its
//! instructions, runs of them, and the texts it refers to. Two functions
//! that share what few others have are likely the same one.

use rustc_hash::FxHashMap as HashMap;

use super::fingerprint::Program;

/// A thing's holders, at most this many pairs of them, make each pair of
/// them worth a look.
const RARE: usize = 9;

/// What instructions weigh against a text or a call.
const INSN: f64 = 0.15;

/// How many functions of the two programs hold a thing, as a weight: twice
/// as rare, one more.
#[must_use]
fn rarity(all: usize, holders: usize) -> f64 {
    1.0 + (all as f64 / holders.max(1) as f64).log2().max(0.0)
}

/// The things the open functions of two programs hold, each a number; the
/// weights are of the functions open when they were made.
pub struct Content {
    /// By side, then function: what it holds, sorted.
    held: [Vec<Vec<u32>>; 2],
    text: Vec<bool>,
    weight: Vec<f64>,
    /// By side, then function: all it holds, weighed.
    total: [Vec<f64>; 2],
    /// A text one open function on each side has.
    own: Vec<bool>,
    /// A text both programs' functions have.
    known: Vec<bool>,
    shared: HashMap<(usize, usize), Shared>,
}

/// What a pair of functions shares.
#[derive(Debug, Clone, Copy, Default)]
pub struct Shared {
    /// The weight of what both hold, and of all either does.
    pub both: f64,
    pub all: f64,
    /// Texts no other open function has.
    pub own: u32,
    /// Texts of one in whose place the other has others, though its program
    /// has them too.
    pub against: u32,
}

impl Content {
    /// `grams`: by side and function, runs of its instructions.
    #[must_use]
    pub fn new(programs: [&Program; 2], grams: [&[Vec<u64>]; 2]) -> Self {
        let mut ids: HashMap<(u8, u64), u32> = HashMap::default();
        let mut text = Vec::new();
        let mut held = [Vec::new(), Vec::new()];
        for side in 0..2 {
            let p = programs[side];
            for (f, grams) in p.functions.iter().zip(grams[side]) {
                let texts = f.refs.iter().filter_map(|(_, to)| p.data.get(to)?.text);
                let mut v: Vec<u32> = texts
                    .map(|t| (0, u64::from(t)))
                    .chain(f.code.iter().map(|i| (1, u64::from(i.exact))))
                    .chain(grams.iter().map(|g| (2, *g)))
                    .map(|k| {
                        *ids.entry(k).or_insert_with(|| {
                            text.push(k.0 == 0);
                            u32::try_from(text.len() - 1).unwrap_or(u32::MAX)
                        })
                    })
                    .collect();
                v.sort_unstable();
                v.dedup();
                held[side].push(v);
            }
        }
        let mut on = [vec![false; text.len()], vec![false; text.len()]];
        for side in 0..2 {
            for k in held[side].iter().flatten() {
                on[side][*k as usize] = true;
            }
        }
        let known = (0..text.len())
            .map(|k| text[k] && on[0][k] && on[1][k])
            .collect();
        Self {
            known,
            total: [vec![0.0; held[0].len()], vec![0.0; held[1].len()]],
            weight: vec![0.0; text.len()],
            own: vec![false; text.len()],
            held,
            text,
            shared: HashMap::default(),
        }
    }

    /// Weighs everything by the functions still open (`open`: by side), and
    /// gives the pairs of them that hold something rare.
    pub fn weigh(&mut self, open: [&[usize]; 2]) -> Vec<(usize, usize)> {
        let mut holders = [vec![0u32; self.text.len()], vec![0u32; self.text.len()]];
        for side in 0..2 {
            for i in open[side] {
                for k in &self.held[side][*i] {
                    holders[side][*k as usize] += 1;
                }
            }
        }
        let all = open[0].len() + open[1].len();
        for (k, w) in self.weight.iter_mut().enumerate() {
            let n = holders[0][k] + holders[1][k];
            *w = rarity(all, n as usize) * if self.text[k] { 1.0 } else { INSN };
            self.own[k] = self.text[k] && holders[0][k] == 1 && holders[1][k] == 1;
        }
        self.shared.clear();
        let rare = |k: u32| {
            let n = holders[0][k as usize] as usize * holders[1][k as usize] as usize;
            (1..=RARE).contains(&n)
        };
        let mut by: HashMap<u32, [Vec<usize>; 2]> = HashMap::default();
        for side in 0..2 {
            for i in open[side] {
                let held = &self.held[side][*i];
                self.total[side][*i] = held.iter().map(|k| self.weight[*k as usize]).sum();
                for k in held.iter().filter(|k| rare(**k)) {
                    by.entry(*k).or_default()[side].push(*i);
                }
            }
        }
        let mut pairs: Vec<(usize, usize)> = by
            .values()
            .flat_map(|[a, b]| a.iter().flat_map(|x| b.iter().map(|y| (*x, *y))))
            .collect();
        pairs.sort_unstable();
        pairs.dedup();
        pairs
    }

    /// Reads what each of `pairs` shares, on every core.
    pub fn compare(&mut self, pairs: impl Iterator<Item = (usize, usize)>) {
        let new: Vec<(usize, usize)> = pairs.filter(|p| !self.shared.contains_key(p)).collect();
        let shared = super::each(&new, |(x, y)| {
            let (a, b) = (&self.held[0][*x], &self.held[1][*y]);
            // texts, and those of them both programs have
            let texts = |k: &u32| {
                let k = *k as usize;
                (u32::from(self.text[k]), u32::from(self.known[k]))
            };
            let add = |n: &mut (u32, u32), k: &u32| {
                let t = texts(k);
                *n = (n.0 + t.0, n.1 + t.1);
            };
            let (mut i, mut j, mut s) = (0, 0, Shared::default());
            let (mut only_a, mut only_b) = ((0, 0), (0, 0));
            while i < a.len() && j < b.len() {
                match a[i].cmp(&b[j]) {
                    std::cmp::Ordering::Less => {
                        add(&mut only_a, &a[i]);
                        i += 1;
                    }
                    std::cmp::Ordering::Greater => {
                        add(&mut only_b, &b[j]);
                        j += 1;
                    }
                    std::cmp::Ordering::Equal => {
                        s.both += self.weight[a[i] as usize];
                        s.own += u32::from(self.own[a[i] as usize]);
                        (i, j) = (i + 1, j + 1);
                    }
                }
            }
            a[i..].iter().for_each(|k| add(&mut only_a, k));
            b[j..].iter().for_each(|k| add(&mut only_b, k));
            s.against = only_a.0.min(only_b.0).min(only_a.1 + only_b.1);
            s.all = self.total[0][*x] + self.total[1][*y] - s.both;
            s
        });
        self.shared.extend(new.into_iter().zip(shared));
    }

    /// What a pair compared shares.
    #[must_use]
    pub fn of(&self, x: usize, y: usize) -> Shared {
        self.shared.get(&(x, y)).copied().unwrap_or_default()
    }
}

/// What the open functions refer to, or are referred to by, that is
/// matched, each thing by one number for both sides.
pub struct Links {
    held: [HashMap<usize, Vec<u64>>; 2],
    weight: HashMap<u64, f64>,
}

impl Links {
    /// The links, and the pairs of functions that have a rare one.
    #[must_use]
    pub fn new(held: [HashMap<usize, Vec<u64>>; 2], all: usize) -> (Self, Vec<(usize, usize)>) {
        let mut by: HashMap<u64, [Vec<usize>; 2]> = HashMap::default();
        for (side, held) in held.iter().enumerate() {
            for (i, v) in held {
                for k in v {
                    by.entry(*k).or_default()[side].push(*i);
                }
            }
        }
        let mut pairs = Vec::new();
        for [a, b] in by.values().filter(|[a, b]| a.len() * b.len() <= RARE) {
            pairs.extend(a.iter().flat_map(|x| b.iter().map(|y| (*x, *y))));
        }
        let weight = by
            .into_iter()
            .map(|(k, [a, b])| (k, rarity(all, a.len() + b.len())))
            .collect();
        (Self { held, weight }, pairs)
    }

    /// The weight of what a pair shares, and of all either has.
    #[must_use]
    pub fn of(&self, x: usize, y: usize) -> (f64, f64) {
        let none = Vec::new();
        let (a, b) = (
            self.held[0].get(&x).unwrap_or(&none),
            self.held[1].get(&y).unwrap_or(&none),
        );
        let sum = |v: &[u64], f: &dyn Fn(&u64) -> bool| -> f64 {
            v.iter().filter(|k| f(k)).map(|k| self.weight[k]).sum()
        };
        let both = sum(a, &|k| b.binary_search(k).is_ok());
        (both, sum(a, &|_| true) + sum(b, &|_| true) - both)
    }
}

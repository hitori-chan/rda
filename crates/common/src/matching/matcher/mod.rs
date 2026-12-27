//! The matching: which function of one build is which of the other.
//!
//! A symbol both have pairs two functions; so does a discriminator that
//! signs a slot in both vtables of a class, and code only one function each
//! side has. From there on evidence is gathered for each pair still
//! open: matched functions that call both at the same instruction, tables
//! that hold both at the same place, their places between matched
//! neighbours, what both refer to, and how alike their code is. The surest
//! pairs are taken first, each only when no other is nearly as good, and
//! what they say of the functions they call is gathered in turn, until
//! nothing is left worth taking.

mod evidence;
mod known;
mod learn;
mod order;
mod side;
mod tables;
#[cfg(test)]
mod tests;

use rustc_hash::FxHashMap as HashMap;

use super::align::Run;
use super::content::Content;
use super::evidence::{Evidence, Step, Votes, sure};
use super::fingerprint::Program;
use side::Side;

/// Two functions matched, by index in their programs.
#[derive(Debug, Clone)]
pub struct Found {
    pub a: usize,
    pub b: usize,
    pub step: Step,
    pub confidence: f64,
    pub similarity: f64,
    pub runs: Vec<Run>,
}

/// The functions matched, by address here, and the data they refer to at
/// the same instructions: here, there, the share of them that say so.
#[derive(Debug, Default)]
pub struct Matched {
    pub functions: Vec<Found>,
    pub data: Vec<(u64, u64, f64)>,
}

/// The odds a pair needs, and by how much it must beat any other for
/// either function, from the surest round to the last.
const LEVELS: [(f64, f64); 6] = [
    (6.0, 3.0),
    (4.5, 2.0),
    (3.0, 1.5),
    (1.5, 1.0),
    (0.0, 0.7),
    (-1.5, 0.5),
];

/// A pair to take: here, there, how it was found, how sure that is.
type Taken = (usize, usize, Step, f64);

struct Matcher<'a> {
    a: Side<'a>,
    b: Side<'a>,
    to: Vec<Option<usize>>,
    from: Vec<Option<usize>>,
    found: HashMap<usize, Found>,
    calls: (Votes<usize>, Votes<usize>),
    data: (Votes<u64>, Votes<u64>),
    alike: HashMap<(usize, usize), f64>,
    content: Content,
    /// The pairs that hold something rare, when `content` was weighed.
    rare: Vec<(usize, usize)>,
}

/// A level ends when a round takes fewer than one in this many of the
/// functions open: the next one takes what is left of it too, and a round
/// costs the same however few it finds.
const WORTH: usize = 1000;

/// The functions of `a` matched with `b`'s.
#[must_use]
pub fn matched(a: &Program, b: &Program) -> Matched {
    matched_from(a, b, &[])
}

/// The same, when `known` are matched already, by index.
#[must_use]
pub fn matched_from(a: &Program, b: &Program, known: &[(usize, usize)]) -> Matched {
    let (a, b) = (Side::new(a), Side::new(b));
    let mut m = Matcher {
        content: Content::new([a.p, b.p], [&a.grams, &b.grams]),
        rare: Vec::new(),
        to: vec![None; a.len()],
        from: vec![None; b.len()],
        a,
        b,
        found: HashMap::default(),
        calls: Default::default(),
        data: Default::default(),
        alike: HashMap::default(),
    };
    let known: Vec<Taken> = (known.iter())
        .map(|&(x, y)| (x, y, Step::Code, 1.0))
        .collect();
    m.take(&known);
    m.imports();
    m.symbols();
    m.signed();
    m.known_data();
    for level in LEVELS {
        let open = [m.unmatched(0), m.unmatched(1)];
        m.rare = m.content.weigh([&open[0], &open[1]]);
        while m.round(level) > open[0].len().min(open[1].len()) / WORTH {}
    }
    m.done()
}
impl Matcher<'_> {
    fn open(&self, x: usize, y: usize) -> bool {
        self.to[x].is_none() && self.from[y].is_none()
    }

    /// Takes the pairs that need no lower odds; how many.
    fn round(&mut self, (least, margin): (f64, f64)) -> usize {
        let mut scored: Vec<(f64, usize, usize, Evidence)> = self
            .evidence()
            .into_iter()
            .map(|((x, y), e)| (e.odds(), x, y, e))
            .collect();
        scored.sort_by(|p, q| q.0.total_cmp(&p.0).then((p.1, p.2).cmp(&(q.1, q.2))));
        let mut second_a: HashMap<usize, f64> = HashMap::default();
        let mut second_b: HashMap<usize, f64> = HashMap::default();
        let mut best_a: HashMap<usize, f64> = HashMap::default();
        let mut best_b: HashMap<usize, f64> = HashMap::default();
        for (z, x, y, _) in &scored {
            for (best, second, k) in [
                (&mut best_a, &mut second_a, x),
                (&mut best_b, &mut second_b, y),
            ] {
                if best.contains_key(k) {
                    second.entry(*k).or_insert(*z);
                } else {
                    best.insert(*k, *z);
                }
            }
        }
        let mut found: Vec<Taken> = Vec::new();
        for (z, x, y, e) in &scored {
            if best_a[x] > *z || best_b[y] > *z {
                continue;
            }
            let next = second_a
                .get(x)
                .copied()
                .unwrap_or(-9.0)
                .max(second_b.get(y).copied().unwrap_or(-9.0));
            let odds = |most: f64| z + (z - next).min(most) - 1.0;
            if z - next < margin || odds(5.0) < least {
                continue;
            }
            // that nothing else fits says little of a function of few
            // instructions
            let sure = sure(odds((0.5 + 0.8 * e.bits()).min(5.0)));
            found.push((*x, *y, e.step(), sure));
        }
        self.take(&found);
        found.len()
    }

    /// The functions of a side with code that are still open.
    fn unmatched(&self, side: usize) -> Vec<usize> {
        let (s, open) = if side == 0 {
            (&self.a, &self.to)
        } else {
            (&self.b, &self.from)
        };
        (0..s.len())
            .filter(|i| open[*i].is_none() && !s.f(*i).code.is_empty())
            .collect()
    }

    fn done(self) -> Matched {
        let mut data: Vec<(u64, u64, f64)> = self
            .data_pairs()
            .into_iter()
            .map(|(x, (y, s))| (x, y, s))
            .collect();
        data.sort_unstable_by_key(|d| d.0);
        let mut functions: Vec<Found> = self.found.into_values().collect();
        functions.sort_unstable_by_key(|f| f.a);
        Matched { functions, data }
    }
}

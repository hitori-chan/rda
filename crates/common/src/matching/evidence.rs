//! What speaks for two functions being the same one, and how sure that
//! makes it.

use rustc_hash::FxHashMap as HashMap;

use serde::{Deserialize, Serialize};

/// How a pair was found: its strongest evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Step {
    /// Both have the symbol.
    Symbol,
    /// The same code, once each side.
    Code,
    /// Matched functions call both at the same place.
    Calls,
    /// The vtables of one class hold both in the same slot.
    Slot,
    /// A table of functions matched code refers to holds both at the same
    /// place.
    Table,
    /// Between the same neighbours.
    Order,
    /// Alike code and references.
    Similar,
}

impl Step {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Step::Symbol => "symbol",
            Step::Code => "code",
            Step::Calls => "calls",
            Step::Slot => "slot",
            Step::Table => "table",
            Step::Order => "order",
            Step::Similar => "similar",
        }
    }
}

/// How often `a` was seen as `b`, weighed; kept both ways.
pub type Votes<K> = HashMap<K, HashMap<K, f64>>;

pub fn vote<K: std::hash::Hash + Eq + Copy>(
    to: &mut Votes<K>,
    from: &mut Votes<K>,
    a: K,
    b: K,
    w: f64,
) {
    *to.entry(a).or_default().entry(b).or_default() += w;
    *from.entry(b).or_default().entry(a).or_default() += w;
}

/// The votes for `a` with `b`, and the share they are of all for either.
#[must_use]
pub fn share<K: std::hash::Hash + Eq + Copy>(
    to: &Votes<K>,
    from: &Votes<K>,
    a: K,
    b: K,
) -> (f64, f64) {
    let Some(v) = to.get(&a).and_then(|m| m.get(&b)).copied() else {
        return (0.0, 0.0);
    };
    let all = |m: &HashMap<K, f64>| m.values().sum::<f64>();
    let most = to.get(&a).map_or(v, all).max(from.get(&b).map_or(v, all));
    (v, v / most)
}

/// What speaks for a pair.
#[derive(Debug, Clone, Copy, Default)]
pub struct Evidence {
    /// The same code, and how many open functions of either side have it.
    pub same: bool,
    pub copies: usize,
    pub loose: bool,
    /// How alike the code is.
    pub code: f64,
    pub size: f64,
    /// The matched functions calling both at the same instruction, and the
    /// share they are of those calling either.
    pub calls: (f64, f64),
    /// The same for the vtables with both in one slot, and the tables.
    pub slot: (f64, f64),
    pub table: (f64, f64),
    pub order: f64,
    /// How much of what either refers to both do, and how rare it is.
    pub content: f64,
    pub weight: f64,
    /// Texts no other open function has.
    pub own: f64,
    /// Texts of one in whose place the other has others, though its program
    /// has them too.
    pub against: f64,
    /// Both have a symbol, and not the same.
    pub apart: bool,
}

impl Evidence {
    /// What each kind of evidence adds to the odds.
    fn parts(&self) -> [(Step, f64); 5] {
        let votes = |(n, share): (f64, f64)| {
            if n > 0.0 {
                (3.0 + n.min(4.0)) * share * share
            } else {
                0.0
            }
        };
        [
            (Step::Calls, votes(self.calls)),
            (Step::Slot, votes(self.slot)),
            (Step::Table, votes(self.table)),
            (Step::Order, 3.5 * self.order),
            (
                Step::Similar,
                7.0 * self.content * (self.weight / 8.0).min(1.0) + 1.5 * self.own.min(2.0),
            ),
        ]
    }

    /// How much code there is to go by.
    #[must_use]
    pub fn bits(&self) -> f64 {
        self.size.max(1.0).log2().min(7.0)
    }

    /// The log odds that the pair is right, whatever others there are.
    #[must_use]
    pub fn odds(&self) -> f64 {
        let bits = self.bits();
        let code = if self.same {
            3.0 + 0.8 * bits - 1.5 * (self.copies.max(1) as f64).log2()
        } else {
            8.0 * (self.code - 0.5)
                + if self.loose { 2.0 } else { 0.0 }
                + (bits - 3.0) * 0.6 * (self.code - 0.4)
        };
        let start = if self.apart { -6.5 } else { -4.5 };
        let start = start - 3.0 * self.against.min(2.0);
        self.parts().iter().fold(start + code, |z, p| z + p.1)
    }

    #[must_use]
    pub fn step(&self) -> Step {
        if self.same && self.copies <= 1 {
            return Step::Code;
        }
        let best = self.parts().into_iter().max_by(|x, y| x.1.total_cmp(&y.1));
        best.map_or(Step::Similar, |b| b.0)
    }
}

/// Log odds as a probability.
#[must_use]
pub fn sure(odds: f64) -> f64 {
    1.0 / (1.0 + (-odds).exp())
}

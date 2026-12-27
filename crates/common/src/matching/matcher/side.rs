//! One of the two programs, its references turned to what they reach.

use rustc_hash::FxHashMap as HashMap;

use crate::matching::fingerprint::{Function, Insn, Program};

/// What a reference reaches: a function, or data at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum To {
    Function(usize),
    Data(u64),
}

pub(super) struct Side<'a> {
    pub(super) p: &'a Program,
    /// The functions that refer to each.
    pub(super) users: Vec<Vec<usize>>,
    pub(super) at: HashMap<u64, usize>,
    pub(super) refs: Vec<Vec<(u32, To)>>,
    /// The shapes of each function's code, four instructions at a time,
    /// sorted.
    pub(super) grams: Vec<Vec<u64>>,
    /// The cells that hold function pointers, by address.
    pub(super) cells: HashMap<u64, usize>,
    /// Where data starts that code refers to.
    pub(super) starts: Vec<u64>,
}

impl<'a> Side<'a> {
    pub(super) fn new(p: &'a Program) -> Self {
        let at: HashMap<u64, usize> = p
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| (f.at, i))
            .collect();
        let to = |x: u64| at.get(&x).map_or(To::Data(x), |i| To::Function(*i));
        let refs: Vec<Vec<(u32, To)>> = p
            .functions
            .iter()
            .map(|f| f.refs.iter().map(|(i, x)| (*i, to(*x))).collect())
            .collect();
        let mut users: Vec<Vec<usize>> = vec![Vec::new(); refs.len()];
        for (i, r) in refs.iter().enumerate() {
            for (_, t) in r {
                if let To::Function(f) = t
                    && users[*f].last() != Some(&i)
                {
                    users[*f].push(i);
                }
            }
        }
        let mut starts: Vec<u64> = refs
            .iter()
            .flatten()
            .filter_map(|(_, t)| match t {
                To::Data(d) => Some(*d),
                To::Function(_) => None,
            })
            .collect();
        starts.sort_unstable();
        starts.dedup();
        Self {
            refs,
            users,
            grams: p.functions.iter().map(|f| grams(&f.code)).collect(),
            cells: p
                .pointers
                .iter()
                .filter_map(|(c, f)| Some((*c, *at.get(f)?)))
                .collect(),
            starts,
            at,
            p,
        }
    }

    pub(super) fn f(&self, i: usize) -> &'a Function {
        &self.p.functions[i]
    }

    pub(super) fn len(&self) -> usize {
        self.p.functions.len()
    }
}

pub(super) fn grams(code: &[Insn]) -> Vec<u64> {
    let mut v: Vec<u64> = if code.len() < 4 {
        code.iter().map(|i| u64::from(i.shape)).collect()
    } else {
        code.array_windows::<4>()
            .map(|w| w.iter().fold(0, |h, i| h << 16 | u64::from(i.shape)))
            .collect()
    };
    v.sort_unstable();
    v
}

/// Twice what two sorted lists share, over what they hold.
pub(super) fn dice<T: Ord>(a: &[T], b: &[T]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let (mut i, mut j, mut same) = (0, 0, 0u32);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                same += 1;
                (i, j) = (i + 1, j + 1);
            }
        }
    }
    2.0 * f64::from(same) / (a.len() + b.len()) as f64
}

//! Two functions' instructions paired: which is which in the other build.

use rustc_hash::FxHashMap as HashMap;

use super::fingerprint::Insn;

/// Matched instructions as runs the same distance apart in both: the first
/// and the last here, the first there.
pub type Run = (u64, u64, u64);

/// Alike instructions that make an anchor: this many in a row, once in
/// each function.
const ANCHOR: usize = 4;

/// The most cells a part between two anchors is compared whole in.
const CELLS: usize = 1 << 20;

/// The instructions of `a` and `b` paired, by index, in order: the same
/// ones, and between them those alike but for a register or a number.
#[must_use]
pub fn align(a: &[Insn], b: &[Insn]) -> Vec<(usize, usize)> {
    let same = |i: usize, j: usize| a[i].exact == b[j].exact;
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0, 0);
    for (ni, nj) in anchors(a, b).into_iter().chain([(a.len(), b.len())]) {
        if ni < i || nj < j {
            continue; // inside a run already grown over it
        }
        while i < ni && j < nj && same(i, j) {
            out.push((i, j));
            (i, j) = (i + 1, j + 1);
        }
        let (mut e, mut f) = (ni, nj);
        while e > i && f > j && same(e - 1, f - 1) {
            (e, f) = (e - 1, f - 1);
        }
        between(&a[i..e], &b[j..f], &mut |x, y| out.push((i + x, j + y)));
        out.extend((e..ni).zip(f..nj));
        (i, j) = (ni, nj);
        while i < a.len() && j < b.len() && same(i, j) {
            out.push((i, j));
            (i, j) = (i + 1, j + 1);
        }
    }
    out
}

/// Where a run of instructions that occurs once in each starts, the most
/// that go forward in both.
fn anchors(a: &[Insn], b: &[Insn]) -> Vec<(usize, usize)> {
    fn once(v: &[Insn]) -> HashMap<[u32; ANCHOR], Option<usize>> {
        let mut m = HashMap::with_capacity_and_hasher(v.len(), Default::default());
        for (i, w) in v.array_windows::<ANCHOR>().enumerate() {
            m.entry(w.map(|x| x.exact))
                .and_modify(|v| *v = None)
                .or_insert(Some(i));
        }
        m
    }
    let there = once(b);
    let mut found: Vec<(usize, usize)> = once(a)
        .into_iter()
        .filter_map(|(w, i)| Some((i?, (*there.get(&w)?)?)))
        .collect();
    found.sort_unstable();
    increasing(&found)
}

/// The longest chain of `pairs` (sorted) that goes forward in both.
#[must_use]
pub fn increasing(pairs: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut tails: Vec<usize> = Vec::new(); // the last pair of the best chain of each length
    let mut before: Vec<Option<usize>> = vec![None; pairs.len()];
    for (n, &(_, j)) in pairs.iter().enumerate() {
        let len = tails.partition_point(|&t| pairs[t].1 < j);
        before[n] = len.checked_sub(1).map(|l| tails[l]);
        if len == tails.len() {
            tails.push(n);
        } else {
            tails[len] = n;
        }
    }
    let mut chain = Vec::with_capacity(tails.len());
    let mut at = tails.last().copied();
    while let Some(n) = at {
        chain.push(pairs[n]);
        at = before[n];
    }
    chain.reverse();
    chain
}

/// The pairs of a part between two anchors that make the most of it: the
/// same instruction counts for more than two only alike.
fn between(a: &[Insn], b: &[Insn], pair: &mut impl FnMut(usize, usize)) {
    let w = b.len() + 1;
    if a.is_empty() || b.is_empty() || (a.len() + 1) * w > CELLS {
        return;
    }
    let worth = |i: usize, j: usize| -> u32 {
        if a[i].exact == b[j].exact {
            4
        } else {
            u32::from(a[i].shape == b[j].shape)
        }
    };
    // best[i][j]: of a[i..] and b[j..]
    let mut best = vec![0u32; (a.len() + 1) * w];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            let v = worth(i, j);
            let with = if v > 0 {
                v + best[(i + 1) * w + j + 1]
            } else {
                0
            };
            best[i * w + j] = with.max(best[(i + 1) * w + j]).max(best[i * w + j + 1]);
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let v = worth(i, j);
        let here = best[i * w + j];
        if v > 0 && here == v + best[(i + 1) * w + j + 1] {
            pair(i, j);
            (i, j) = (i + 1, j + 1);
        } else if here == best[(i + 1) * w + j] {
            i += 1;
        } else {
            j += 1;
        }
    }
}

/// The share of their instructions both functions have, of those paired.
#[must_use]
pub fn similarity(a: &[Insn], b: &[Insn], pairs: &[(usize, usize)]) -> f64 {
    let total = a.len() + b.len();
    if total == 0 {
        return 1.0;
    }
    let same = pairs
        .iter()
        .filter(|(i, j)| a[*i].exact == b[*j].exact)
        .count();
    2.0 * same as f64 / total as f64
}

/// The pairs as runs.
#[must_use]
pub fn runs(a: &[Insn], b: &[Insn], pairs: &[(usize, usize)]) -> Vec<Run> {
    let mut each: Vec<(u64, u64)> = pairs.iter().map(|(i, j)| (a[*i].at, b[*j].at)).collect();
    each.sort_unstable();
    let mut out: Vec<Run> = Vec::new();
    for (x, y) in each {
        match out.last_mut() {
            Some((first, last, there)) if y.wrapping_sub(x) == there.wrapping_sub(*first) => {
                *last = x;
            }
            _ => out.push((x, x, y)),
        }
    }
    out
}

/// Two lists matched in order, some of either left out, so that what
/// `alike` gives for the pairs (0 to 1) sums to the most; a pair under a
/// third isn't one.
#[must_use]
pub fn in_order(n: usize, m: usize, alike: impl Fn(usize, usize) -> f64) -> Vec<(usize, usize)> {
    let like: Vec<Vec<f64>> = (0..n)
        .map(|i| (0..m).map(|j| alike(i, j) - 1.0 / 3.0).collect())
        .collect();
    let mut best = vec![vec![0.0f64; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            best[i][j] = (best[i + 1][j + 1] + like[i][j].max(0.0))
                .max(best[i + 1][j])
                .max(best[i][j + 1]);
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < n && j < m {
        if like[i][j] > 0.0 && best[i][j] <= best[i + 1][j + 1] + like[i][j] {
            out.push((i, j));
            (i, j) = (i + 1, j + 1);
        } else if best[i + 1][j] >= best[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A letter an instruction, its case a register: `a` and `A` are alike.
    fn code(base: u64, s: &str) -> Vec<Insn> {
        (0u64..)
            .zip(s.bytes())
            .map(|(i, c)| Insn {
                at: base + 4 * i,
                exact: u32::from(c),
                shape: u16::from(c.to_ascii_lowercase()),
            })
            .collect()
    }

    fn pairs(a: &str, b: &str) -> Vec<(usize, usize)> {
        align(&code(0, a), &code(0, b))
    }

    fn each(v: &[(std::ops::Range<usize>, isize)]) -> Vec<(usize, usize)> {
        v.iter()
            .flat_map(|(r, by)| r.clone().map(move |i| (i, i.strict_add_signed(*by))))
            .collect()
    }

    #[test]
    fn the_same_instructions_pair() {
        assert_eq!(pairs("abcdef", "abcdef"), each(&[(0..6, 0)]));
        // two more there, one here gone
        assert_eq!(
            pairs("abcdefghijk", "abcxydefgijk"),
            each(&[(0..3, 0), (3..7, 2), (8..11, 1)])
        );
        assert_eq!(pairs("", "abc"), []);
        assert_eq!(pairs("aaaaaaaa", "aaaa"), each(&[(0..4, 0)]));
    }

    #[test]
    fn alike_ones_pair_where_none_is_the_same() {
        // `B` took another register; between `a` and `z` the same `c` wins
        // over the alike `C` before it
        assert_eq!(pairs("abz", "aBz"), each(&[(0..3, 0)]));
        assert_eq!(pairs("acz", "aCcz"), [(0, 0), (1, 2), (2, 3)]);
        let (a, b) = (code(0, "abz"), code(0, "aBz"));
        let s = similarity(&a, &b, &align(&a, &b));
        assert!((s - 2.0 / 3.0).abs() < 1e-9, "{s}");
    }

    #[test]
    fn pairs_as_runs() {
        let (a, b) = (code(0x1000, "abcdefg"), code(0x2000, "abcxdefg"));
        assert_eq!(
            runs(&a, &b, &align(&a, &b)),
            [(0x1000, 0x1008, 0x2000), (0x100c, 0x1018, 0x2010)]
        );
    }

    #[test]
    fn lists_are_matched_in_order() {
        let (a, b) = ("kxmmmz", "kymxmmmmz");
        let like = |i: usize, j: usize| {
            if a.as_bytes()[i] == b.as_bytes()[j] {
                1.0
            } else {
                0.0
            }
        };
        let got = in_order(a.len(), b.len(), like);
        assert_eq!(got.len(), 6);
        assert_eq!((got[0], got[1], got[5]), ((0, 0), (1, 3), (5, 8)));
        assert!(in_order(2, 0, |_, _| 1.0).is_empty());
    }
}

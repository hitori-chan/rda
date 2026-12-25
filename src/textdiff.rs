//! Line diffs (Myers' O(ND) algorithm, in linear space) and unified-diff
//! text, for `diff fn`.

/// One line of a diff: in both (`Same`), only the first (`Del`), only the
/// second (`Add`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Same(usize, usize),
    Del(usize),
    Add(usize),
}

/// The shortest edit script from `a` to `b`. Where lines are replaced, `a`'s
/// come first.
#[must_use]
pub fn diff<T: PartialEq>(a: &[T], b: &[T]) -> Vec<Op> {
    let mut same = Vec::new();
    let furthest = (a.len() + b.len()).div_ceil(2);
    let mut reached = [vec![0; 2 * furthest + 1], vec![0; 2 * furthest + 1]];
    common((a, 0), (b, 0), &mut reached, &mut same);
    let mut ops = Vec::new();
    let (mut x, mut y) = (0, 0);
    for (i, j) in same {
        ops.extend((x..i).map(Op::Del));
        ops.extend((y..j).map(Op::Add));
        ops.push(Op::Same(i, j));
        (x, y) = (i + 1, j + 1);
    }
    ops.extend((x..a.len()).map(Op::Del));
    ops.extend((y..b.len()).map(Op::Add));
    ops
}

/// Adds the pairs of lines a shortest script keeps to `same`, in order. `a`
/// and `b` are parts, each with where it starts. They are split where their
/// script is halfway, so that the memory grows with the lines, not with the
/// square of those that differ.
fn common<T: PartialEq>(
    (a, x): (&[T], usize),
    (b, y): (&[T], usize),
    reached: &mut [Vec<usize>; 2],
    same: &mut Vec<(usize, usize)>,
) {
    let start = a.iter().zip(b).take_while(|(a, b)| a == b).count();
    same.extend((0..start).map(|i| (x + i, y + i)));
    let (a, x, b, y) = (&a[start..], x + start, &b[start..], y + start);
    let ends = a.iter().rev().zip(b.iter().rev());
    let end = ends.take_while(|(a, b)| a == b).count();
    let (n, m) = (a.len() - end, b.len() - end);
    if n > 0 && m > 0 {
        let (i, j) = halfway(&a[..n], &b[..m], reached);
        common((&a[..i], x), (&b[..j], y), reached, same);
        common((&a[i..n], x + i), (&b[j..m], y + j), reached, same);
    }
    same.extend((0..end).map(|i| (x + n + i, y + m + i)));
}

/// Where a shortest script from `a` to `b` has made half of its changes: the
/// paths from the start and from the end, each a change longer every round,
/// meet there. `a` and `b` are not empty, and neither their first nor their
/// last lines are the same: there are changes on both sides of it.
fn halfway<T: PartialEq>(a: &[T], b: &[T], [ahead, back]: &mut [Vec<usize>; 2]) -> (usize, usize) {
    let (n, m) = (a.len(), b.len());
    // v[at(k)]: how far along diagonal k (x - y = k) a side has come, counted
    // from its own end; diagonal k of one side is delta - k of the other
    let delta = n.cast_signed() - m.cast_signed();
    let middle = (ahead.len() / 2).cast_signed();
    let at = |k: isize| (k + middle).cast_unsigned();
    // where round d gets to on diagonal k, before the lines both have
    let next = |v: &[usize], d: isize, k: isize| {
        let x = if k == -d || (k != d && v[at(k - 1)] < v[at(k + 1)]) {
            v[at(k + 1)]
        } else {
            v[at(k - 1)] + 1
        };
        (x, (x.cast_signed() - k).cast_unsigned())
    };
    (ahead[at(1)], back[at(1)]) = (0, 0);
    let mut d = 0;
    loop {
        for k in (-d..=d).step_by(2) {
            let from = next(ahead, d, k);
            let (mut x, mut y) = from;
            while x < n && y < m && a[x] == b[y] {
                (x, y) = (x + 1, y + 1);
            }
            ahead[at(k)] = x;
            if delta % 2 != 0 && (delta - k).abs() < d && x + back[at(delta - k)] >= n {
                return from;
            }
        }
        for k in (-d..=d).step_by(2) {
            let (mut x, mut y) = next(back, d, k);
            while x < n && y < m && a[n - 1 - x] == b[m - 1 - y] {
                (x, y) = (x + 1, y + 1);
            }
            back[at(k)] = x;
            if delta % 2 == 0 && (delta - k).abs() <= d && x + ahead[at(delta - k)] >= n {
                return (n - x, m - y);
            }
        }
        d += 1;
    }
}

/// `a` → `b` as a unified diff with `context` lines around each change
/// (empty when equal).
#[must_use]
pub fn unified(a: &[&str], b: &[&str], name_a: &str, name_b: &str, context: usize) -> String {
    use std::fmt::Write;
    let ops = diff(a, b);
    if ops.iter().all(|o| matches!(o, Op::Same(..))) {
        return String::new();
    }
    let mut out = format!("--- {name_a}\n+++ {name_b}\n");
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, o)| !matches!(o, Op::Same(..)))
        .map(|(i, _)| i)
        .collect();
    let mut i = 0;
    while i < changed.len() {
        // a hunk: changes no more than 2*context same lines apart
        let start = changed[i].saturating_sub(context);
        let mut end = changed[i];
        while i + 1 < changed.len() && changed[i + 1] - end <= 2 * context + 1 {
            i += 1;
            end = changed[i];
        }
        let end = (end + context + 1).min(ops.len());
        let hunk = &ops[start..end];
        // the first line of each side from here on: how many come before
        let a0 = ops[start..].iter().find_map(|o| match *o {
            Op::Same(x, _) | Op::Del(x) => Some(x),
            Op::Add(_) => None,
        });
        let b0 = ops[start..].iter().find_map(|o| match *o {
            Op::Same(_, y) | Op::Add(y) => Some(y),
            Op::Del(_) => None,
        });
        let na = hunk.iter().filter(|o| !matches!(o, Op::Add(_))).count();
        let nb = hunk.iter().filter(|o| !matches!(o, Op::Del(_))).count();
        // a side with no line in the hunk is named by the line before it
        let _ = writeln!(
            out,
            "@@ -{},{na} +{},{nb} @@",
            a0.unwrap_or(a.len()) + usize::from(na > 0),
            b0.unwrap_or(b.len()) + usize::from(nb > 0)
        );
        for o in hunk {
            let _ = match *o {
                Op::Same(x, _) => writeln!(out, " {}", a[x]),
                Op::Del(x) => writeln!(out, "-{}", a[x]),
                Op::Add(y) => writeln!(out, "+{}", b[y]),
            };
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(a: &[&str], b: &[&str], ops: &[Op]) -> Vec<String> {
        // the script turns a into b
        let mut out = Vec::new();
        for o in ops {
            match *o {
                Op::Same(x, y) => {
                    assert_eq!(a[x], b[y]);
                    out.push(a[x].to_string());
                }
                Op::Add(y) => out.push(b[y].to_string()),
                Op::Del(_) => {}
            }
        }
        out
    }

    /// The length of the longest common subsequence, by dynamic programming.
    fn lcs(a: &[u8], b: &[u8]) -> usize {
        let mut row = vec![0usize; b.len() + 1];
        for x in a {
            let mut diag = 0;
            for (j, y) in b.iter().enumerate() {
                let up = row[j + 1];
                row[j + 1] = if x == y { diag + 1 } else { up.max(row[j]) };
                diag = up;
            }
        }
        row[b.len()]
    }

    #[test]
    fn valid_and_minimal_on_many_inputs() {
        // a small alphabet makes many equal lines, the hard case
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = |k: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % k
        };
        for _ in 0..500 {
            let (n, m) = (next(40) as usize, next(40) as usize);
            let a: Vec<u8> = (0..n).map(|_| b'a' + next(4) as u8).collect();
            let b: Vec<u8> = (0..m).map(|_| b'a' + next(4) as u8).collect();
            let ops = diff(&a, &b);
            let (mut x, mut y) = (0, 0);
            for o in &ops {
                match *o {
                    Op::Same(i, j) => {
                        assert_eq!((i, j), (x, y), "in order");
                        assert_eq!(a[i], b[j]);
                        (x, y) = (x + 1, y + 1);
                    }
                    Op::Del(i) => {
                        assert_eq!(i, x);
                        x += 1;
                    }
                    Op::Add(j) => {
                        assert_eq!(j, y);
                        y += 1;
                    }
                }
            }
            assert_eq!((x, y), (n, m), "all of both");
            let same = ops.iter().filter(|o| matches!(o, Op::Same(..))).count();
            assert_eq!(same, lcs(&a, &b), "shortest: {a:?} → {b:?}");
        }
    }

    #[test]
    fn shortest_scripts() {
        let a = ["a", "b", "c", "a", "b", "b", "a"];
        let b = ["c", "b", "a", "b", "a", "c"];
        let ops = diff(&a, &b);
        assert_eq!(apply(&a, &b, &ops), b.map(String::from));
        assert_eq!(
            ops.iter().filter(|o| !matches!(o, Op::Same(..))).count(),
            5,
            "Myers' paper: D = 5"
        );
        let (a, b) = (["a", "b", "c", "d"], ["a", "b", "x", "d"]);
        assert_eq!(
            apply(&a, &b, &diff(&a, &b)),
            b.map(String::from),
            "common lines first"
        );
        assert!(diff::<&str>(&[], &[]).is_empty());
        assert_eq!(diff(&["x"], &[]), [Op::Del(0)]);
        assert_eq!(diff(&[], &["x"]), [Op::Add(0)]);
    }

    /// The most memory this process has had, in MiB.
    fn peak() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        let kib = line.split_whitespace().nth(1).unwrap();
        kib.parse::<u64>().unwrap() / 1024
    }

    #[test]
    fn unlike_texts_take_memory_for_their_lines_alone() {
        let a: Vec<u32> = (0..4000).collect();
        let b: Vec<u32> = (4000..8000).collect();
        let before = peak();
        assert_eq!(diff(&a, &b).len(), 8000);
        // each round's frontier kept would be 488 MiB
        assert!(peak() - before < 250, "{before} MiB, then {}", peak());
    }

    #[test]
    fn unified_hunks() {
        let a: Vec<String> = (1..=20).map(|i| format!("l{i}")).collect();
        let mut b = a.clone();
        b[2] = "changed".into();
        b.insert(15, "added".into());
        let (a, b): (Vec<&str>, Vec<&str>) = (
            a.iter().map(String::as_str).collect(),
            b.iter().map(String::as_str).collect(),
        );
        let u = unified(&a, &b, "a", "b", 2);
        assert_eq!(u.matches("@@").count(), 4, "two hunks: {u}");
        assert!(
            u.contains("@@ -1,5 +1,5 @@\n l1\n l2\n-l3\n+changed\n l4\n l5\n"),
            "{u}"
        );
        assert!(u.contains("+added"), "{u}");
        assert_eq!(unified(&a, &a, "a", "b", 3), "");
    }

    #[test]
    fn a_side_with_no_lines_names_the_line_before() {
        // as GNU diff -U 0
        let d = unified(&["a", "b"], &["a", "x", "b"], "A", "B", 0);
        assert!(d.contains("@@ -1,0 +2,1 @@"), "{d}");
        let d = unified(&["a", "x", "b"], &["a", "b"], "A", "B", 0);
        assert!(d.contains("@@ -2,1 +1,0 @@"), "{d}");
    }
}

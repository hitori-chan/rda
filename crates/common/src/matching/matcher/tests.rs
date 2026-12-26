use super::*;
use crate::matching::fingerprint::Datum;
use crate::matching::fingerprint::{Function, Insn, Vtable};
use crate::matching::symbols::{apart, numbered};

/// A program of functions given as `address: code; references`: a
/// letter an instruction, `*` one that refers to the next reference.
fn program(functions: &[(u64, &str, &[u64])]) -> Program {
    let one = |(at, code, to): &(u64, &str, &[u64])| {
        let mut to = to.iter();
        let mut refs = Vec::new();
        let code: Vec<Insn> = (0u32..)
            .zip(code.bytes())
            .map(|(i, c)| {
                if c == b'*' {
                    refs.push((i, *to.next().unwrap()));
                }
                Insn {
                    at: at + 4 * u64::from(i),
                    exact: u32::from(c),
                    shape: u16::from(c.to_ascii_lowercase()),
                }
            })
            .collect();
        let hash = code
            .iter()
            .fold(7, |h: u64, i| h.wrapping_mul(31) + u64::from(i.exact));
        Function {
            at: *at,
            hash,
            loose: hash,
            code,
            refs,
            ..Function::default()
        }
    };
    Program {
        functions: functions.iter().map(one).collect(),
        ..Program::default()
    }
}

/// (here, there, step) of each match.
fn found(a: &Program, b: &Program) -> Vec<(u64, u64, Step)> {
    let m = matched(a, b);
    m.functions
        .iter()
        .map(|m| (a.functions[m.a].at, b.functions[m.b].at, m.step))
        .collect()
}

const LONG: &str = "abcdefghijklmnopqrstuvwxyz";

#[test]
fn a_symbol_comes_first_and_its_link_number_is_none() {
    let mut a = program(&[
        (0x10, "abcd", &[]),
        (0x40, "efgh", &[]),
        (0x80, "ijkl", &[]),
    ]);
    // the code says otherwise
    let mut b = program(&[
        (0x10, "efgh", &[]),
        (0x40, "abcd", &[]),
        (0x80, "mnop", &[]),
    ]);
    for (p, names) in [
        (&mut a, ["_f", "_g.12", "_h"]),
        (&mut b, ["_f", "_g.4105", "_k"]),
    ] {
        for (f, n) in p.functions.iter_mut().zip(names) {
            f.symbols.push(n.into());
        }
    }
    let m = found(&a, &b);
    assert_eq!(
        m[..2],
        [(0x10, 0x10, Step::Symbol), (0x40, 0x40, Step::Symbol)]
    );
    assert!(apart(&a.functions[2], &b.functions[2]) && !apart(&a.functions[1], &b.functions[1]));
    assert!(numbered("_OUTLINED_FUNCTION_12") && !numbered("_OUTLINED_FUNCTION_"));
}

#[test]
fn calls_at_the_same_place_pair_what_code_cannot() {
    // four functions of one code, told apart by who calls them in what
    // order; the builds have them in another order
    let a = program(&[
        (0x100, "abcdefgh*i*jklmnopq", &[0x200, 0x210]),
        (0x200, "xy", &[]),
        (0x210, "xy", &[]),
        (0x220, "xy", &[]),
    ]);
    let b = program(&[
        (0x180, "xy", &[]),
        (0x190, "xy", &[]),
        (0x1a0, "xy", &[]),
        (0x400, "abcdefgh*i*jklmnopq", &[0x1a0, 0x180]),
    ]);
    let m = found(&a, &b);
    assert_eq!(m[0], (0x100, 0x400, Step::Code));
    assert!(m.contains(&(0x200, 0x1a0, Step::Calls)), "{m:?}");
    assert!(m.contains(&(0x210, 0x180, Step::Calls)), "{m:?}");
}

#[test]
fn methods_pair_by_discriminator_and_by_slot() {
    let code = ["ab", "ab", "ab", "ab"];
    let functions = |base: u64| -> Vec<(u64, &str, &[u64])> {
        (0u64..)
            .zip(code)
            .map(|(i, c)| (base + 16 * i, c, &[][..]))
            .collect()
    };
    let vtable = |slots: &[(u64, u16)]| Vtable {
        class: "C".into(),
        slots: slots
            .iter()
            .map(|(f, d)| (Some(*f), (*d > 0).then_some(*d)))
            .collect(),
    };
    let (mut a, mut b) = (program(&functions(0x100)), program(&functions(0x500)));
    // a method came in before the second
    a.vtables = vec![vtable(&[(0x100, 7), (0x110, 8), (0x120, 9)])];
    b.vtables = vec![vtable(&[(0x500, 7), (0x530, 5), (0x510, 8), (0x520, 9)])];
    let slot = |m: &[(u64, u64, Step)], x: u64| m.iter().find(|m| m.0 == x).map(|m| (m.1, m.2));
    let m = found(&a, &b);
    assert_eq!(slot(&m, 0x110), Some((0x510, Step::Slot)), "{m:?}");
    assert_eq!(slot(&m, 0x120), Some((0x520, Step::Slot)), "{m:?}");
}

#[test]
fn a_signed_slot_says_which_method_it_is() {
    // a method came in before the only one, which was written anew
    let mut a = program(&[(0x100, "abcd", &[])]);
    let mut b = program(&[(0x500, "abce", &[]), (0x600, "zyxwvutsrqponmlk", &[])]);
    let vtable = |slots: &[(u64, u16)]| Vtable {
        class: "C".into(),
        slots: slots.iter().map(|(f, d)| (Some(*f), Some(*d))).collect(),
    };
    a.vtables = vec![vtable(&[(0x100, 7)])];
    b.vtables = vec![vtable(&[(0x500, 5), (0x600, 7)])];
    let m = matched(&a, &b).functions;
    let m = m.iter().find(|m| m.a == 0).unwrap();
    assert_eq!((m.b, m.step), (1, Step::Slot));
    assert!(m.confidence > 0.7, "{m:?}");
}

#[test]
fn a_changed_function_pairs_by_what_it_refers_to() {
    let grown = "abcdef98765*ijkl43210";
    let mut a = program(&[
        (0x100, "abcdefgh*ijkl", &[0x8000]),
        (0x200, "mnopqrst*uvwx", &[0x8010]),
        (0x300, LONG, &[]),
    ]);
    let mut b = program(&[
        (0x100, "zyxwvuts*rqpo", &[0x9010]),
        (0x200, grown, &[0x9000]),
        (0x500, LONG, &[]),
    ]);
    for (p, base) in [(&mut a, 0x8000), (&mut b, 0x9000)] {
        for (at, text) in [(base, 11), (base + 0x10, 12)] {
            let datum = Datum {
                text: Some(text),
                ..Datum::default()
            };
            p.data.insert(at, datum);
        }
    }
    let m = matched(&a, &b);
    let to: HashMap<usize, usize> = m.functions.iter().map(|m| (m.a, m.b)).collect();
    assert_eq!(to.get(&2), Some(&2), "{to:?}");
    assert_eq!(to.get(&0), Some(&1), "{to:?}");
    assert_eq!(m.data.first().map(|d| (d.0, d.1)), Some((0x8000, 0x9000)));
}

#[test]
fn nothing_alike_is_no_match() {
    let a = program(&[(0x100, "abcdefghij", &[]), (0x200, LONG, &[])]);
    let b = program(&[(0x100, "0123456789", &[]), (0x900, "~!@#$%^&", &[])]);
    assert_eq!(found(&a, &b), []);
    assert_eq!(found(&a, &Program::default()), []);
}

/// Two programs of functions of one code, each referring to a text.
fn texts(a: &[u32], b: &[u32]) -> [Program; 2] {
    [a, b].map(|texts| {
        let refs: Vec<[u64; 1]> = texts.iter().map(|t| [0x8000 + u64::from(*t)]).collect();
        let functions: Vec<(u64, &str, &[u64])> = (1u64..)
            .zip(&refs)
            .map(|(i, r)| (0x100 * i, "abcdefgh*ijklm", &r[..]))
            .collect();
        let mut p = program(&functions);
        for (t, r) in texts.iter().zip(&refs) {
            let datum = Datum {
                text: Some(*t),
                ..Datum::default()
            };
            p.data.insert(r[0], datum);
        }
        p
    })
}

#[test]
fn another_text_in_place_of_one_there_speaks_against() {
    // a class's code is another's but for the name it refers to: here 1,
    // there 2 and 1; a program without 1 may have it changed to 2
    let against = |a: &[u32], b: &[u32]| {
        let [a, b] = texts(a, b);
        let (sa, sb) = (Side::new(&a), Side::new(&b));
        let mut c = Content::new([&a, &b], [&sa.grams, &sb.grams]);
        c.weigh([&[0], &[0]]);
        c.compare([(0, 0)].into_iter());
        c.of(0, 0).against
    };
    assert_eq!(against(&[1], &[2, 1]), 1);
    assert_eq!(against(&[1], &[2]), 0);
    assert_eq!(against(&[1], &[1, 2]), 0);
    let e = Evidence {
        code: 0.97,
        size: 18.0,
        order: 1.0,
        ..Evidence::default()
    };
    assert!(Evidence { against: 1.0, ..e }.odds() < e.odds() - 2.0);
    let [a, b] = texts(&[1], &[2, 1, 3]);
    assert_eq!(found(&a, &b).first().map(|m| m.1), Some(0x200));
}

#[test]
fn functions_without_code_are_no_match_by_it() {
    let one = |at: u64| {
        program(&[
            (0x100, "abcdefgh*ijkl*mnop", &[at, at + 8]),
            (at, "", &[]),
            (at + 8, "", &[]),
        ])
    };
    let m = found(&one(0x900), &one(0xa00));
    assert!(m.iter().all(|m| m.2 != Step::Code || m.0 == 0x100), "{m:?}");
    assert!(m.contains(&(0x100, 0x100, Step::Code)), "{m:?}");
}

use super::code::{after, masked, pages};
use super::*;

const OLD: &[u8] = include_bytes!("../../../../tests/fixtures/kc_old");
const NEW: &[u8] = include_bytes!("../../../../tests/fixtures/kc_new");

fn both() -> (Cache, Cache) {
    let read = |d: &[u8]| Cache::parse(d.to_vec()).unwrap();
    (read(OLD), read(NEW))
}

#[test]
fn two_builds_of_an_image() {
    let (a, b) = both();
    let c = compare(&a, &b, "com.test.one");
    let mut changed: Vec<(String, &Change)> = (c.changed.iter())
        .map(|c| (c.here.name.clone().unwrap(), &c.how))
        .collect();
    changed.sort_by(|x, y| x.0.cmp(&y.0));
    let numbers = |a: &str, b: &str| Change::Numbers(vec![(a.into(), b.into())]);
    assert_eq!(
        changed,
        [
            ("__ZN3Foo3barEi".to_string(), &Change::Code),
            ("_callee".into(), &Change::Calls),
            ("_f.cold.2".into(), &numbers("22", "24")),
            ("_field".into(), &Change::Code),
            ("_line".into(), &numbers("100", "103")),
        ]
    );
    let names =
        |v: &[Function]| -> Vec<String> { v.iter().filter_map(|f| f.name.clone()).collect() };
    assert_eq!(names(&c.only_a), ["_gone"]);
    assert_eq!(names(&c.only_b), ["__ZN3Foo5addedEv"]);
    // a page read in another block, a jump table's cases, a link's
    // number, no symbol, a cold part
    assert_eq!(c.same, 5);
}

/// Which function of `com.test.bare` it is, in either build: its first
/// instruction, `ADD X0, Xn, #16 * …`, says.
fn seed(f: &Function) -> u32 {
    f.words[0] >> 10 & 0xfff
}

#[test]
fn functions_without_symbols_that_changed_and_moved() {
    let (a, b) = both();
    let c = compare(&a, &b, "com.test.bare");
    let mut pairs: Vec<(u32, u32)> = (c.changed.iter())
        .map(|c| (seed(&c.here), seed(&c.there)))
        .collect();
    pairs.sort_unstable();
    assert_eq!(pairs.len(), 6);
    assert!(pairs.iter().all(|(a, b)| a == b), "{pairs:?}");
    assert!(c.changed.iter().all(|c| c.confidence >= Some(SURE)));
    assert_eq!((c.only_a.len(), c.only_b.len(), c.same), (1, 1, 0));
    let rows = functions(&c, |at| format!("sub_{at:X}"));
    let sure = |r: &serde_json::Value| r["confidence"].as_f64();
    assert_eq!(rows.iter().filter_map(sure).count(), 6, "{rows:?}");
}

#[test]
fn what_an_image_tells_of_its_functions() {
    let (_, b) = both();
    let p = b.program("com.test.bare");
    // the texts, by the code that says them
    let texts: Vec<Option<u32>> = (p.functions.iter())
        .flat_map(|f| f.refs.iter().filter_map(|(_, to)| p.data.get(to)))
        .map(|d| d.text)
        .collect();
    assert_eq!(texts.len(), 2);
    assert!(texts[0].is_some() && texts[1].is_some() && texts[0] != texts[1]);
    // -caller's calls of -called and -full
    let at: Vec<u64> = p.functions.iter().map(|f| f.at).collect();
    let calls = |i: usize| -> Vec<u64> { p.functions[i].refs.iter().map(|r| r.1).collect() };
    assert_eq!(calls(5), [at[4], at[6]]);
    // the slots of its vtable, and who signs them
    let slot = |i: usize, disc: u16| (Some(at[i]), Some(disc));
    assert_eq!(p.vtables.len(), 1);
    assert_eq!(p.vtables[0].class, "3Dev");
    assert_eq!(
        p.vtables[0].slots,
        [slot(0, 0x1111), slot(3, 0x5a17), slot(2, 0xb2c6)]
    );
    assert_eq!(p.pointers.len(), 3);
    // a call through a stub is one of what the stub jumps to
    let p = b.program("com.test.one");
    let line = p.functions.iter().find(|f| f.name == "_line").unwrap();
    let to = &p.data[&line.refs[0].1];
    assert_eq!(to.symbols, ["_IOLog"]);
    assert!(b.program("com.test.none").functions.is_empty());
}

#[test]
fn a_page_is_followed_through_the_code() {
    // ADRP X20; CBZ X0, +3; LDR X1, [X20,#8]; RET; LDR X2, [X20,#8]
    let code = [
        0x9000_0014,
        0xb400_0060,
        0xf940_0681,
        0xd65f_03c0,
        0xf940_0682,
    ];
    assert_eq!(pages(&code).map_mask(20), [false, true, true, true, true]);
    // a loop's page comes round: B back to a read before the ADRP
    let code = [0xf940_0681, 0x9000_0014, 0x17ff_fffe];
    assert_eq!(pages(&code).map_mask(20), [true, true, true]);
    // CBZ X0, +3; ADRP X20; BL panic; then a block of the CBZ's alone
    let code = [0xb400_0060, 0x9000_0014, 0x9400_0100, 0xf940_0681];
    assert_eq!(pages(&code).map_mask(20), [false, false, true, false]);
    // written since: X20 is an object's address, its offset stays
    let code = [0x9000_0014, 0xf940_0294, 0xf940_0681];
    assert_eq!(pages(&code).map_mask(20), [false, true, false]);
    let (words, _) = masked(code.to_vec(), 0);
    assert_eq!(words, [0x9000_0014, 0xf940_0294, 0xf940_0681]);
    // a call keeps X19 to X29 alone
    assert_eq!(after(0x9400_0010, u32::MAX >> 1), 0x3ff8_0000);
}

#[test]
fn a_loop_on_itself_is_no_call() {
    // MOV W0, #1, then `b .` or `b +0x100`
    let f = |branch: u32, callee: Option<&str>| {
        let (words, out) = masked(vec![0x5280_0020, branch], 0);
        Function {
            words,
            calls: out.iter().map(|_| callee.map(str::to_string)).collect(),
            ..Function::default()
        }
    };
    let (hang, jump) = (f(0x1400_0000, None), f(0x1400_0040, Some("_reboot")));
    assert_eq!(hang.words, jump.words);
    for (a, b) in [(&hang, &jump), (&jump, &hang)] {
        let c = Pairs {
            to: vec![Some((0, None))],
            taken: vec![true],
            a: vec![a.clone()],
            b: vec![b.clone()],
            both: HashSet::default(),
        }
        .done();
        assert_eq!((c.same, &c.changed[0].how), (0, &Change::Calls));
    }
    assert_eq!(hang.change(&f(0x1400_0040, None)), Some(Change::Calls));
    assert_eq!(jump.change(&f(0x1400_0080, Some("_reboot"))), None);
}

fn named(name: &str, words: &[u32]) -> Function {
    Function {
        name: Some(name.to_string()),
        key: cache::key(name),
        words: words.to_vec(),
        ..Function::default()
    }
}

/// What each of `a` is in `b`, once symbols and code have told theirs.
fn told(a: Vec<Function>, b: Vec<Function>) -> Vec<Option<(usize, Option<f64>)>> {
    let blank = |n: usize| Program {
        functions: vec![Default::default(); n],
        ..Program::default()
    };
    let (here, there) = (blank(a.len()), blank(b.len()));
    let mut p = Pairs::new(a, b);
    p.matched(&here, &there);
    p.to
}

/// `set` and `clear` have the same code: neither is the other because one
/// of each is gone.
#[test]
fn a_symbol_both_have_is_not_anothers() {
    let code = &[0xd503_245f, 0x5280_0000, 0xd65f_03c0];
    let (set, clear) = (named("_set", code), named("_clear", code));
    let twice = |f: &Function| vec![f.clone(), f.clone()];
    let both = |x: &Function, y: &Function| [twice(x), vec![y.clone()]].concat();
    let to = told(both(&set, &clear), both(&clear, &set));
    // two of `_set` here, one there
    assert_eq!(to, [Some((2, None)), None, Some((0, None))]);
    // what has no symbol on a side may be either's
    let to = told(vec![set], vec![named("", code)]);
    assert_eq!(to, [Some((0, None))]);
}

/// Each file's own `init`: the most alike are the same, wherever they are.
#[test]
fn namesakes_by_likeness() {
    let long: Vec<u32> = (0..40).map(|i| 0x9100_0000 | i << 10).collect();
    let (mut longer, short) = (long.clone(), vec![0x5280_0000, 0xd65f_03c0, 0xd503_201f]);
    longer.push(0xd503_201f);
    let mut shorter = short.clone();
    shorter.pop();
    let a = vec![named("_init", &long), named("_init", &short)];
    let to = told(
        a.clone(),
        vec![named("_init", &shorter), named("_init", &longer)],
    );
    assert_eq!(to.iter().map(|t| t.unwrap().0).collect::<Vec<_>>(), [1, 0]);
    assert!(to.iter().all(|t| t.unwrap().1.unwrap() > SURE));
    // nothing alike: no telling which is which
    let other = |w: u32| named("_init", &[w; 30]);
    assert_eq!(
        told(a, vec![other(0xb900_0000), other(0xf900_0000)]),
        [None, None]
    );
}

trait Mask {
    fn map_mask(&self, register: u32) -> Vec<bool>;
}
impl Mask for Vec<u32> {
    fn map_mask(&self, register: u32) -> Vec<bool> {
        self.iter().map(|m| m & 1 << register != 0).collect()
    }
}

/// The registers of X0 to X30 each instruction writes.
#[test]
fn what_an_instruction_writes() {
    let all = u32::MAX >> 1;
    for (word, registers) in [
        (0xf940_0841, &[1u32][..]), // LDR X1, [X2,#16]
        (0xf900_0841, &[]),         // STR X1, [X2,#16]
        (0xf841_0c41, &[1, 2]),     // LDR X1, [X2,#16]!
        (0xf801_0441, &[2]),        // STR X1, [X2],#16
        (0xfd40_0841, &[]),         // LDR D1, [X2,#16]
        (0xf980_2111, &[]),         // PRFM
        (0xa941_0c41, &[1, 3]),     // LDP X1, X3, [X2,#16]
        (0xa8c1_0c41, &[1, 2, 3]),  // LDP X1, X3, [X2],#16
        (0xa901_0c41, &[]),         // STP X1, X3, [X2,#16]
        (0xf829_0108, &[8]),        // LDADD X9, X8, [X8]
        (0xf820_0441, &[1]),        // LDRAA X1, [X2]
        (0x88a2_fd5f, &[2, 3]),     // CASL W2, WZR, [X10] (CASP's pair)
        (0x4cdf_a8f4, &[7]),        // LD1 {V20,V21}, [X7],#32
        (0x9100_4041, &[1]),        // ADD X1, X2, #16
        (0xeb11_021f, &[]),         // CMP X16, X17
        (0xfa41_1044, &[]),         // CCMP X2, X1, #4, NE
        (0x1e58_c109, &[9]),        // FCVTZS W9, D8, #16
        (0x9e66_0041, &[1]),        // FMOV X1, D2
        (0x1e62_0041, &[]),         // SCVTF D1, W2
        (0xd53b_d041, &[1]),        // MRS X1, TPIDR_EL0
        (0xd65f_03c0, &[]),         // RET
    ] {
        let written = registers.iter().fold(0, |m, r| m | 1 << r);
        assert_eq!(all & !after(word, all), written, "{word:#x}");
    }
    // MOV X1, X2 copies a page's address, or what isn't one
    assert_eq!(after(0xaa02_03e1, 1 << 2), 0b110);
    assert_eq!(after(0xaa02_03e1, 1 << 1), 0);
}

#[test]
fn a_broken_file_is_read_without_a_panic() {
    // the headers, and the bare image's functions, vtable and symbols
    let places: Vec<usize> = [
        0..0x400,
        0x8000..0x8400,
        0xb000..0xb200,
        0x10000..0x10300,
        0x11100..0x11130,
        0x13000..0x13080,
    ]
    .into_iter()
    .flatten()
    .collect();
    crate::matching::each(&places, |&at| {
        for value in [0, 0x7f, 0xff] {
            let mut d = OLD.to_vec();
            d[at] = value;
            if let Ok(c) = Cache::parse(d) {
                for n in c.images() {
                    let f = c.functions(n);
                    assert_eq!(f.len(), c.program(n).functions.len());
                    let known = Pairs::new(f.clone(), f);
                    assert_eq!(known.done().changed.len(), 0);
                }
            }
        }
    });
    assert!(Cache::parse(OLD[..0x100].to_vec()).is_err());
    assert!(Cache::parse(b"\x7fELF".to_vec()).is_err());
}

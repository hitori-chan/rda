use super::code::{after, masked, pages};
use super::*;

const OLD: &[u8] = include_bytes!("../../../../tests/fixtures/kc_old");
const NEW: &[u8] = include_bytes!("../../../../tests/fixtures/kc_new");

fn one(d: &[u8]) -> Vec<Function> {
    Cache::parse(d.to_vec()).unwrap().functions("com.test.one")
}

#[test]
fn two_builds_of_an_image() {
    let c = compare(one(OLD), one(NEW));
    let mut changed: Vec<(String, &Change)> = c
        .changed
        .iter()
        .map(|(f, _, how)| (f.name.clone().unwrap(), how))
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
        let c = compare(vec![a.clone()], vec![b.clone()]);
        assert_eq!((c.same, &c.changed[0].2), (0, &Change::Calls));
    }
    assert_eq!(hang.change(&f(0x1400_0040, None)), Some(Change::Calls));
    assert_eq!(jump.change(&f(0x1400_0080, Some("_reboot"))), None);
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
    for at in (0..0x400).chain(0x8000..0x8400).chain(0xb000..0xb200) {
        for value in [0, 0x7f, 0xff] {
            let mut d = OLD.to_vec();
            d[at] = value;
            if let Ok(c) = Cache::parse(d) {
                let names: Vec<String> = c.images().map(str::to_string).collect();
                for n in names {
                    let f = c.functions(&n);
                    assert_eq!(compare(f.clone(), f).only_a, []);
                }
            }
        }
    }
    assert!(Cache::parse(OLD[..0x100].to_vec()).is_err());
    assert!(Cache::parse(b"\x7fELF".to_vec()).is_err());
}

//! ARM64 instructions with what a link places masked.

const NOP: u32 = 0xd503_201f;

/// Where a branch at instruction `i` goes, in instructions, and the bits
/// its offset takes. None: `w` is no branch with an offset.
pub(super) fn branch(w: u32, i: usize) -> Option<(i64, u32)> {
    let (shift, bits) = if w & 0x7c00_0000 == 0x1400_0000 {
        (0, 26) // B, BL
    } else if w & 0xff00_0000 == 0x5400_0000 || w & 0x7e00_0000 == 0x3400_0000 {
        (5, 19) // B.cond, CBZ, CBNZ
    } else if w & 0x7e00_0000 == 0x3600_0000 {
        (5, 14) // TBZ, TBNZ
    } else {
        return None;
    };
    let mask = ((1u32 << bits) - 1) << shift;
    let offset = i64::from((w & mask) >> shift) << (64 - bits) >> (64 - bits);
    Some((i as i64 + offset, mask))
}

/// A function's instructions with every address masked, and where its
/// branches out of it go. An address is a branch's offset out of the
/// function, a page (`ADRP`), an offset in one, or one from the PC.
pub(super) fn masked(mut words: Vec<u32>, at: u64) -> (Vec<u32>, Vec<u64>) {
    while words.last().is_some_and(|&w| w == NOP || w == 0) {
        words.pop(); // what aligns the next function
    }
    let pages = pages(&words);
    let mut out = Vec::new();
    let n = words.len() as i64;
    for (i, w) in words.iter_mut().enumerate() {
        if let Some((to, mask)) = branch(*w, i) {
            if !(0..n).contains(&to) {
                out.push(at.wrapping_add_signed(to * 4));
                *w &= !mask;
            }
        } else if *w & 0x1f00_0000 == 0x1000_0000 {
            *w &= 0x9f00_001f; // ADR, ADRP
        } else if *w & 0x3b00_0000 == 0x1800_0000 {
            *w &= 0xff00_001f; // LDR of a literal
        } else if in_page(*w) && pages[i] & 1 << (*w >> 5 & 31) != 0 {
            *w &= !(0xfff << 10);
        }
    }
    (words, out)
}

/// The page an `ADRP` at `at` makes.
pub(super) fn page_of(w: u32, at: u64) -> u64 {
    let pages = i64::from((w >> 5 & 0x7_ffff) << 2 | w >> 29 & 3) << 43 >> 43;
    (at & !0xfff).wrapping_add_signed(pages << 12)
}

/// `w` takes the low 12 bits of an address: `ADD X, X, #imm`, or a load or
/// store with an unsigned offset.
pub(super) fn in_page(w: u32) -> bool {
    w & 0xffc0_0000 == 0x9100_0000 || w & 0x3b00_0000 == 0x3900_0000
}

/// The registers (a bit each) that hold a page's address (`ADRP`) as each
/// instruction runs. The branches are followed: a register read holds one
/// on every way there or on none, so one way that says so is enough. The
/// way out of a call isn't taken where a branch leads too: the call may be
/// to `panic`, and what follows it another block.
pub(super) fn pages(words: &[u32]) -> Vec<u32> {
    let n = words.len();
    let mut at = vec![0u32; n];
    loop {
        let mut again = false;
        // what falls into the next instruction, and what a BR leaves for the
        // cases of its switch
        let (mut live, mut falls, mut cases) = (0u32, true, 0u32);
        let mut reached = vec![false; n];
        let mut called = false;
        for i in 0..n {
            if falls && !(called && reached[i]) {
                at[i] |= live;
            } else if !reached[i] {
                at[i] |= cases;
            }
            let w = words[i];
            live = after(w, at[i]);
            if let Some((to, _)) = branch(w, i)
                && w & 0xfc00_0000 != 0x9400_0000
                && let Ok(to) = usize::try_from(to)
                && to < n
            {
                reached[to] = true;
                if at[to] | live != at[to] {
                    at[to] |= live;
                    again |= to <= i;
                }
            }
            let through = through_register(w);
            called = w & 0xfc00_0000 == 0x9400_0000 || through == Some(1);
            if through == Some(0) {
                cases |= live;
            }
            // a call comes back; B, BR, RET and ERET don't
            falls = through.is_none_or(|op| op == 1) && w & 0xfc00_0000 != 0x1400_0000;
        }
        if !again {
            return at;
        }
    }
}

/// What a branch through a register is, by its bits: 0 a jump (BR, BRAA),
/// 1 a call (BLR, BLRAA), else a return (RET, RETAB, ERET).
fn through_register(w: u32) -> Option<u32> {
    (w & 0xfe00_0000 == 0xd600_0000).then_some(w >> 21 & 7)
}

/// The registers of `pages` that hold a page's address once `w` ran.
pub(super) fn after(w: u32, pages: u32) -> u32 {
    let (rd, rn, rm) = (1 << (w & 31), 1 << (w >> 5 & 31), 1 << (w >> 16 & 31));
    if w & 0x9f00_0000 == 0x9000_0000 {
        return (pages | rd) & !(1 << 31); // ADRP
    }
    if pages == 0 {
        return 0;
    }
    if w & 0xffe0_ffe0 == 0xaa00_03e0 {
        // MOV Xd, Xm
        return if pages & rm != 0 {
            (pages | rd) & !(1 << 31)
        } else {
            pages & !rd
        };
    }
    if w & 0xfc00_0000 == 0x9400_0000 || through_register(w) == Some(1) {
        return pages & !0x4007_ffff; // a call: X0 to X18, X30
    }
    let vector = w & 1 << 26 != 0;
    let load = w & 1 << 22 != 0;
    let written = match w >> 25 & 15 {
        8 | 9 => rd,
        // CCMP and CCMN set flags alone
        5 | 13 if w & 0x3fe0_0000 != 0x3a40_0000 => rd,
        // a vector's lane, a float or its bits to a register
        7 | 15 if w & 0xbfe0_fc00 == 0x0e00_3c00 || to_general(w) => rd,
        10 if w & 0xfff0_0000 == 0xd530_0000 => rd, // MRS
        4 | 6 | 12 | 14 => match w >> 27 & 7 {
            // a pair, and its base when it moves
            5 => {
                let pair = if load && !vector {
                    rd | 1 << (w >> 10 & 31)
                } else {
                    0
                };
                pair | if w & 1 << 23 != 0 { rn } else { 0 }
            }
            3 if !vector => rd, // of a literal, or a tag
            1 if vector => {
                if w & 1 << 23 != 0 {
                    rn
                } else {
                    0
                }
            } // LD1, ST1
            1 if load => rd | 1 << (w >> 10 & 31),
            1 => rm | rm << 1, // whether an exclusive store did, what CASP read
            7 => {
                let unsigned = w & 1 << 24 != 0;
                // LDADD, SWP and the like (00) and LDRAA (x1) load, whatever
                // the bits that tell a load from a store say
                let other = !unsigned && w & 1 << 21 != 0 && w >> 10 & 3 != 2;
                let base = !unsigned && w & 0x400 != 0 && (!other || w & 0x800 != 0);
                let hint = w & 0xffc0_0000 == 0xf980_0000; // PRFM
                let value = !vector && !hint && (other || w >> 22 & 3 != 0);
                (if value { rd } else { 0 }) | if base { rn } else { 0 }
            }
            _ => 0,
        },
        _ => 0,
    };
    pages & !written
}

/// `w` moves a float, or its integer value, to a general register.
pub(super) fn to_general(w: u32) -> bool {
    let what = w >> 16 & 7;
    w & 0x5f20_fc00 == 0x1e20_0000 && !matches!(what, 2 | 3 | 7)
        || w & 0x5f20_0000 == 0x1e00_0000 && what < 2 // a fixed point's
}

/// The number a `MOV` moves: a part of one above bit 15 as `0x12<<16`.
pub(super) fn number(w: u32) -> String {
    let n = w >> 5 & 0xffff;
    match w >> 21 & 3 {
        0 if w & 0x6000_0000 == 0 => format!("-{}", n + 1), // MOVN
        0 => n.to_string(),
        part => format!("{n:#x}<<{}", part * 16),
    }
}

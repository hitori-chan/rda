//! A Rust library's string literals. They lie one after another with no NUL
//! between them: a table of slices says where each of `NAMES` is, the code
//! where `say`'s are, and `colour`'s are the arms of a `match`, which LLVM
//! turns into an array of addresses and one of lengths. The symbol
//! `rust_eh_personality` tells IDA whose program it is.
//!   rustc -O -C panic=abort -C strip=symbols --crate-type cdylib \
//!     -C link-arg=-nostdlib -o literals literals.rs
#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn emit(text: *const u8, len: usize) -> u32 {
    unsafe { core::ptr::read_volatile(text.wrapping_add(len)) as u32 }
}

static NAMES: [&str; 3] = ["north by northwest", "south of the border", "east of eden"];

#[unsafe(no_mangle)]
pub extern "C" fn pick(i: usize) -> u32 {
    let name = NAMES[i % 3];
    emit(name.as_ptr(), name.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn say(why: u32, x: u32) -> u32 {
    let s = |s: &str| emit(s.as_ptr(), s.len());
    match why {
        0 => s("connection refused") + x,
        1 => s("broken pipe") * x,
        _ => s("already exists"),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn colour(n: u32) -> u32 {
    let s = match n {
        0 => "crimson",
        1 => "ultramarine",
        2 => "chartreuse",
        3 => "vermilion",
        4 => "aquamarine",
        _ => "transparent",
    };
    emit(s.as_ptr(), s.len())
}

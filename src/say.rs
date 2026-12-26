//! What rda says on stderr: notes, messages without what a terminal obeys,
//! and words as a shell reads them back.

use std::io::Write;

/// Writes `text` to stderr. A reader that is gone (`2>&1 | head`) doesn't
/// stop the command, as `eprint!` would.
pub fn say(text: &str) {
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// A terminal obeys `c` rather than show it: a control character (C0, DEL,
/// C1), or one that has the text after it read from right to left.
#[must_use]
pub fn obeyed(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `c` as rda prints one that is `obeyed`: `\x1b`, `\u202e`.
pub fn push_obeyed(out: &mut String, c: char) {
    use std::fmt::Write as _;
    let n = u32::from(c);
    let _ = if n < 0x100 {
        write!(out, "\\x{n:02x}")
    } else {
        write!(out, "\\u{n:04x}")
    };
}

/// `text` without what a terminal obeys: a message may hold a name of the
/// binary's, and its escape sequences print as `\x1b`.
#[must_use]
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if obeyed(c) && !matches!(c, '\n' | '\t') {
            push_obeyed(&mut out, c);
        } else {
            out.push(c);
        }
    }
    out
}

/// A message as `printable` has it, its further lines indented when one of
/// them starts flush, or as a tip: a file's name with a line break in it
/// starts no line that reads as rda's, and a caret stays under what it
/// points to.
#[must_use]
pub fn message(text: &str) -> String {
    let text = printable(text);
    let mut lines = text.split('\n');
    let mut out = lines.next().unwrap_or_default().to_owned();
    let flush = |l: &str| !l.is_empty() && !l.starts_with(' ') || l.starts_with("  tip:");
    let indent = if lines.clone().any(flush) { "  " } else { "" };
    for line in lines {
        out.push('\n');
        if !line.is_empty() {
            out.push_str(indent);
        }
        out.push_str(line);
    }
    out
}

/// stderr lines are `[rda] …`.
pub fn note(quiet: bool, msg: &str) {
    if !quiet {
        say(&format!("[rda] {}\n", message(msg)));
    }
}

thread_local! {
    static AFTER: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A note that belongs after the answer (the line saying a list was cut):
/// printed once stdout has the answer, by `notes_after`; -q keeps it.
pub fn note_after(msg: &str) {
    AFTER.with(|a| a.borrow_mut().push(msg.to_string()));
}

/// The notes `note_after` kept, now.
pub fn notes_after() {
    for m in AFTER.with(std::cell::RefCell::take) {
        note(false, &m);
    }
}

/// A word as a shell reads it back: bare when plain, else in '…'.
#[must_use]
pub fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._+-:@%,=".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_starts_no_line_of_a_message() {
        assert_eq!(
            message("opening x\n[rda] it is signed\x1b[2K"),
            "opening x\n  [rda] it is signed\\x1b[2K"
        );
        assert_eq!(message("a:\n    b\n\n  c\n"), "a:\n    b\n\n  c\n");
        assert_eq!(message("1:3: no\nfoo(\n  ^"), "1:3: no\n  foo(\n    ^");
        assert_eq!(message("no x\n  tip: y"), "no x\n    tip: y");
    }
}

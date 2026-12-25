//! The filter language (`-f 'size > 100 AND name ~ init'`): an expression
//! parsed once (`parse`), with what its operands mean as text, number and
//! address, rows tested against it, and what of it IDA can apply already.
//! docs/SYNTAX.md has the language.

mod parse;

use std::cmp::Ordering;
use std::fmt;

use regex::{Regex, RegexBuilder};
use serde_json::Value as Json;

use crate::error::{Error, Result};
use crate::render::is_blank;

/// A parsed expression.
#[derive(Debug, Clone)]
pub struct Filter(Expr);

#[derive(Debug, Clone)]
enum Expr {
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Not(Box<Expr>),
    Is(Field, Test),
}

/// What a condition asks of its field.
#[derive(Debug, Clone)]
enum Test {
    Exists,
    Empty,
    Null,
    Compare(Op, Operand),
    In(Vec<Operand>),
    Text(Place, Text),
    Matches(Regex),
}

impl Filter {
    /// Parse an expression. Everything wrong with it is an error here, a bad
    /// regular expression too: nothing is fetched for it.
    pub fn parse(input: &str) -> Result<Filter> {
        parse::parse(input).map(Filter)
    }

    /// Whether the row passes. An error: a comparison that has no answer.
    pub fn keeps(&self, row: &Json) -> Result<bool> {
        self.0.keeps(row)
    }

    /// `field ~ text`, built by the program.
    #[must_use]
    pub fn containing(field: &str, text: &str) -> Filter {
        let test = Test::Text(Place::Anywhere, Text::new(text));
        Filter(Expr::Is(Field::named(field), test))
    }

    /// `field =~ regex`, built by the program.
    pub fn matching(field: &str, regex: &str) -> Result<Filter> {
        let test = Test::Matches(compile(regex)?);
        Ok(Filter(Expr::Is(Field::named(field), test)))
    }

    /// Both must hold: self, then other.
    #[must_use]
    pub fn and(self, other: Filter) -> Filter {
        Filter(Expr::All(vec![self.0, other.0]))
    }

    /// The rows' top-level fields the expression reads (`a` of `a.b[0]`), in
    /// the order written, one entry for each comparison.
    #[must_use]
    pub fn fields(&self) -> Vec<&str> {
        let mut all = Vec::new();
        self.0.each(false, &mut |f, _, _| all.push(f.top()));
        all
    }

    /// Every `field ~ text` that is not under a NOT: (field, text as written).
    #[must_use]
    pub fn texts(&self) -> Vec<(&str, &str)> {
        let mut all = Vec::new();
        self.0.each(false, &mut |f, test, negated| {
            if let Test::Text(Place::Anywhere, t) = test
                && !negated
            {
                all.push((f.name.as_str(), t.written.as_str()));
            }
        });
        all
    }

    // What IDA can apply already, so that it sends fewer rows. Each may let
    // more through than the filter does, never less.

    /// Text every kept row's `field` contains, in any case, and whether that
    /// alone is the whole filter.
    #[must_use]
    pub fn text_for(&self, field: &str) -> Option<(String, bool)> {
        self.pushed(field, |test| match test {
            Test::Text(place, t) => Some((t.written.clone(), *place == Place::Anywhere)),
            _ => Some((test.required()?.to_string(), false)),
        })
    }

    /// The same for `field =~ RE`, as Python's `re` reads what the `regex`
    /// crate does in RE; None: not known.
    #[must_use]
    pub fn regex_for(&self, field: &str) -> Option<(String, bool)> {
        self.pushed(field, |test| match test {
            Test::Matches(re) => for_python(re.as_str()),
            _ => None,
        })
    }

    /// The text `field` must equal (`field = text`, alone or in an AND).
    #[must_use]
    pub fn required(&self, field: &str) -> Option<String> {
        self.0
            .first(field, &|test| test.required().map(str::to_string))
    }

    /// Every value `field` may have, in lower case, in the order written.
    /// None: any. Only text counts: a number may be written in several ways.
    #[must_use]
    pub fn choices(&self, field: &str) -> Option<Vec<String>> {
        self.0.choices(field)
    }

    /// What the first condition on `field` that must hold gives, and whether
    /// it is all of the condition and of the filter.
    fn pushed(
        &self,
        field: &str,
        of: impl Fn(&Test) -> Option<(String, bool)>,
    ) -> Option<(String, bool)> {
        let alone = matches!(self.0, Expr::Is(..));
        let (text, whole) = self.0.first(field, &of)?;
        Some((text, whole && alone))
    }
}

impl Expr {
    fn keeps(&self, row: &Json) -> Result<bool> {
        match self {
            Expr::All(parts) => {
                for p in parts {
                    if !p.keeps(row)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Expr::Any(parts) => {
                for p in parts {
                    if p.keeps(row)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Expr::Not(e) => Ok(!e.keeps(row)?),
            Expr::Is(field, test) => test.holds(field.of(row)),
        }
    }

    /// Each condition in the order written, and whether a NOT is over it.
    fn each<'a>(&'a self, negated: bool, see: &mut impl FnMut(&'a Field, &'a Test, bool)) {
        match self {
            Expr::All(parts) | Expr::Any(parts) => parts.iter().for_each(|p| p.each(negated, see)),
            Expr::Not(e) => e.each(true, see),
            Expr::Is(field, test) => see(field, test, negated),
        }
    }

    /// The first thing `of` gives for a condition on `field` that every kept
    /// row passes: the expression itself, or a part of an AND.
    fn first<T>(&self, field: &str, of: &impl Fn(&Test) -> Option<T>) -> Option<T> {
        match self {
            Expr::Is(f, test) if f.name == field => of(test),
            Expr::All(parts) => parts.iter().find_map(|p| p.first(field, of)),
            _ => None,
        }
    }

    fn choices(&self, field: &str) -> Option<Vec<String>> {
        match self {
            Expr::Is(f, test) if f.name == field => match test {
                Test::In(list) => (list.iter())
                    .map(|v| v.as_text().map(str::to_lowercase))
                    .collect(),
                _ => Some(vec![test.required()?.to_lowercase()]),
            },
            Expr::All(parts) => parts.iter().find_map(|p| p.choices(field)),
            Expr::Any(parts) => {
                let each: Option<Vec<_>> = parts.iter().map(|p| p.choices(field)).collect();
                each.map(|v| v.concat())
            }
            _ => None,
        }
    }
}

impl Test {
    /// Whether the field's value passes; None: the row has no such field.
    fn holds(&self, v: Option<&Json>) -> Result<bool> {
        Ok(match (self, v) {
            (Test::Exists, v) => v.is_some(),
            (Test::Null, v) => v.is_none_or(Json::is_null),
            (Test::Empty, v) => v.is_none_or(is_blank),
            (_, None) => false,
            (Test::Compare(op, to), Some(v)) => compare(v, *op, to)?,
            (Test::In(list), Some(v)) => listed(v, list)?,
            (Test::Text(place, t), Some(v)) => any_text(v, |s| t.is_in(s, *place)),
            (Test::Matches(re), Some(v)) => any_text(v, |s| {
                if s.is_ascii() {
                    re.is_match(s)
                } else {
                    re.is_match(&s.to_lowercase())
                }
            }),
        })
    }

    /// The text of `= text`.
    fn required(&self) -> Option<&str> {
        match self {
            Test::Compare(Op::Eq, to) => to.as_text(),
            _ => None,
        }
    }
}

/// A field's path: `items[1].k`.
#[derive(Debug, Clone)]
struct Field {
    /// As written.
    name: String,
    path: Vec<Step>,
}

#[derive(Debug, Clone)]
enum Step {
    Key(String),
    Index(usize),
}

impl Field {
    /// None: the word is no path.
    fn parse(word: &str) -> Option<Field> {
        let mut path = Vec::new();
        for part in word.split('.') {
            let (key, indices) = part.split_at(part.find('[').unwrap_or(part.len()));
            if key.is_empty() || !key.chars().all(|c| in_word(c) || c == '-') {
                return None;
            }
            path.push(Step::Key(key.into()));
            for i in indices.split('[').skip(1) {
                path.push(Step::Index(i.strip_suffix(']')?.parse().ok()?));
            }
        }
        let name = word.into();
        Some(Field { name, path })
    }

    /// A field the program names: one that is no path is a key as it is.
    fn named(name: &str) -> Field {
        Field::parse(name).unwrap_or_else(|| Field {
            name: name.into(),
            path: vec![Step::Key(name.into())],
        })
    }

    fn top(&self) -> &str {
        self.name.split(['.', '[']).next().unwrap_or(&self.name)
    }

    fn of<'a>(&self, row: &'a Json) -> Option<&'a Json> {
        self.path.iter().try_fold(row, |v, step| match step {
            Step::Key(k) => member(v, k),
            Step::Index(i) => v.get(i),
        })
    }
}

/// A character of a word that can begin one.
fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `row[key]`. A row has a few fields, and reading their names is faster than
/// hashing `key` for each row.
pub(crate) fn member<'a>(row: &'a Json, key: &str) -> Option<&'a Json> {
    let map = row.as_object()?;
    if map.len() > 16 {
        return map.get(key);
    }
    map.iter().find_map(|(k, v)| (k == key).then_some(v))
}

/// A number by its value: whole ones are exact.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Number {
    Whole(i128),
    Real(f64),
}

impl Number {
    pub(crate) fn of(n: &serde_json::Number) -> Number {
        match n.as_i128() {
            Some(i) => Number::Whole(i),
            None => Number::Real(n.as_f64().unwrap_or_default()),
        }
    }

    pub(crate) fn order(self, other: Number) -> Ordering {
        match (self, other) {
            (Number::Whole(a), Number::Whole(b)) => a.cmp(&b),
            (Number::Real(a), Number::Real(b)) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
            (Number::Real(_), Number::Whole(_)) => other.order(self).reverse(),
            // against the whole part (a wider one saturates), then what is left
            #[allow(clippy::cast_possible_truncation)]
            (Number::Whole(a), Number::Real(b)) => {
                let left = if b > b.floor() {
                    Ordering::Less
                } else {
                    Ordering::Equal
                };
                a.cmp(&(b.floor() as i128)).then(left)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    fn parse(sign: &str) -> Option<Op> {
        Some(match sign {
            "=" | "==" => Op::Eq,
            "!=" => Op::Ne,
            "<" => Op::Lt,
            "<=" => Op::Le,
            ">" => Op::Gt,
            ">=" => Op::Ge,
            _ => return None,
        })
    }

    fn holds(self, order: Ordering) -> bool {
        match self {
            Op::Eq => order.is_eq(),
            Op::Ne => order.is_ne(),
            Op::Lt => order.is_lt(),
            Op::Le => order.is_le(),
            Op::Gt => order.is_gt(),
            Op::Ge => order.is_ge(),
        }
    }
}

/// The value of a comparison, or one of an IN's.
#[derive(Debug, Clone)]
struct Operand {
    /// As written, without quotes.
    text: String,
    means: Means,
}

#[derive(Debug, Clone, Copy)]
enum Means {
    /// Text, and the number it is read as hex.
    Text(Option<u64>),
    Whole(i128),
    /// Written with a decimal point.
    Real(f64),
    Hex(u64),
    Bool(bool),
}

impl Operand {
    fn new(text: &str, means: Means) -> Operand {
        let text = text.into();
        Operand { text, means }
    }

    fn as_text(&self) -> Option<&str> {
        matches!(self.means, Means::Text(_)).then_some(&self.text)
    }

    fn as_number(&self) -> Option<Number> {
        match self.means {
            Means::Whole(n) => Some(Number::Whole(n)),
            Means::Hex(n) => Some(Number::Whole(n.into())),
            Means::Real(x) => Some(Number::Real(x)),
            Means::Text(_) | Means::Bool(_) => None,
        }
    }
}

impl Means {
    /// What quoted text is.
    fn text(s: &str) -> Means {
        Means::Text(hex_value(s))
    }

    /// What an unquoted word is. None: hex wider than 64 bits.
    fn word(s: &str) -> Option<Means> {
        let (minus, digits) = signed(s);
        if let Some(hex) = hex_digits(digits) {
            // a negative one is its 64-bit two's complement
            let n = u64::from_str_radix(hex, 16).ok()?;
            return Some(Means::Hex(if minus { n.wrapping_neg() } else { n }));
        }
        let (whole, fraction) = match digits.split_once('.') {
            Some((whole, fraction)) => (whole, Some(fraction)),
            None => (digits, None),
        };
        let wide = i128::from(i64::MIN)..=i128::from(u64::MAX);
        let known = match (s, fraction) {
            ("true" | "TRUE", _) => Some(Means::Bool(true)),
            ("false" | "FALSE", _) => Some(Means::Bool(false)),
            // 00100000 is no number
            _ if !all_digits(whole) || (whole.len() > 1 && whole.starts_with('0')) => None,
            (_, Some(f)) => (s.parse().ok().filter(|_| all_digits(f))).map(Means::Real),
            (_, None) => (s.parse().ok().filter(|n| wide.contains(n))).map(Means::Whole),
        };
        Some(known.unwrap_or_else(|| Means::text(s)))
    }
}

/// A leading `-`, and the rest.
fn signed(s: &str) -> (bool, &str) {
    s.strip_prefix('-').map_or((false, s), |rest| (true, rest))
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn without_0x(s: &str) -> Option<&str> {
    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
}

/// The digits of `0x…`.
fn hex_digits(s: &str) -> Option<&str> {
    without_0x(s).filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Text read as hex: 1 to 16 digits, `0x` or bare.
fn hex_value(s: &str) -> Option<u64> {
    let digits = without_0x(s).unwrap_or(s);
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    digits.bytes().try_fold(0, |n, b| {
        Some(n << 4 | u64::from(char::from(b).to_digit(16)?))
    })
}

/// Text that reads as an address: `0x…`, or bare hex of 8 digits or more with
/// at least one of 0-9 among them; at most 16 digits. Words that only happen to
/// be hex (`cafe`, `deadbeef`) are text.
pub(crate) fn address_value(s: &str) -> Option<u64> {
    let bare = without_0x(s).is_none();
    if bare && (s.len() < 8 || !s.bytes().any(|b| b.is_ascii_digit())) {
        return None;
    }
    hex_value(s)
}

/// How a row's text compares with the whole number `n`, written `written`.
/// None: the text is no number. An address, whose digits are hex, against
/// decimal ones is an error, not a wrong answer; one digit is the same in both.
fn order_of_text(s: &str, n: i128, written: &str) -> Result<Option<Ordering>> {
    if without_0x(s).is_none()
        && let Some(address) = address_value(s)
    {
        if (-9..=9).contains(&n) {
            return Ok(Some(i128::from(address).cmp(&n)));
        }
        let (minus, digits) = signed(written);
        return Err(Error::FilterInvalid(format!(
            "\"{s}\" is an address: compare with a 0x… literal ({}0x{digits})",
            if minus { "-" } else { "" }
        )));
    }
    let (minus, digits) = signed(s);
    let value = match hex_digits(digits) {
        Some(hex) => i128::from_str_radix(hex, 16).ok(),
        None => all_digits(digits).then(|| digits.parse().ok()).flatten(),
    };
    Ok(value.map(|v| if minus { -v } else { v }.cmp(&n)))
}

/// `v OP to`.
fn compare(v: &Json, op: Op, to: &Operand) -> Result<bool> {
    let invalid = |why: &str| Err(Error::FilterInvalid(why.into()));
    let equality = matches!(op, Op::Eq | Op::Ne);
    let order = match (v, to.means) {
        (Json::Number(n), _) => match to.as_number() {
            Some(to) => Some(Number::of(n).order(to)),
            None => return invalid(&format!("cannot compare number with \"{}\"", to.text)),
        },
        (Json::String(s), Means::Text(_)) if equality => Some(s.as_str().cmp(&to.text)),
        (Json::String(s), Means::Text(hex)) => match hex_value(s).zip(hex) {
            Some((s, to)) => Some(s.cmp(&to)),
            None => {
                return invalid(
                    "cannot use ordering comparison on strings (only on numbers and hex addresses)",
                );
            }
        },
        (Json::String(s), Means::Hex(to)) => hex_value(s).map(|s| s.cmp(&to)),
        (Json::String(s), Means::Whole(n)) => order_of_text(s, n, &to.text)?,
        (Json::Bool(b), Means::Bool(to)) if equality => Some(b.cmp(&to)),
        (Json::Bool(_), Means::Bool(_)) => {
            return invalid("cannot use ordering comparison on booleans");
        }
        (Json::Array(items), _) if equality => {
            return Ok(any_equals(items, to)? == (op == Op::Eq));
        }
        _ => return Ok(false),
    };
    Ok(order.map_or(op == Op::Ne, |o| op.holds(o)))
}

/// `v IN list`.
fn listed(v: &Json, list: &[Operand]) -> Result<bool> {
    let items = v.as_array().map_or(std::slice::from_ref(v), Vec::as_slice);
    for to in list {
        if any_equals(items, to)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One of `items` equals `to`. A value of another kind is just not it.
fn any_equals(items: &[Json], to: &Operand) -> Result<bool> {
    for v in items {
        let equal = match (v, to.means) {
            (Json::Number(_), Means::Text(_) | Means::Bool(_)) | (Json::Array(_), _) => false,
            _ => compare(v, Op::Eq, to)?,
        };
        if equal {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `holds` for the value's text, or an element's of a list: numbers and
/// booleans as they print.
fn any_text(v: &Json, holds: impl Fn(&str) -> bool) -> bool {
    let one = |v: &Json| match v {
        Json::String(s) => holds(s),
        Json::Number(n) => match n.as_u64() {
            Some(n) => holds(n.format_into(&mut fmt::NumBuffer::new())),
            None => holds(&n.to_string()),
        },
        Json::Bool(b) => holds(if *b { "true" } else { "false" }),
        _ => false,
    };
    match v {
        Json::Array(items) => items.iter().any(one),
        v => one(v),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    Anywhere,
    Start,
    End,
}

/// Text looked for in any case.
#[derive(Debug, Clone)]
struct Text {
    written: String,
    lower: String,
}

impl Text {
    fn new(written: &str) -> Text {
        Text {
            written: written.into(),
            lower: written.to_lowercase(),
        }
    }

    fn is_in(&self, s: &str, place: Place) -> bool {
        if !(s.is_ascii() && self.written.is_ascii()) {
            let s = s.to_lowercase();
            return match place {
                Place::Anywhere => s.contains(&self.lower),
                Place::Start => s.starts_with(&self.lower),
                Place::End => s.ends_with(&self.lower),
            };
        }
        let (s, text) = (s.as_bytes(), self.lower.as_bytes());
        let Some(last) = s.len().checked_sub(text.len()) else {
            return false;
        };
        match place {
            Place::Anywhere => contains(s, text),
            Place::Start => s[..text.len()].eq_ignore_ascii_case(text),
            Place::End => s[last..].eq_ignore_ascii_case(text),
        }
    }
}

/// `s` contains `text` (in lower case, no longer than `s`), in any case. 16
/// places are read at a time for the text's first and last byte, without an
/// early exit, so the compiler makes SIMD compares of them.
fn contains(s: &[u8], text: &[u8]) -> bool {
    let (Some(&first), Some(&last)) = (text.first(), text.last()) else {
        return true;
    };
    let case = |b: u8| if b.is_ascii_lowercase() { 0x20 } else { 0 };
    let (case_first, case_last) = (case(first), case(last));
    let starts = &s[..=s.len() - text.len()];
    let ends = &s[text.len() - 1..];
    let maybe = |starts: &[u8], ends: &[u8]| {
        (starts.iter().zip(ends)).fold(false, |any, (a, b)| {
            any | ((a | case_first == first) & (b | case_last == last))
        })
    };
    (starts.chunks(16).zip(ends.chunks(16)).enumerate()).any(|(i, (a, b))| {
        maybe(a, b)
            && (s[16 * i..].windows(text.len()).take(16)).any(|w| w.eq_ignore_ascii_case(text))
    })
}

/// A regular expression in any case.
fn compile(re: &str) -> Result<Regex> {
    (RegexBuilder::new(re).case_insensitive(true).build())
        .map_err(|e| Error::FilterInvalid(format!("bad regular expression: {e}")))
}

/// Text with a character that Python's `\w`, `\s` and `\b` may take otherwise
/// (`²` is a word's there, an accent alone isn't, and FS to US are spaces).
const READ_OTHERWISE: &str = r"[^\x00-\x1b\x20-\x7f]";

/// The expression (a good one) for Python's `re`, and whether it matches just
/// what the `regex` crate does, not more. None: what isn't known to be the same.
fn for_python(re: &str) -> Option<(String, bool)> {
    let b = re.as_bytes();
    // Python repeats no anchor, and nothing twice (`a++` is possessive)
    let repeats = |at: usize| matches!(b.get(at), Some(b'*' | b'+' | b'?' | b'{'));
    let (mut out, mut copied, mut same) = (String::with_capacity(re.len()), 0, true);
    let mut in_class = false;
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        i += 1;
        let next = b.get(i).copied().unwrap_or_default();
        match c {
            b'\\' => {
                i += 1;
                let known = match next {
                    b'b' | b'B' => !in_class && !repeats(i),
                    b'<' | b'>' => false,
                    _ => b"dDwWsSnrt".contains(&next) || next.is_ascii_punctuation(),
                };
                if !known {
                    return None;
                }
                same &= !b"bBwWsS".contains(&next);
            }
            b']' => in_class = false,
            b'[' if in_class => return None,
            b'&' | b'-' | b'~' if in_class && next == c => return None,
            _ if in_class => {}
            b'[' => {
                in_class = true;
                i += usize::from(next == b'^');
                if b.get(i) == Some(&b']') {
                    return None;
                }
            }
            b'(' if next == b'?' => {
                if b.get(i + 1) != Some(&b':') {
                    return None;
                }
                i += 2;
            }
            b'^' | b'$' if repeats(i) => return None,
            // Python's `$` is before a last newline too
            b'$' => {
                out.push_str(&re[copied..i - 1]);
                out.push_str(r"\Z");
                copied = i;
            }
            b'*' | b'+' | b'?' | b'{' => {
                if c == b'{' {
                    // `{ 2 }` is a count here, and text in Python
                    let count = |b: &&u8| b.is_ascii_digit() || **b == b',';
                    i += b[i..].iter().take_while(count).count();
                    if b.get(i) != Some(&b'}') {
                        return None;
                    }
                    i += 1;
                }
                i += usize::from(b.get(i) == Some(&b'?'));
                if repeats(i) {
                    return None;
                }
            }
            _ => {}
        }
    }
    out.push_str(&re[copied..]);
    if !same {
        out = format!("{out}|{READ_OTHERWISE}");
    }
    Some((out, same))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(super) fn eval(expr: &str, data: &Json) -> Result<bool> {
        Filter::parse(expr)?.keeps(data)
    }

    /// Each of `yes` keeps `row`, each of `no` drops it.
    #[track_caller]
    pub(super) fn keeps(row: &Json, yes: &[&str], no: &[&str]) {
        for (fs, want) in [(yes, true), (no, false)] {
            for f in fs {
                assert_eq!(eval(f, row).unwrap(), want, "{f} on {row}");
            }
        }
    }

    #[test]
    fn text_compares_with_numbers() {
        let holds = |f: &str, v: Json| {
            Filter::parse(f)
                .unwrap()
                .keeps(&serde_json::json!({"v": v}))
                .unwrap()
        };
        for (f, v, yes) in [
            ("v != 0x0", "a2 + 1", true),
            ("v != 0", "&g", true),
            ("v = 0", "&g", false),
            ("v != 0", "0", false),
            ("v != 0", "0x10", true),
            ("v = 16", "0x10", true),
            ("v = -1", "-1", true),
            ("v < 32", "0x10", true),
            ("v < 32", "a2", false),
            ("v IN [0, 5]", "0", true),
            ("v IN [0, 5]", "0x5", true),
            ("v IN [0, 5]", "a2", false),
            ("v != 0", "fffffe0007c4e0b0", true),
        ] {
            assert_eq!(holds(f, v.into()), yes, "{f} of {v:?}");
        }
        // 401000 is no address: 0x401000 is
        assert!(
            Filter::parse("v = 401000")
                .unwrap()
                .keeps(&serde_json::json!({"v": "00401000"}))
                .is_err()
        );
    }

    #[test]
    fn only_a_regex_python_reads_alike_is_pushed() {
        for (p, plain) in [
            ("^sub_[0-9a-f]+", true),
            (r"init|exit\.", true),
            (r"\-\[Foo .*\]", true),
            ("(?:a|b)+?", true),
            ("[^_$]+", true),
            (r"\p{Lu}init", false),
            ("(?<n>x)", false),
            ("(?i)x", false),
            ("^sub_[[:xdigit:]]+$", false),
            ("[a-z&&[^b]]", false),
            ("[]a]", false),
            (r"\b{start}x", false),
            (r"\<x", false),
            (r"\x{41}", false),
        ] {
            let f = Filter::parse(&format!("name =~ '{p}'")).unwrap();
            let want = plain.then(|| (p.to_string(), true));
            assert_eq!(f.regex_for("name"), want, "{p}");
        }
        // a `$` that Python has before a last newline too, and classes that
        // hold other characters there: text with one of those passes
        for (p, python, whole) in [
            ("^a$|b$", r"^a\Z|b\Z", true),
            (r"a\$[$]", r"a\$[$]", true),
            (r"\w+$", r"\w+\Z|[^\x00-\x1b\x20-\x7f]", false),
            (r"[^\s]|\bx", r"[^\s]|\bx|[^\x00-\x1b\x20-\x7f]", false),
            (r"\\w\d", r"\\w\d", true),
        ] {
            let f = Filter::matching("name", p).unwrap();
            assert_eq!(f.regex_for("name"), Some((python.into(), whole)), "{p}");
        }
    }

    #[test]
    fn numbers_and_text() {
        // = is exact, case and all
        keeps(
            &json!({"size": 100, "name": "main"}),
            &[
                "size>50",
                "size >= 100",
                "size != 99",
                "size < 101",
                "name = main",
            ],
            &["size != 100", "size < 100", "name = MAIN"],
        );
        // ~ ^ $ any case; =~ a regular expression
        keeps(
            &json!({"name": "PK_APPITEM_ask"}),
            &["name~pk", "name^PK_", "name$ask", r#"name=~"^PK_""#],
            &[r#"name=~"^sub_""#],
        );
        // numbers hex or decimal; a word led by digits taken whole, as
        // written by a string operator; quotes around spaces
        keeps(
            &json!({"addr": "00100000", "ver": "1.2.3", "n": 42, "v": "1.50", "c": "hello world"}),
            &[
                "addr = 00100000",
                "ver = 1.2.3",
                "n = 0x2a",
                "n = 42.0",
                "n > -1 AND n < 0x2b",
                "v ^ 1.50",
                "c = \"hello world\"",
                "c~'hello world'",
            ],
            &[],
        );
        assert!(eval("dec > 100", &json!({"dec": "123"})).unwrap());
    }

    #[test]
    fn addresses_compare_as_numbers() {
        let row = json!({"address": "fffffe0007c4e0b0", "s": "00100010", "t": "00105d10"});
        keeps(
            &row,
            &[
                "address >= 0xfffffe0007c4e000",
                "address < 'fffffe0007c4e0c0'",
                "address = 0xfffffe0007c4e0b0",
                "address IN [0x1, 0xfffffe0007c4e0b0]",
                "s > 0x100000 AND s <= 0x100010",
                "t = 00105d10",
                "t >= 0x105d00 AND t < 00105e00",
                // one digit is the same in hex
                "address > 0",
                "address != 0 AND s >= 9",
            ],
            &["address > 0xfffffe0007c4e0b0", "address = 0", "t < 9"],
        );
        assert!(eval("address > 10", &row).is_err());
    }

    #[test]
    fn names_images_locs_and_paths() {
        let row = json!({"image": "com.apple.AGXG15C", "name": "AGXFirmware::bootFirmware", "loc": "main+0x8",
                         "function": {"name": "t", "refs": {"n": 10}}, "items": [{"k": 1}, {"k": 2}]});
        keeps(
            &row,
            &[
                "image = com.apple.AGXG15C",
                "name = AGXFirmware::bootFirmware",
                "name ^ AGXFirmware::",
                "loc = main+0x8",
                "image IN [com.apple.kernel, com.apple.AGXG15C]",
                "function.name~t",
                "function.refs.n>5",
                "items[1].k = 2",
                "items[0].k > 0",
            ],
            &["image = com.apple.kernel"],
        );
    }

    #[test]
    fn and_or_not_and_presence() {
        // AND binds tighter than OR
        keeps(
            &json!({"name": "crypto_init", "size": 500}),
            &[
                "name~crypto AND size>100",
                "(name~crypto OR name~sub_) AND size>100",
                "NOT name~sub_ AND size>100",
                "!name~sub_ && size>100",
            ],
            &[
                "name~crypto AND size>1000",
                "size>1000 OR size>100 AND name~x",
                "(size>1000 OR size>100) AND name~x",
            ],
        );
        keeps(
            &json!({"name": "foo", "tags": ["decoded"]}),
            &["name !~ bar", "!tags~x AND name!~'zz'"],
            &["tags!~decoded"],
        );
        // a field alone: it is there
        keeps(
            &json!({"name": "f", "changed": true}),
            &[
                "changed",
                "!only AND changed",
                "(only OR changed) AND name = f",
            ],
            &["only"],
        );
        // absent counts as empty and null
        keeps(
            &json!({"a": "x", "b": "", "c": null, "d": []}),
            &["a EXISTS", "b EMPTY", "z EMPTY", "c NULL", "z NULL"],
            &["z EXISTS", "a NULL"],
        );
    }

    #[test]
    fn lists_match_any_element() {
        // = exact; != no element equals; no order on a list
        keeps(
            &json!({"tags": ["Crypto", "reviewed"]}),
            &[
                "tags~crypto",
                "tags = Crypto",
                "tags != network",
                "tags != crypto",
                "tags IN [network, Crypto]",
            ],
            &[
                "tags~network",
                "tags = crypto",
                "tags != Crypto",
                "tags > 1",
                "tags IN [network, CRYPTO]",
            ],
        );
        keeps(&json!({"tags": []}), &["tags != x"], &["tags~x"]);
    }

    #[test]
    fn text_comparisons() {
        let f = Filter::parse("name ~ 'a|b' AND (size > 3 OR loc ~ x) AND NOT image ~ y").unwrap();
        assert_eq!(f.texts(), [("name", "a|b"), ("loc", "x")]);
    }

    #[test]
    fn text_ignores_case_as_lowercase_has_it() {
        keeps(
            &json!({"name": "IOService::Start", "size": 4096, "tags": [7, true]}),
            &[
                "name ~ ioservice",
                "name ~ 'SERVICE::s'",
                "name ^ ios",
                "name $ START",
                "name =~ ^IOS",
                "size ~ 409",
                "tags ~ 7",
                "tags ~ TRUE",
            ],
            &["name ~ services", "name ^ service", "name $ io", "size ^ 5"],
        );
        // text past ASCII as to_lowercase has it: the Kelvin sign is a k,
        // İ an i and a dot
        keeps(
            &json!({"name": "\u{212A}ernel_\u{130}nit", "label": "\u{dc}n\u{ef}code"}),
            &[
                "name ~ kernel",
                "name ^ KERNEL_I",
                "label ~ '\u{fc}N\u{cf}'",
                "label ^ '\u{dc}n'",
                "label =~ '^\u{fc}n'",
            ],
            &["name ~ kernelx", "label $ x", "name =~ ^k$"],
        );
    }

    #[test]
    fn values_a_field_may_have() {
        let v = |f: &str| {
            Filter::parse(f)
                .unwrap()
                .choices("kind")
                .map(|k| k.join(" "))
        };
        assert_eq!(v("kind = displacement").as_deref(), Some("displacement"));
        assert_eq!(v("kind = Data AND size > 4").as_deref(), Some("data"));
        assert_eq!(
            v("kind IN [operand, data]").as_deref(),
            Some("operand data")
        );
        assert_eq!(
            v("kind = data OR kind = operand").as_deref(),
            Some("data operand")
        );
        for f in ["kind = data OR size > 4", "NOT kind = data", "kind ~ disp"] {
            assert_eq!(v(f), None, "{f}");
        }
    }

    #[test]
    fn whole_numbers_are_exact() {
        keeps(
            &json!({"n": 9_007_199_254_740_993_u64, "max": u64::MAX, "min": i64::MIN, "x": 1.5}),
            &[
                "n = 9007199254740993",
                "n > 9007199254740992 AND n < 9007199254740994",
                "n > 9007199254740992.0",
                "max = 18446744073709551615 AND max = 0xffffffffffffffff",
                "max = -0x1 AND max > 18446744073709551614",
                "min = -9223372036854775808 AND min < -9223372036854775807",
                "min < 0x0",
                "x > 1 AND x < 2 AND x = 1.50 AND x != 1",
                "max IN [1, 18446744073709551615]",
            ],
            &[
                "n = 9007199254740992",
                "n = 9007199254740992.0",
                "max = 18446744073709551614",
                "min = 0x8000000000000000",
            ],
        );
    }

    #[test]
    fn values_of_each_kind() {
        let row = json!({"n": 5, "t": "5", "at": "0040100a", "b": true, "o": {"k": 1}, "z": null,
                         "l": ["0x10", 7, false, null, ["q"]], "neg": "-0x10", "hex": "cafe"});
        keeps(
            &row,
            &[
                "b = true AND b != FALSE AND b IN [true]",
                "l = 16 AND l = 0x10 AND l = 7 AND l = false AND l != 8 AND l != abc",
                "l IN [abc, 7]",
                "at = 0x40100A AND at > 9 AND at IN [0040100a] AND at != 0x5",
                "neg = -16 AND neg < 0",
                "hex > 0xcafd AND hex >= 'CAFE' AND hex != 51966",
                "b ~ RU AND n ~ 5 AND n ^ '' AND o.k = 1",
            ],
            &[
                // a decimal fraction and a boolean are no text
                "t = 5.0 OR t != 5.5 OR t = true OR t != true",
                "b = 1 OR b != 1 OR b = 'true' OR n IN [abc, true]",
                "l > 1 OR l ~ q OR l = q OR l = true",
                // null and objects pass nothing
                "z = 1 OR z != 1 OR z ~ '' OR z IN [null] OR o = 1 OR o != 1 OR o ~ k",
                "hex = 0x1 OR t > 0x5 OR neg = 0x10",
            ],
        );
        for (f, want) in [
            ("n = abc", "cannot compare number with \"abc\""),
            ("n != '5'", "cannot compare number with \"5\""),
            ("n = TRUE", "cannot compare number with \"TRUE\""),
            (
                "n < 18446744073709551616",
                "number with \"18446744073709551616\"",
            ),
            ("b < true", "cannot use ordering comparison on booleans"),
            (
                "t < abcg",
                "cannot use ordering comparison on strings (only on numbers and hex addresses)",
            ),
            (
                "at != 10",
                "\"0040100a\" is an address: compare with a 0x… literal (0x10)",
            ),
            ("at IN [5, 401000]", "(0x401000)"),
            ("at < -10", "(-0x10)"),
        ] {
            let e = eval(f, &row).unwrap_err();
            assert!(
                matches!(e, Error::FilterInvalid(_)) && e.to_string().contains(want),
                "{f}: {e}"
            );
        }
        // a part that isn't reached is no error
        keeps(&row, &["n = 5 OR n = abc"], &["n = 6 AND n = abc"]);
    }

    #[test]
    fn not_and_absent_fields() {
        keeps(
            &json!({"name": "f", "items": [1], "c": null}),
            &[
                "NOT size > 1 AND NOT size = 1 AND NOT size != 1 AND NOT size IN [1]",
                "size !~ x AND NOT size ~ '' AND NOT size =~ x",
                "NOT size AND NOT size EXISTS AND NOT name EMPTY AND NOT name NULL",
                "NOT items[1] AND NOT name.x AND NOT name[0] AND NOT items.k",
                "c EXISTS AND c !~ x AND NOT NOT name = f",
            ],
            &[
                "size != 1 OR size ~ '' OR size IN [] OR size =~ ''",
                "NOT size NULL OR NOT size EMPTY OR NOT c NULL",
                "!(name = f)",
            ],
        );
    }

    #[test]
    fn text_is_found_at_any_offset() {
        for (text, needle) in [("Init", "iNIT"), ("x", "X"), ("_@Z[", "_@z["), ("`{", "`{")] {
            let f = Filter::containing("v", needle);
            for at in 0..40 {
                for after in [0, 1, 15, 40] {
                    let v = "-".repeat(at) + text + &"-".repeat(after);
                    assert!(f.keeps(&json!({"v": v})).unwrap(), "{needle} in {v}");
                }
            }
        }
        // `@` and a backquote, `[` and `{` differ by the bit that letters' case is
        let row = json!({"v": "a@b[c ini inix nit i---t", "u": "\u{dc}ber gr\u{f6}\u{df}e"});
        keeps(
            &row,
            &[
                "u ~ GR\u{d6}\u{df} AND u ^ \u{fc}B AND u $ E",
                "u = '\u{dc}ber gr\u{f6}\u{df}e'",
            ],
            &[
                "v ~ '`b' OR v ~ '{c' OR v ~ init",
                // = and IN fold ASCII letters at most
                "u IN ['\u{fc}ber gr\u{f6}\u{df}e']",
                "v ~ 'a@b[c ini inix nit i---t and more'",
            ],
        );
    }

    #[test]
    fn what_ida_can_apply() {
        let f = |f: &str| Filter::parse(f).unwrap();
        let some = |s: &str, all| Some((s.to_string(), all));
        for (e, text) in [
            ("name ~ Foo", some("Foo", true)),
            ("name ^ Foo", some("Foo", false)),
            ("name = Foo", some("Foo", false)),
            ("size > 1 AND (name $ Foo AND name ~ x)", some("Foo", false)),
            ("name = 0x10", None),
            ("name !~ Foo", None),
            ("name ~ a OR name ~ b", None),
            ("name.x ~ Foo", None),
        ] {
            assert_eq!(f(e).text_for("name"), text, "{e}");
        }
        assert_eq!(
            f("a = 1 AND name =~ x+").regex_for("name"),
            some("x+", false)
        );
        // Python has a possessive `a++`, no `^*`, and `{ 2 }` is text there
        for re in [
            "a++", "a{2}*", "a+??", "(^)*|^*", r"\b?", "a{ 2 }", r"\ ", "[a--b]",
        ] {
            assert_eq!(
                Filter::matching("name", re).unwrap().regex_for("name"),
                None,
                "{re}"
            );
        }
        assert_eq!(
            f("a = 1 AND name = Foo").required("name").as_deref(),
            Some("Foo")
        );
        assert_eq!(f("name ~ Foo OR name = Foo").required("name"), None);
        assert_eq!(f("kind IN [data, 1]").choices("kind"), None);
        let e = f("a.b[0] = 1 AND NOT (c ~ x OR a !~ y) OR d");
        assert_eq!(e.fields(), ["a", "c", "a", "d"]);
        assert!(e.texts().is_empty());
        let e = Filter::containing("a", "x").and(f("b ~ y"));
        assert_eq!(e.texts(), [("a", "x"), ("b", "y")]);
    }

    #[test]
    fn text_that_is_an_address() {
        for (s, want) in [
            ("0x0", Some(0)),
            ("0XfF", Some(255)),
            ("00401000", Some(0x40_1000)),
            ("fffffe0007c4e0b0", Some(0xffff_fe00_07c4_e0b0)),
            ("0040100", None),
            ("deadbeef", None),
            ("0x", None),
            ("+0401000", None),
            ("00401000h", None),
            ("00000000000401000", None),
        ] {
            assert_eq!(address_value(s), want, "{s}");
        }
    }
}

//! The filter language's tokens, and the parser that makes an `Expr` of them,
//! or an error that says what to write.

use std::fmt;

use regex::Regex;

use super::{
    Error, Expr, Field, Means, Op, Operand, Place, Result, Test, Text, all_digits, compile, in_word,
};

/// A piece of an expression.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Token<'a> {
    Word(&'a str),
    /// With its quotes.
    Quoted(&'a str),
    Sign(&'a str),
    /// A quote that isn't closed.
    Unclosed(char),
    /// A character that has no place.
    Stray(char),
    End,
}

/// The longer of two that begin alike first.
const SIGNS: [&str; 20] = [
    "&&", "||", "==", "=~", "=", "!=", "!~", "!", "<=", "<", ">=", ">", "~", "^", "$", "(", ")",
    "[", "]", ",",
];

impl Token<'_> {
    /// The word `name`, in any case, or `sign`.
    fn is(self, name: &str, sign: &str) -> bool {
        match self {
            Token::Word(w) => w.eq_ignore_ascii_case(name),
            _ => self == Token::Sign(sign),
        }
    }

    /// Nothing more belongs to the condition before it.
    fn ends_condition(self) -> bool {
        self.is("and", "&&") || self.is("or", "||") || matches!(self, Token::Sign(")") | Token::End)
    }
}

impl fmt::Display for Token<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Token::Word(s) | Token::Quoted(s) | Token::Sign(s) => f.write_str(s),
            Token::Unclosed(c) | Token::Stray(c) => write!(f, "{c}"),
            Token::End => f.write_str("the end"),
        }
    }
}

/// The word `s` begins with, or "".
fn word(s: &str) -> &str {
    let negative = s
        .strip_prefix('-')
        .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()));
    if !negative && !s.starts_with(in_word) {
        return "";
    }
    let mut end = 0;
    loop {
        let rest = &s[end..];
        let plain = rest.find(|c| !in_word(c) && !".-:+/".contains(c));
        end += plain.unwrap_or(rest.len());
        // an index, `[12]`, and on
        let index = s[end..].strip_prefix('[').and_then(|r| r.split_once(']'));
        match index {
            Some((digits, _)) if all_digits(digits) => end += digits.len() + 2,
            _ => return &s[..end],
        }
    }
}

/// A value as written, without its quotes.
fn unquoted(s: &str) -> &str {
    if s.starts_with(['\'', '"']) {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// A `FilterParse` error at an offset.
fn parse_error(at: usize, message: impl fmt::Display) -> Error {
    Error::Parse(format!("{message} (at offset {at})"))
}

/// The error for a token where another belongs: `message`, or what is wrong
/// with the token itself.
fn wrong((at, token): (usize, Token), message: fmt::Arguments) -> Error {
    match token {
        Token::Unclosed(q) => {
            Error::Parse(format!("unterminated {q}string{q} starting at offset {at}"))
        }
        Token::Stray(c) => Error::Parse(format!(
            "unexpected character '{c}' at offset {at} (quote values with special characters)"
        )),
        _ => parse_error(at, message),
    }
}

/// The error where a condition should start (`*init*`, `^init`).
fn no_field((at, token): (usize, Token)) -> Error {
    let what = match token {
        Token::End | Token::Unclosed(_) => {
            return wrong(
                (at, token),
                format_args!("expected a field name, got {token}"),
            );
        }
        Token::Word(w) => format!("\"{w}\" is not a field name"),
        Token::Stray(c) => format!("expected a field name, got '{c}'"),
        t => format!("expected a field name, got {t}"),
    };
    Error::Parse(format!(
        "{what} (at offset {at}): a condition starts with a field, as in name ~ 'init' (text, any case) or name =~ '^init' (a regular expression)"
    ))
}

fn no_value(got: (usize, Token)) -> Error {
    wrong(got, format_args!("expected a value, got {}", got.1))
}

/// What `^` or `$` is, for one written in the value of a text operator;
/// `value`: as written.
fn anchor_hint(sign: &str, field: &str, value: &str) -> String {
    let text = unquoted(value);
    let (is, re) = match sign {
        "^" => ("starts-with", format!("^{text}")),
        _ => ("ends-with", format!("{text}$")),
    };
    format!(
        "{sign} is the {is} operator ({field} {sign} {value}, or as a regular expression {field} =~ '{re}')"
    )
}

/// Reads an expression from `at` on.
#[derive(Clone, Copy)]
struct Parser<'a> {
    input: &'a str,
    at: usize,
    /// How many groups and NOTs are around it.
    depth: usize,
}

/// The most groups and NOTs in each other: what reads an expression, and what
/// tests a row, call themselves for each.
const NESTED: usize = 200;

/// The whole of `input` as an expression.
pub(super) fn parse(input: &str) -> Result<Expr> {
    let mut p = Parser {
        input,
        at: 0,
        depth: 0,
    };
    let e = p.any()?;
    match p.peek() {
        (_, Token::End) => Ok(e),
        got => Err(wrong(got, format_args!("unexpected {}", got.1))),
    }
}

impl<'a> Parser<'a> {
    /// The next token, and where it begins.
    fn peek(&self) -> (usize, Token<'a>) {
        let rest = self.input[self.at..].trim_start();
        let at = self.input.len() - rest.len();
        let Some(c) = rest.chars().next() else {
            return (at, Token::End);
        };
        let token = if matches!(c, '\'' | '"') {
            match rest[1..].find(c) {
                Some(n) => Token::Quoted(&rest[..n + 2]),
                None => Token::Unclosed(c),
            }
        } else if let Some(sign) = SIGNS.iter().find(|s| rest.starts_with(**s)) {
            Token::Sign(sign)
        } else {
            match word(rest) {
                "" => Token::Stray(c),
                w => Token::Word(w),
            }
        };
        (at, token)
    }

    fn next(&mut self) -> (usize, Token<'a>) {
        let (at, token) = self.peek();
        self.at = at
            + match token {
                Token::Word(s) | Token::Quoted(s) | Token::Sign(s) => s.len(),
                Token::Unclosed(c) | Token::Stray(c) => c.len_utf8(),
                Token::End => 0,
            };
        (at, token)
    }

    /// Whether `sign` is next; it is taken then.
    fn takes(&mut self, sign: &str) -> bool {
        let there = self.peek().1 == Token::Sign(sign);
        if there {
            self.next();
        }
        there
    }

    fn expect(&mut self, sign: &str) -> Result<()> {
        match self.next() {
            (_, Token::Sign(s)) if s == sign => Ok(()),
            got => Err(wrong(got, format_args!("expected '{sign}', got {}", got.1))),
        }
    }

    fn any(&mut self) -> Result<Expr> {
        self.joined("or", "||", Self::all, Expr::Any)
    }

    fn all(&mut self) -> Result<Expr> {
        self.joined("and", "&&", Self::one, Expr::All)
    }

    /// Parts with `name` or `sign` between them.
    fn joined(
        &mut self,
        name: &str,
        sign: &str,
        part: fn(&mut Self) -> Result<Expr>,
        join: fn(Vec<Expr>) -> Expr,
    ) -> Result<Expr> {
        let first = part(self)?;
        if !self.peek().1.is(name, sign) {
            return Ok(first);
        }
        let mut parts = vec![first];
        while self.peek().1.is(name, sign) {
            self.next();
            parts.push(part(self)?);
        }
        Ok(join(parts))
    }

    /// A condition, a group, or a NOT of one.
    fn one(&mut self) -> Result<Expr> {
        let got = self.next();
        match got.1 {
            Token::Sign("!") => self.not(got.0),
            Token::Word(w) if self.negates(w) => self.not(got.0),
            Token::Sign("(") => {
                let e = self.nested(got.0, Self::any)?;
                self.expect(")")?;
                Ok(e)
            }
            Token::Word(w) if let Some(field) = Field::parse(w) => self.condition(field),
            _ => Err(no_field(got)),
        }
    }

    fn not(&mut self, at: usize) -> Result<Expr> {
        Ok(Expr::Not(Box::new(self.nested(at, Self::one)?)))
    }

    /// What is in the group or NOT at `at`.
    fn nested(&mut self, at: usize, part: fn(&mut Self) -> Result<Expr>) -> Result<Expr> {
        if self.depth == NESTED {
            return Err(parse_error(at, "nested too deep"));
        }
        self.depth += 1;
        let e = part(self)?;
        self.depth -= 1;
        Ok(e)
    }

    /// The word just taken is a NOT; `not` may be a field's name.
    fn negates(&self, word: &str) -> bool {
        word == "NOT"
            || word.eq_ignore_ascii_case("not")
                && matches!(self.peek().1, Token::Word(_) | Token::Sign("("))
    }

    /// What follows a condition's field: nothing, for one that is there.
    fn condition(&mut self, field: Field) -> Result<Expr> {
        if self.peek().1.ends_condition() {
            return Ok(Expr::Is(field, Test::Exists));
        }
        let name = &field.name;
        let got = self.operator();
        let test = match got.1 {
            t if t.is("exists", "") => Test::Exists,
            t if t.is("empty", "") => Test::Empty,
            t if t.is("null", "") => Test::Null,
            t if t.is("in", "") => Test::In(self.list()?),
            t if t.is("not", "!") => {
                let message = format_args!("unexpected {t} after {name}");
                return Err(parse_error(got.0, message));
            }
            Token::Sign("=~") => Test::Matches(self.regex()?),
            Token::Sign("^") => Test::Text(Place::Start, self.text(name, "^")?),
            Token::Sign("$") => Test::Text(Place::End, self.text(name, "$")?),
            Token::Sign("~") => Test::Text(Place::Anywhere, self.text(name, "~")?),
            Token::Sign("!~") => {
                let text = self.text(&format!("NOT {name}"), "!~")?;
                let test = Test::Text(Place::Anywhere, text);
                return Ok(Expr::Not(Box::new(Expr::Is(field, test))));
            }
            Token::Sign(sign) if let Some(op) = Op::parse(sign) => Test::Compare(op, self.value()?),
            t => {
                let message = format_args!("expected an operator after {name}, got {t}");
                return Err(wrong(got, message));
            }
        };
        Ok(Expr::Is(field, test))
    }

    /// The token after a field; of `IN[1]`, a word, the IN.
    fn operator(&mut self) -> (usize, Token<'a>) {
        let (at, token) = self.next();
        if let Token::Word(w) = token
            && let Some((w, _)) = w.split_once('[')
            && w.eq_ignore_ascii_case("in")
        {
            self.at = at + w.len();
            return (at, Token::Word(w));
        }
        (at, token)
    }

    fn value(&mut self) -> Result<Operand> {
        let got = self.next();
        let (text, means) = match got.1 {
            Token::Word(w) => (w, Means::word(w)),
            Token::Quoted(q) => (unquoted(q), Some(Means::text(unquoted(q)))),
            _ => return Err(no_value(got)),
        };
        match means {
            Some(means) => Ok(Operand::new(text, means)),
            None => Err(parse_error(
                got.0,
                format_args!("{text} is wider than 64 bits"),
            )),
        }
    }

    /// `[a, b]` or `(a, b)`.
    fn list(&mut self) -> Result<Vec<Operand>> {
        let close = if self.takes("(") {
            ")"
        } else {
            self.expect("[")?;
            "]"
        };
        let mut list = Vec::new();
        if self.takes(close) {
            return Ok(list);
        }
        loop {
            list.push(self.value()?);
            if !self.takes(",") {
                break;
            }
        }
        self.expect(close)?;
        Ok(list)
    }

    /// The value of a text operator, as it was written. `field`: as an error
    /// names it, with the NOT that `!~` is.
    fn text(&mut self, field: &str, op: &str) -> Result<Text> {
        let start = self.at;
        let got = self.next();
        let value = match got.1 {
            Token::Word(s) | Token::Quoted(s) => s,
            Token::Sign(sign @ ("^" | "$")) => {
                let value = match self.peek().1 {
                    Token::Word(w) => w,
                    _ => "TEXT",
                };
                let hint = anchor_hint(sign, field, value);
                let message = format_args!("expected a value after {op}, got {sign}: {hint}");
                return Err(parse_error(got.0, message));
            }
            _ => {
                return Err(self
                    .misread(field, op, start, got)
                    .unwrap_or_else(|| no_value(got)));
            }
        };
        // a `$` or a character that has no place, after a finished `~`
        let next = self.peek();
        if op.ends_with('~') && next.1 == Token::Sign("$") {
            let hint = anchor_hint("$", field, value);
            return Err(parse_error(next.0, format_args!("unexpected $: {hint}")));
        }
        match self.misread(field, op, start, next) {
            Some(e) => Err(e),
            None => Ok(Text::new(unquoted(value))),
        }
    }

    /// The error for a character that can't be in the text of a `~`, whose value
    /// begins at `start`: what to write. It has a place in lists only, or none; a
    /// `(` is one if what is in it can't be read either (`(?i)foo`).
    fn misread(
        self,
        field: &str,
        op: &str,
        start: usize,
        (at, token): (usize, Token),
    ) -> Option<Error> {
        let c = match token {
            _ if !op.ends_with('~') => return None,
            Token::Stray(c) => c,
            Token::Sign("[") => '[',
            Token::Sign("]") => ']',
            Token::Sign(",") => ',',
            Token::Sign("(") if !(Parser { at, ..self }).reads_group() => '(',
            _ => return None,
        };
        let rest = self.input[start..].trim();
        let quote =
            format!("~ matches text (any case); quote text that has it ({field} ~ '{rest}')");
        let regex = format!("a regular expression is =~ ({field} =~ {rest})");
        let hint = match c {
            '|' => format!(
                "OR joins conditions ({field} ~ a OR {field} ~ b); a regular expression takes | after =~ ({field} =~ a|b)"
            ),
            '(' | '[' | '{' | '*' | '+' | '?' | '\\' => format!("{regex}; {quote}"),
            _ => format!("{quote}; {regex}"),
        };
        Some(Error::Parse(format!(
            "unexpected character '{c}' at offset {at}: {hint}"
        )))
    }

    /// Every token has a place, up to the `)` of the `(` that is next.
    fn reads_group(mut self) -> bool {
        let mut depth = 0;
        loop {
            match self.next().1 {
                Token::Sign("(") => depth += 1,
                Token::Sign(")") if depth > 1 => depth -= 1,
                Token::Sign(")") | Token::End => return true,
                Token::Stray(_) | Token::Unclosed(_) => return false,
                _ => {}
            }
        }
    }

    /// The value of `=~`: quoted, or as typed.
    fn regex(&mut self) -> Result<Regex> {
        let got = self.peek();
        match got.1 {
            Token::Quoted(q) => {
                self.next();
                compile(unquoted(q))
            }
            Token::End | Token::Unclosed(_) | Token::Sign(")") => Err(no_value(got)),
            _ => {
                self.at = self.regex_end(got.0);
                compile(&self.input[got.0..self.at])
            }
        }
    }

    /// Where the unquoted regular expression at `start` ends: at a `)` it did
    /// not open, or white space outside its groups that the expression goes on
    /// after.
    fn regex_end(self, start: usize) -> usize {
        let (mut end, mut groups, mut classes) = (start, 0, 0);
        let mut chars = self.input[start..].char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '[' => {
                    classes += 1;
                    // a `]` that comes first is one of the class
                    chars.next_if(|&(_, c)| c == '^');
                    chars.next_if(|&(_, c)| c == ']');
                }
                ']' if classes > 0 => classes -= 1,
                _ if classes > 0 => {}
                '(' => groups += 1,
                ')' if groups == 0 => break,
                ')' => groups -= 1,
                c if c.is_whitespace() => {
                    if groups == 0 && self.goes_on(start + at) {
                        break;
                    }
                    continue;
                }
                _ => {}
            }
            end = chars.peek().map_or(self.input.len(), |&(at, _)| start + at);
        }
        end
    }

    /// After the white space at `at`, AND or OR joins another condition: in
    /// upper case always, else only if one is there (`^a and b$`).
    fn goes_on(self, at: usize) -> bool {
        let rest = self.input[at..].trim_start();
        let end = rest.find(|c: char| c == '(' || c.is_whitespace());
        let word = &rest[..end.unwrap_or(rest.len())];
        let after = Parser {
            at: self.input.len() - rest.len() + word.len(),
            ..self
        };
        matches!(word, "AND" | "OR" | "&&" | "||")
            || (word.eq_ignore_ascii_case("and") || word.eq_ignore_ascii_case("or"))
                && after.begins_condition()
    }

    /// A field, an operator and a value are next, after any NOTs and `(`s; or a
    /// field and EXISTS, EMPTY or NULL, and no more (`b null pointer`).
    fn begins_condition(mut self) -> bool {
        let field = loop {
            match self.next().1 {
                Token::Sign("(" | "!") => {}
                Token::Word(w) if self.negates(w) => {}
                Token::Word(w) => break w,
                _ => return false,
            }
        };
        let end = self.at;
        let (at, op) = self.operator();
        let (value_at, value) = self.peek();
        let text = matches!(value, Token::Word(_) | Token::Quoted(_));
        Field::parse(field).is_some()
            && match op {
                _ if op.is("in", "") => matches!(value, Token::Sign("[" | "(")),
                Token::Word(_) => {
                    ["exists", "empty", "null"].iter().any(|w| op.is(w, ""))
                        && value.ends_condition()
                }
                Token::Sign("=~") => {
                    !matches!(value, Token::End | Token::Unclosed(_) | Token::Sign(")"))
                }
                // a `$` that ends a word is the regular expression's
                Token::Sign("$") => text && (at > end || value_at == self.at),
                Token::Sign("~" | "!~" | "^") => text,
                Token::Sign(sign) => text && Op::parse(sign).is_some(),
                _ => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::Filter;
    use super::super::tests::{eval, keeps};
    use super::*;

    #[test]
    fn regex_as_typed() {
        keeps(
            &json!({"value": "gCDM_Ready", "size": 8}),
            &[
                "value =~ ^g?(CDM|PMP)_",
                "value =~ (?i)cdm_ready$",
                "value =~ ^g[A-Z]{3}_ AND size = 8",
                "(value =~ ^x OR value =~ ready$) AND size > 4",
                "value =~ \\(?cdm",
                "value =~ '^g'",
                "value=~^gCDM",
                "value =~ ^h OR size = 8",
                "value =~ [ )]? OR size = 9", // a class's ) is its own
            ],
            &["value =~ ^h OR size = 9"],
        );
    }

    #[test]
    fn where_a_typed_regex_ends() {
        for (f, want) in [
            ("name =~ a b  c ", "a b  c"),
            ("name =~ a AND size > 1", "a"),
            ("name =~ a && size > 1", "a"),
            ("name =~ a AND(size > 1)", "a"),
            ("(name =~ (a) ) and size", "(a)"),
            ("name =~ a ANDY", "a ANDY"),
            ("name =~ a &&b", "a &&b"),
            ("name =~ (a AND b)", "(a AND b)"),
            (r"name =~ [^] AND )]\) AND size", r"[^] AND )]\)"),
            (r"name =~ a\ AND size", r"a\ AND size"),
            ("name =~ a and not (size in [1])", "a"),
            ("name =~ a and size =~ x", "a"),
            // a presence word that ends the condition
            ("name =~ a or size exists", "a"),
            ("name =~ a And size Null and b", "a"),
            ("name =~ a or not (b empty) && c", "a"),
            ("(name =~ a and b EXISTS)", "a"),
            ("name =~ a and b null pointer", "a and b null pointer"),
            ("name =~ a and b null$", "a and b null$"),
            ("name =~ a and exists", "a and exists"),
            ("name =~ a and size", "a and size"),
            ("name =~ a or b", "a or b"),
            ("name =~ a and b ^", "a and b ^"),
            ("name =~ a and b$ ", "a and b$"),
            ("name =~ a and size$x", "a"),
            ("name =~ a and b:c = 1", "a and b:c = 1"),
            ("name =~ and and size = 1", "and"),
            ("name =~ 'a AND b' AND size", "a AND b"),
        ] {
            let e = parse(f).unwrap_or_else(|e| panic!("{f}: {e}"));
            let mut first = None;
            e.each(false, &mut |_, test, _| {
                if let Test::Matches(re) = test {
                    first.get_or_insert(re.as_str());
                }
            });
            assert_eq!(first, Some(want), "{f}");
        }
    }

    #[test]
    fn keywords_in_any_case() {
        let r = json!({"name": "a and b", "size": 5, "kind": "x"});
        for (e, want) in [
            ("size > 1 and kind = x", true),
            ("size > 9 Or kind = x", true),
            ("not size > 1", false),
            ("not (size > 9)", true),
            ("kind in (x, y) and size exists", true),
            ("kind and size", true),
            ("name =~ ^a and size > 9", false), // the regex ends at `and`
            ("name =~ ^a.and b$", true),        // a word of the regex
            ("name =~ ^a and b$", true),
            ("name =~ ^a and b$ and size = 5", true),
            ("(name =~ ^x and y$ or name =~ ^a and b$)", true),
            ("name =~ ^x and begin or size = 5", true), // `begin` ends in `in`
            ("name =~ ^a and name $ b", true),
            ("name =~ ^a and name $x", false),
            ("name ~ and", true),
            ("name = 'a and b'", true),
        ] {
            assert_eq!(eval(e, &r).unwrap(), want, "{e}");
        }
    }

    #[test]
    fn words_where_they_are_values_and_fields() {
        keeps(
            &json!({"mnemonic": "AND", "not": 3, "in": "exists", "flag-x": "-x", "k": ["a"]}),
            &[
                "mnemonic = AND AND not = 3",
                "mnemonic IN (ORR, AND) and not",
                "not not = 4",
                "in = exists && in exists",
                "k IN[1, a] AND k in[a] AND NOT k IN[1] AND NOT k IN []",
                "flag-x $ x AND flag-x ~ '-X'",
            ],
            &["NOT in", "k in ()"],
        );
    }

    #[test]
    fn errors_say_what_is_wrong_and_where() {
        let row = json!({"address": "fffffe0007c4e0b0", "name": "x"});
        for (f, want) in [
            (
                "name ~ foo|bar",
                "OR joins conditions (name ~ a OR name ~ b); a regular expression takes | after =~ (name =~ a|b)",
            ),
            ("name ~ (?i)foo", "is =~ (name =~ (?i)foo)"),
            // text with a character the filter takes nowhere: quoted first
            (
                "name ~ .init",
                "'.' at offset 7: ~ matches text (any case); quote text that has it (name ~ '.init'); a regular expression is =~ (name =~ .init)",
            ),
            // `^` and `$` are operators: what was meant after ~ and !~
            (
                "name !~ ^sub_",
                "expected a value after !~, got ^: ^ is the starts-with operator (NOT name ^ sub_, or as a regular expression NOT name =~ '^sub_') (at offset 8)",
            ),
            (
                "name !~ _ptr$",
                "unexpected $: $ is the ends-with operator (NOT name $ _ptr, or as a regular expression NOT name =~ '_ptr$') (at offset 12)",
            ),
            (
                "name ~ $ x",
                "$ is the ends-with operator (name $ x, or as a regular expression name =~ 'x$')",
            ),
            ("name = a;b", "quote values"),
            ("size > 1 garbage", "unexpected garbage (at offset 9)"),
            ("size >", "expected a value, got the end"),
            ("value =~ ", "expected a value, got the end (at offset 9)"),
            ("name ~ x @", "'@' at offset 9"),
            ("a ~ b ` c", "'`' at offset 6"),
            ("name~\"abc", "unterminated \"string\" starting at offset 5"),
            ("name~'x", "unterminated 'string' starting at offset 5"),
            ("size>0x11111111111111111", "is wider than 64 bits"),
            (
                "Foo::bar = 1",
                "\"Foo::bar\" is not a field name (at offset 0)",
            ),
            ("Foo::bar", "\"Foo::bar\" is not a field name"),
            // checked before anything is fetched
            (r#"name=~"foo(bar""#, "unclosed group"),
            // a decimal literal against an address is refused, not misread
            (
                "address > 401000",
                "is an address: compare with a 0x… literal (0x401000)",
            ),
            ("name > 'zz'", "cannot use ordering comparison on strings"),
        ] {
            let e = eval(f, &row).unwrap_err().to_string();
            assert!(e.contains(want), "{f}: {e}");
        }
    }

    #[test]
    fn messages_and_their_offsets() {
        for (f, want) in [
            ("", "expected a field name, got the end (at offset 0)"),
            (
                "'a' = 1",
                "expected a field name, got 'a' (at offset 0): a condition starts with a field, as in name ~ 'init' (text, any case) or name =~ '^init' (a regular expression)",
            ),
            (
                "*init*",
                "expected a field name, got '*' (at offset 0): a condition starts with a field, as in name ~ 'init' (text, any case) or name =~ '^init' (a regular expression)",
            ),
            (
                "a = 1 AND",
                "expected a field name, got the end (at offset 9)",
            ),
            (
                "a..b = 1",
                "\"a..b\" is not a field name (at offset 0): a condition starts with a field, as in name ~ 'init' (text, any case) or name =~ '^init' (a regular expression)",
            ),
            (
                "size 5",
                "expected an operator after size, got 5 (at offset 5)",
            ),
            (
                "a.b (",
                "expected an operator after a.b, got ( (at offset 4)",
            ),
            ("size not in [1]", "unexpected not after size (at offset 5)"),
            ("size ! 5", "unexpected ! after size (at offset 5)"),
            ("a = = 1", "expected a value, got = (at offset 4)"),
            ("a ~ (b)", "expected a value, got ( (at offset 4)"),
            ("a IN 5", "expected '[', got 5 (at offset 5)"),
            ("a IN [1 2]", "expected ']', got 2 (at offset 8)"),
            ("a IN (1,", "expected a value, got the end (at offset 8)"),
            ("(a = 1 b", "expected ')', got b (at offset 7)"),
            ("a = 1)", "unexpected ) (at offset 5)"),
            ("a = x$", "unexpected $ (at offset 5)"),
            (
                "a = -0x11111111111111111",
                "-0x11111111111111111 is wider than 64 bits (at offset 4)",
            ),
            // bytes, not characters
            (
                "a = '\u{e9}' ;",
                "unexpected character ';' at offset 9 (quote values with special characters)",
            ),
            ("a =~ 'x", "unterminated 'string' starting at offset 5"),
            (
                "a !~ x[y] z",
                "unexpected character '[' at offset 6: a regular expression is =~ (NOT a =~ x[y] z); ~ matches text (any case); quote text that has it (NOT a ~ 'x[y] z')",
            ),
            (
                "a ^ ^",
                "expected a value after ^, got ^: ^ is the starts-with operator (a ^ TEXT, or as a regular expression a =~ '^TEXT') (at offset 4)",
            ),
            (
                "(a ~ 'b c'$)",
                "unexpected $: $ is the ends-with operator (a $ 'b c', or as a regular expression a =~ 'b c$') (at offset 10)",
            ),
        ] {
            match Filter::parse(f) {
                Err(Error::Parse(e)) => assert_eq!(e, want, "{f}"),
                other => panic!("{f}: {other:?}"),
            }
        }
    }

    #[test]
    fn nesting_has_an_end() {
        for (open, close) in [("(", ")"), ("!", ""), ("NOT ", ""), ("not(", ")")] {
            let levels = open.matches(['(', '!', 'N', 'n']).count();
            let nested =
                |n: usize| Filter::parse(&format!("{}a = 1{}", open.repeat(n), close.repeat(n)));
            let most = NESTED / levels;
            assert!(nested(most).is_ok(), "{open}");
            let at = most * open.len();
            for n in [most + 1, 100_000] {
                let e = nested(n).unwrap_err().to_string();
                let want = format!("nested too deep (at offset {at})");
                assert!(e.ends_with(&want), "{open}: {e}");
            }
        }
        // side by side is no nesting
        assert!(Filter::parse(&["(NOT a = 1)"; 1000].join(" AND ")).is_ok());
    }
}

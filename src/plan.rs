//! Query planning: what the package in IDA fetches (`fetch`) vs what the CLI does
//! (`post`). Single home for the fetch rules:
//!
//! * sort/count need the full (server-filtered) dataset — no cap in IDA;
//! * an exact pushdown (`field~v` on the package's field) ships only matching
//!   rows and may carry the row cap server-side; superset pushdowns never cap;
//! * the cap is `--limit`, else the default, on what is shown: a filter or a
//!   sort narrows the rows, never lifts it; a count sees every row;
//! * `--offset` travels server-side only when the client pipeline cannot
//!   change membership/order (no sort/count; filter exact or absent);
//! * the client pipeline is authoritative in every case.

use std::cmp::Ordering;

use serde_json::Value as Json;

use crate::error::{Error, Result};
use crate::render::Format;
use rda_common::filter::{Filter, Number, address_value, member};

/// Shared query options as passed by the CLI layer.
#[derive(Debug, Clone, Default)]
pub struct QueryArgs {
    pub filter: Option<String>,
    /// `ls PATTERN`: the package's field contains it (case-insensitive);
    /// ANDed with `filter`.
    pub pattern: Option<String>,
    pub fields: Option<String>,
    pub sort: Option<String>,
    /// `Some(0)` = all rows (convention); `None` = config default.
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub count: bool,
}

/// Server-side fetch parameters.
#[derive(Debug, Clone, Default)]
pub struct Fetch {
    /// Row cap (None = uncapped).
    pub limit: Option<usize>,
    /// Case-insensitive substring pre-filter on the package's field.
    pub filter: Option<String>,
    /// Case-insensitive regular expression on it (`ls 'a|b'`, `-f 'name
    /// =~ RE'`), when no substring is pushed.
    pub regex: Option<String>,
    /// Server-side page start.
    pub offset: Option<usize>,
    /// Only the matching-row total is needed (no rows): the client pipeline
    /// cannot change membership. Handlers that honour it reply
    /// `{"total":N,"count_only":true}`; others send rows as usual.
    pub count_only: bool,
    /// `-f 'image = X'`: the package scans only that image (a superset:
    /// the filter still runs here).
    pub image: Option<String>,
    /// `-f 'image ~ X'` (`^`, `$` too): only the images whose name contains
    /// X, any case (a superset).
    pub image_like: Option<String>,
    /// `-f 'function ~ X'` (`=`, `^`, `$` too): a search reads only the
    /// code of the functions whose name contains X (a superset).
    pub function: Option<String>,
    /// `-f 'kind = X'` (`IN`, `OR`): the kinds of rows the filter can keep,
    /// for a search that finds several (`find const`: code, data).
    pub kinds: Option<Vec<String>>,
}

/// `flag` (a filter that kept nothing, a sort) reads a field no row has (a
/// typo, or one rows leave out when false or empty): a note naming it.
fn absent_fields(rows: &[Json], flag: &str, fields: &[&str]) {
    let objects = || rows.iter().filter_map(Json::as_object);
    if objects().next().is_none() {
        return;
    }
    let mut missing: Vec<&str> = fields
        .iter()
        .copied()
        .filter(|f| !objects().any(|m| m.contains_key(*f)))
        .collect();
    missing.dedup();
    if missing.is_empty() {
        return;
    }
    let have = fields_of(rows);
    crate::session::note(
        false,
        &format!(
            "{flag}: no row has {} (fields here: {}; rows leave out false and empty ones)",
            missing.join(", "),
            have.join(", ")
        ),
    );
}

/// The fields the rows have, in the order met.
fn fields_of(rows: &[Json]) -> Vec<&str> {
    let mut have: Vec<&str> = Vec::new();
    for k in rows
        .iter()
        .filter_map(Json::as_object)
        .flat_map(|m| m.keys())
    {
        if !have.contains(&k.as_str()) {
            have.push(k);
        }
    }
    have
}

/// `--fields` naming nothing the rows have would print blank lines: an
/// error listing the fields there are, and for `count` the flag that
/// counts. (One missing name among others is fine: optional fields are
/// absent from rows that lack them.)
fn check_fields(rows: &[Json], names: &[String]) -> Result<()> {
    let objects = || rows.iter().filter_map(Json::as_object);
    if objects().next().is_none() || names.iter().any(|n| objects().any(|m| m.contains_key(n))) {
        return Ok(());
    }
    let have = fields_of(rows);
    let count = if names.iter().any(|n| n == "count") {
        "; --count prints the row count"
    } else {
        ""
    };
    Err(crate::error::Error::Usage(format!(
        "--fields {}: no row has it (fields here: {}){count}",
        names.join(","),
        have.join(", ")
    )))
}

/// `--fields` on one object (`fn get`, `class get`): its fields kept, in
/// order, or `-a,b` dropped.
pub fn project_object(mut v: Json, fields: &str) -> Result<Json> {
    let columns = Columns::parse(fields)?;
    if let Columns::Keep(names) = &columns {
        check_fields(std::slice::from_ref(&v), names)?;
    }
    columns.apply(&mut v);
    Ok(v)
}

/// `--fields`.
#[derive(Debug)]
pub enum Columns {
    /// These, in this order.
    Keep(Vec<String>),
    /// All but these.
    Drop(Vec<String>),
}

impl Columns {
    /// `a,b`, or `-a,b` to drop them. One without a name is an error: it would
    /// print blank rows.
    pub fn parse(fields: &str) -> Result<Columns> {
        let names = || fields.split(',').map(str::trim).filter(|n| !n.is_empty());
        let drops = names().next().is_some_and(|n| n.starts_with('-'));
        let mut seen = std::collections::HashSet::new();
        let names: Vec<String> = names()
            .map(|n| n.strip_prefix('-').filter(|_| drops).unwrap_or(n).trim())
            .filter(|n| !n.is_empty() && seen.insert(*n))
            .map(str::to_string)
            .collect();
        match (names.is_empty(), drops) {
            (true, _) => Err(Error::Usage(format!("--fields {fields:?} names no field"))),
            (_, true) => Ok(Columns::Drop(names)),
            (_, false) => Ok(Columns::Keep(names)),
        }
    }

    /// Those asked for, in their order; none for `-a,b`.
    #[must_use]
    pub fn asked(&self) -> &[String] {
        match self {
            Columns::Keep(names) => names,
            Columns::Drop(_) => &[],
        }
    }

    /// The row with these fields; what is no object stays as it is.
    fn apply(&self, row: &mut Json) {
        let Json::Object(m) = row else { return };
        match self {
            Columns::Keep(names) => {
                let mut kept = serde_json::Map::with_capacity(names.len());
                for (k, v) in names.iter().filter_map(|n| m.swap_remove_entry(n)) {
                    kept.insert(k, v);
                }
                *m = kept;
            }
            Columns::Drop(names) => m.retain(|k, _| !names.contains(k)),
        }
    }
}

/// `--sort`: its fields, the first one's order first.
#[derive(Debug)]
pub struct Order(Vec<SortKey>);

#[derive(Debug)]
struct SortKey {
    field: String,
    descending: bool,
}

impl Order {
    /// `a,-b`: by `a`, then by `b` descending.
    #[must_use]
    pub fn parse(keys: &str) -> Order {
        let key = |k: &str| {
            let field = k.strip_prefix('-');
            SortKey {
                field: field.unwrap_or(k).trim().into(),
                descending: field.is_some(),
            }
        };
        let keys = keys.split(',').map(str::trim).filter(|k| !k.is_empty());
        Order(keys.map(key).collect())
    }

    /// The rows in order; equal ones stay as they came.
    fn sort(&self, mut rows: Vec<Json>) -> Vec<Json> {
        let n = self.0.len();
        let ranks: Vec<Rank> = (rows.iter())
            .flat_map(|r| self.0.iter().map(|k| Rank::of(member(r, &k.field))))
            .collect();
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|&a, &b| {
            (self.0.iter().zip(&ranks[a * n..]).zip(&ranks[b * n..]))
                .map(|((key, a), b)| a.order(b, key.descending))
                .find(|o| o.is_ne())
                .unwrap_or(Ordering::Equal)
        });
        drop(ranks);
        order.into_iter().map(|i| rows[i].take()).collect()
    }
}

/// A row's value for a sort: the kinds in their order.
enum Rank<'a> {
    Number(Number),
    Address(u64),
    Text(&'a str),
    /// As JSON.
    Other(String),
    Absent,
}

impl<'a> Rank<'a> {
    fn of(v: Option<&'a Json>) -> Rank<'a> {
        match v {
            None | Some(Json::Null) => Rank::Absent,
            Some(Json::Number(n)) => Rank::Number(Number::of(n)),
            Some(Json::String(s)) => address_value(s).map_or(Rank::Text(s), Rank::Address),
            Some(other) => Rank::Other(other.to_string()),
        }
    }

    fn kind(&self) -> u8 {
        match self {
            Rank::Number(_) => 0,
            Rank::Address(_) => 1,
            Rank::Text(_) => 2,
            Rank::Other(_) => 3,
            Rank::Absent => 4,
        }
    }

    /// `descending` turns the order around within a kind only.
    fn order(&self, other: &Rank, descending: bool) -> Ordering {
        let order = match (self, other) {
            (Rank::Number(a), Rank::Number(b)) => a.order(*b),
            (Rank::Address(a), Rank::Address(b)) => a.cmp(b),
            (Rank::Text(a), Rank::Text(b)) => a.cmp(b),
            (Rank::Other(a), Rank::Other(b)) => a.cmp(b),
            _ => return self.kind().cmp(&other.kind()),
        };
        if descending { order.reverse() } else { order }
    }
}

/// What is left to do with the rows here, in this order: the filter, the
/// sort, the fields, the offset, the limit.
#[derive(Debug)]
pub struct Post {
    pub filter: Option<Filter>,
    pub fields: Option<Columns>,
    pub sort: Option<Order>,
    /// None or 0: all.
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub count_only: bool,
    /// The limit is the default one: a cut is worth a note.
    pub hint: bool,
}

impl Post {
    /// `--count` where the package counted: the page applied to its total.
    #[must_use]
    pub fn count_from_total(&self, total: u64) -> String {
        let total = usize::try_from(total).unwrap_or(usize::MAX);
        let left = total.saturating_sub(self.offset.unwrap_or(0));
        format!("{}\n", left.min(self.cap()))
    }

    /// The rows as text, or their count.
    pub fn process(self, rows: Vec<Json>, format: Format, quiet: bool) -> Result<String> {
        let (count_only, asked) = (self.count_only, self.asked());
        let rows = self.kept(rows, quiet, false)?;
        if count_only {
            return Ok(format!("{}\n", rows.len()));
        }
        crate::render::render_fields(&rows, &asked, format)
    }

    /// The fields that `--fields` asks for.
    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        self.fields.as_ref().map_or_default(|c| c.asked().to_vec())
    }

    /// The rows that are left. `part`: there are more elsewhere, so that these
    /// lack a field of `--fields` is no error.
    pub fn kept(self, mut rows: Vec<Json>, quiet: bool, part: bool) -> Result<Vec<Json>> {
        if let Some(f) = &self.filter {
            let keep: Vec<bool> =
                (rows.iter().map(|r| f.keeps(r))).collect::<rda_common::filter::Result<_>>()?;
            if !quiet && !keep.contains(&true) {
                absent_fields(&rows, "-f", &f.fields());
            }
            let mut keep = keep.into_iter();
            rows.retain(|_| keep.next().unwrap_or_default());
        }
        if let Some(order) = &self.sort {
            if !quiet {
                let fields: Vec<&str> = order.0.iter().map(|k| k.field.as_str()).collect();
                absent_fields(&rows, "--sort", &fields);
            }
            rows = order.sort(rows);
        }
        if let Some(Columns::Keep(names)) = &self.fields
            && let Err(e) = check_fields(&rows, names)
        {
            if !part {
                return Err(e);
            }
            let names = names.join(",");
            crate::session::note(
                quiet,
                &format!("--fields {names}: none of these rows has it"),
            );
        }
        let all = rows.len();
        rows.drain(..self.offset.unwrap_or(0).min(all));
        let limit = self.cap();
        if rows.len() > limit {
            rows.truncate(limit);
            if self.hint && !self.count_only {
                crate::session::note_after(&format!("{limit} of {all} rows: --limit 0 for all"));
            }
        }
        if let Some(columns) = &self.fields {
            for r in &mut rows {
                columns.apply(r);
            }
        }
        Ok(rows)
    }

    fn cap(&self) -> usize {
        self.limit.filter(|&l| l > 0).unwrap_or(usize::MAX)
    }
}

/// A full plan.
#[derive(Debug)]
pub struct Plan {
    pub fetch: Fetch,
    /// None = no client post-processing.
    pub post: Option<Post>,
    /// A cut in IDA (`truncated`) gets a stderr hint: no explicit
    /// `--limit` asked for it.
    pub hint_truncated: bool,
}

impl Plan {
    /// Build a plan. `field`: the row field the package's `filter`
    /// argument matches (None = no pushdown possible).
    pub fn build(
        args: &QueryArgs,
        default_limit: Option<usize>,
        field: Option<&str>,
    ) -> Result<Plan> {
        let full_scan = args.sort.is_some() || args.count;

        // Parse + validate up front: an invalid regex must fail before any
        // fetch, not mid-pipeline after the dataset crossed the wire.
        let mut filter = args.filter.as_deref().map(Filter::parse).transpose()?;
        if let Some(contains) = args
            .pattern
            .as_deref()
            .map(|p| pattern_expr(p, field.unwrap_or("name")))
            .transpose()?
            .flatten()
        {
            filter = Some(match filter.take() {
                Some(f) => contains.and(f),
                None => contains,
            });
        }
        let filtered = filter.is_some();
        let cap = cap(args, default_limit);
        let image = filter.as_ref().and_then(|f| f.required("image"));
        let image_like = filter
            .as_ref()
            .filter(|_| image.is_none())
            .and_then(|f| f.text_for("image"))
            .map(|(text, _)| text);
        let function = filter
            .as_ref()
            .and_then(|f| f.text_for("function"))
            .map(|(text, _)| text);
        let kinds = filter.as_ref().and_then(|f| f.choices("kind"));
        let on_field = filter.as_ref().zip(field);
        let text = on_field.and_then(|(f, name)| f.text_for(name));
        let re = match text {
            Some(_) => None,
            None => on_field.and_then(|(f, name)| f.regex_for(name)),
        };
        let exact = text.as_ref().or(re.as_ref()).is_some_and(|(_, all)| *all);
        let (pushed, regex) = (text.map(|(t, _)| t), re.map(|(r, _)| r));

        // Server-side paging is safe only when the client pipeline cannot
        // change membership or order afterwards.
        let offset_pushed = args
            .offset
            .filter(|&o| o > 0 && !full_scan && field.is_some() && (filter.is_none() || exact));
        let offset_here = args.offset.filter(|_| offset_pushed.is_none());

        // Exact pushdown, no sort or count: the package caps matching rows,
        // so the cap is safe server-side (its `truncated` gets the hint).
        // Otherwise a filter, a sort or a count reads every row; the rows
        // before an offset applied here are read too.
        let capped = exact && !full_scan && (pushed.is_some() || regex.is_some());
        let fetch = Fetch {
            limit: if capped {
                cap
            } else if filtered || full_scan {
                None
            } else {
                cap.map(|c| c + offset_here.unwrap_or(0))
            },
            filter: pushed,
            regex,
            offset: offset_pushed,
            count_only: args.count && (!filtered || exact),
            image,
            image_like,
            function,
            kinds,
        };

        let needs_post = filter.is_some()
            || full_scan
            || args.fields.is_some()
            || args.limit.is_some()
            || offset_here.is_some_and(|o| o > 0);
        let post = if needs_post {
            Some(Post {
                filter,
                fields: args.fields.as_deref().map(Columns::parse).transpose()?,
                sort: args.sort.as_deref().map(Order::parse),
                limit: args.limit.or(cap),
                offset: offset_here,
                count_only: args.count,
                hint: args.limit.is_none() && cap.is_some(),
            })
        } else {
            None
        };

        Ok(Plan {
            fetch,
            post,
            hint_truncated: args.limit.is_none(),
        })
    }

    /// The pipeline for rows rda built itself: nothing is fetched, so every
    /// option runs here, the default cap too (`default_limit`: None for a
    /// list of what was asked for).
    pub fn local(args: &QueryArgs, default_limit: Option<usize>) -> Result<Post> {
        let cap = cap(args, default_limit);
        let mut post = Self::build(args, default_limit, None)?
            .post
            .unwrap_or(Post {
                filter: None,
                fields: None,
                sort: None,
                limit: None,
                offset: args.offset,
                count_only: args.count,
                hint: false,
            });
        post.limit = args.limit.or(cap);
        post.hint = args.limit.is_none() && cap.is_some();
        Ok(post)
    }
}

/// `ls PATTERN`: `field` contains it, or matches it when it is a regular
/// expression (`is_regex`: `a|b|c`, `^init`), any case. In a name, `*` is
/// any text (`fn ls '*hrottl*'`, `'AGX*Queue'`); a string's or a comment's
/// text holds `*` as itself. A `*` matches the character too, so the rows
/// are those of the plain text and maybe more; a part of the name still
/// goes to IDA. An empty alternative (`a|`) would match every row: an error.
fn pattern_expr(p: &str, field: &str) -> Result<Option<Filter>> {
    if is_regex(p) {
        let bare = p.replace(r"\\", "_").replace(r"\|", "_"); // `\|` is the character
        if bare.split('|').any(str::is_empty) || bare.contains("(|") || bare.contains("|)") {
            return Err(crate::error::Error::Usage(format!(
                "PATTERN {p:?}: an empty alternative matches every {field}; drop the extra |"
            )));
        }
        return Ok(Some(Filter::matching(field, p)?));
    }
    let contains = |text: &str| Filter::containing(field, text);
    if !matches!(field, "name" | "class") || !p.contains('*') {
        return Ok(Some(contains(p)));
    }
    let parts: Vec<&str> = p.split('*').filter(|s| !s.is_empty()).collect();
    Ok(match parts.as_slice() {
        [] => None,
        [one] => Some(contains(one)),
        _ => {
            let longest = parts.iter().max_by_key(|s| s.len()).copied().unwrap_or("");
            let rx = parts
                .iter()
                .map(|s| regex::escape(s))
                .collect::<Vec<_>>()
                .join(".*");
            Some(contains(longest).and(Filter::matching(field, &rx)?))
        }
    })
}

/// A PATTERN written as a regular expression (`a|b|c`, `^init`, `x$`,
/// `(?i)…`, `f[0-9]`, `a.*b`) that compiles as one. Names that hold such
/// characters stay text: an Objective-C method (`-[Cls sel:]`), a C++
/// operator (`operator|`), a `$` inside a name (`objc_msgSend$save:`).
#[must_use]
pub fn is_regex(p: &str) -> bool {
    if p.starts_with("-[") || p.starts_with("+[") || p.contains("operator") {
        return false;
    }
    let looks = p.contains('|')
        || p.starts_with('^')
        || (p.ends_with('$') && !p.ends_with("\\$"))
        || p.contains("(?")
        || p.contains(".*")
        || p.contains(".+")
        || p.contains('\\')
        || p.contains('?')
        || p.contains('+')
        || p.find('[').is_some_and(|i| p[i..].contains(']'));
    looks && regex::Regex::new(p).is_ok()
}

/// The rows shown: `--limit` (0 = all), else the default; a count sees
/// every row.
fn cap(args: &QueryArgs, default_limit: Option<usize>) -> Option<usize> {
    match args.limit {
        Some(0) => None,
        Some(n) => Some(n),
        None if args.count => None,
        None => default_limit,
    }
}

/// The package's `args` for a list command: its own `extra`, and the
/// fetch (limit, filter, filter_regex, offset, count_only, image,
/// function, kinds).
pub fn fetch_to_value(fetch: &Fetch, extra: serde_json::Map<String, Json>) -> Json {
    let mut m = serde_json::Map::new();
    // 0 = all: a sort or a count sees every row.
    m.insert("limit".into(), Json::from(fetch.limit.unwrap_or(0)));
    if fetch.count_only {
        m.insert("count_only".into(), Json::Bool(true));
    }
    if let Some(f) = &fetch.filter {
        m.insert("filter".into(), Json::from(f.as_str()));
    }
    if let Some(r) = &fetch.regex {
        m.insert("filter_regex".into(), Json::from(r.as_str()));
    }
    if let Some(o) = fetch.offset {
        m.insert("offset".into(), Json::from(o));
    }
    if let Some(i) = &fetch.image {
        m.insert("image".into(), Json::from(i.as_str()));
    }
    if let Some(i) = &fetch.image_like {
        m.insert("image_like".into(), Json::from(i.as_str()));
    }
    if let Some(f) = &fetch.function {
        m.insert("function".into(), Json::from(f.as_str()));
    }
    if let Some(k) = &fetch.kinds {
        m.insert("kinds".into(), Json::from(k.clone()));
    }
    for (k, v) in extra {
        m.insert(k, v);
    }
    Json::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// List options as written: `PATTERN -f 'size > 10' --limit 5`.
    fn opts(line: &str) -> QueryArgs {
        let mut a = QueryArgs::default();
        let mut w = crate::cmds::tools::split(line).unwrap().into_iter();
        while let Some(k) = w.next() {
            if k == "--count" {
                a.count = true;
                continue;
            }
            if !k.starts_with('-') {
                a.pattern = Some(k);
                continue;
            }
            let v = w.next().unwrap();
            match k.as_str() {
                "-f" => a.filter = Some(v),
                "--fields" => a.fields = Some(v),
                "--sort" => a.sort = Some(v),
                "--limit" => a.limit = Some(v.parse().unwrap()),
                "--offset" => a.offset = Some(v.parse().unwrap()),
                _ => panic!("{k}"),
            }
        }
        a
    }

    /// A plan in one line, with a default cap of 1000: what the package is
    /// asked for | what is left to do here (`-`: nothing; `cap`: the
    /// default cap, a cut list says so).
    fn shape(line: &str, field: Option<&str>) -> String {
        let p = Plan::build(&opts(line), Some(1000), field).unwrap();
        let fetch = fetch_to_value(&p.fetch, serde_json::Map::new());
        let mut s: Vec<String> = (fetch.as_object().unwrap().iter())
            .map(|(k, v)| match v {
                Json::Bool(true) => k.clone(),
                Json::String(s) => format!("{k}={s}"),
                v => format!("{k}={v}"),
            })
            .collect();
        s.push("|".into());
        match p.post {
            None => s.push("-".into()),
            Some(q) => {
                if q.filter.is_some() {
                    s.push("filter".into());
                }
                if q.sort.is_some() {
                    s.push("sort".into());
                }
                if let Some(o) = q.offset {
                    s.push(format!("offset={o}"));
                }
                if let Some(l) = q.limit {
                    s.push(format!("{}={l}", if q.hint { "cap" } else { "limit" }));
                }
                if q.count_only {
                    s.push("count".into());
                }
            }
        }
        s.join(" ")
    }

    #[test]
    fn an_empty_alternative_is_an_error() {
        for p in ["'a|'", "'|a'", "'a||b'", "'(a|)'"] {
            let e = Plan::build(&opts(p), Some(1000), Some("name")).unwrap_err();
            assert!(e.to_string().contains("an empty alternative"), "{p}: {e}");
        }
        for p in [r"'a\|'", r"'\|'", r"'a\||b'"] {
            Plan::build(&opts(p), Some(1000), Some("value")).unwrap(); // the character
        }
    }

    #[test]
    fn what_is_fetched_and_what_is_left() {
        let check = |field: Option<&str>, cases: &[(&str, &str)]| -> Vec<String> {
            cases
                .iter()
                .map(|(line, want)| (line, shape(line, field), want))
                .filter(|(_, got, want)| got != *want)
                .map(|(line, got, _)| format!("{line}: {got}"))
                .collect()
        };
        // no field the package filters on
        let mut wrong = check(
            None,
            &[
                // the default cap, nothing to do here; 0 = all
                ("", "limit=1000 | -"),
                ("--limit 0", "limit=0 | limit=0"),
                ("--limit 25", "limit=25 | limit=25"),
                // a sort sees every row, and never lifts the cap
                ("--sort size --limit 5", "limit=0 | sort limit=5"),
                ("--sort -size --limit 0", "limit=0 | sort limit=0"),
                // a count: the package's total when nothing here changes
                // which rows there are
                ("--count", "limit=0 count_only | count"),
                ("--count --limit 5", "limit=0 count_only | limit=5 count"),
                ("--offset 3", "limit=1003 | offset=3 cap=1000"),
            ],
        );
        wrong.extend(check(
            Some("name"),
            &[
                // a filter the package's substring match answers exactly:
                // capped there
                ("-f name~PK", "limit=1000 filter=PK | filter cap=1000"),
                (
                    "-f name~PK --limit 20",
                    "limit=20 filter=PK | filter limit=20",
                ),
                // a superset of the rows: every row of it, the filter here
                (
                    "-f name^PK_ --limit 10",
                    "limit=0 filter=PK_ | filter limit=10",
                ),
                (
                    "-f 'name$PK_' --limit 10",
                    "limit=0 filter=PK_ | filter limit=10",
                ),
                (
                    "-f 'name~PK AND size>10'",
                    "limit=0 filter=PK | filter cap=1000",
                ),
                // ls PATTERN: the package's field contains it, ANDed with -f
                ("init", "limit=1000 filter=init | filter cap=1000"),
                // a name's `*`: any text; its longest part goes to IDA
                ("'*hrottl*'", "limit=1000 filter=hrottl | filter cap=1000"),
                ("'AGX*Queue'", "limit=0 filter=Queue | filter cap=1000"),
                ("'*'", "limit=1000 | -"),
                (
                    "init -f 'size > 10'",
                    "limit=0 filter=init | filter cap=1000",
                ),
                // nothing to push: every row, unfiltered
                ("-f size>100", "limit=0 | filter cap=1000"),
                ("-f name!=PK", "limit=0 | filter cap=1000"),
                // a regular expression goes to IDA too
                (
                    "-f 'name=~\"^x\"'",
                    "limit=1000 filter_regex=^x | filter cap=1000",
                ),
                (
                    "'main|init'",
                    "limit=1000 filter_regex=main|init | filter cap=1000",
                ),
                (
                    "'^x' -f 'size > 10'",
                    "limit=0 filter_regex=^x | filter cap=1000",
                ),
                ("-f 'NOT name~x'", "limit=0 | filter cap=1000"),
                ("-f comment~x", "limit=0 | filter cap=1000"),
                ("--sort -size", "limit=0 | sort cap=1000"),
                ("--count", "limit=0 count_only | count"),
                (
                    "--count -f name~main",
                    "limit=0 count_only filter=main | filter count",
                ),
                ("--count -f size>10", "limit=0 | filter count"),
                // a page starts in the package when nothing here comes first
                ("--offset 5", "limit=1000 offset=5 | -"),
                ("--offset 0", "limit=1000 | -"),
                ("--offset 3 --sort size", "limit=0 | sort offset=3 cap=1000"),
            ],
        ));
        // scopes: the image or the functions a search reads (supersets); not
        // when rows outside them may match
        wrong.extend(check(
            Some("loc"),
            &[
                (
                    "-f 'image = libLLVM'",
                    "limit=0 image=libLLVM | filter cap=1000",
                ),
                (
                    "-f 'image ~ PMGR'",
                    "limit=0 image_like=PMGR | filter cap=1000",
                ),
                (
                    "-f \"image = libLLVM AND image ~ LLVM\"",
                    "limit=0 image=libLLVM | filter cap=1000",
                ),
                (
                    "-f 'function ~ Enc'",
                    "limit=0 function=Enc | filter cap=1000",
                ),
                (
                    "-f \"function ^ 'AGX::' AND image = libLLVM\"",
                    "limit=0 image=libLLVM function=AGX:: | filter cap=1000",
                ),
                (
                    "-f 'function ~ Enc OR kind = data'",
                    "limit=0 | filter cap=1000",
                ),
                ("-f 'NOT function ~ Enc'", "limit=0 | filter cap=1000"),
                ("-f \"function =~ 'Enc.*der'\"", "limit=0 | filter cap=1000"),
            ],
        ));
        // a string's text holds `*` as itself
        wrong.extend(check(
            Some("value"),
            &[("'*'", "limit=1000 filter=* | filter cap=1000")],
        ));
        assert!(wrong.is_empty(), "{wrong:#?}");
        // an invalid regex fails before anything is fetched
        assert!(Plan::build(&opts(r#"-f 'name=~"foo(bar"'"#), Some(1000), None).is_err());
    }

    #[test]
    fn rows_here_filter_sort_offset_limit_fields() {
        let rows: Vec<Json> = (0..10)
            .map(|i| json!({"id": i, "name": format!("f{i:02}")}))
            .collect();
        let run = |line: &str| {
            let post = Plan::build(&opts(line), None, None).unwrap().post.unwrap();
            post.process(rows.clone(), Format::Jsonl, true).unwrap()
        };
        // in that order (SQL's paging)
        let out = run("-f 'id>=5' --sort -id --offset 1 --limit 3 --fields name");
        assert_eq!(
            out,
            "{\"name\":\"f08\"}\n{\"name\":\"f07\"}\n{\"name\":\"f06\"}\n"
        );
        assert_eq!(run("--count --limit 3 --offset 1"), "3\n");
        // ls PATTERN and -f: both
        let p = Plan::build(&opts("init -f 'size > 10'"), Some(1000), Some("name")).unwrap();
        let f = p.post.unwrap().filter.unwrap();
        for (row, keep) in [
            (json!({"name": "_init", "size": 27}), true),
            (json!({"name": "_init", "size": 5}), false),
            (json!({"name": "main", "size": 50}), false),
        ] {
            assert_eq!(f.keeps(&row).unwrap(), keep, "{row}");
        }
        // `*` in a name: any text, in any case, anywhere in it
        let p = Plan::build(&opts("'agx*queue'"), Some(1000), Some("name")).unwrap();
        let f = p.post.unwrap().filter.unwrap();
        for (name, keep) in [
            ("AGXCommandQueue::submit", true),
            ("IOAGXQueue", true),
            ("AGXQueue", true),
            ("QueueAGX", false),
        ] {
            assert_eq!(f.keeps(&json!({"name": name})).unwrap(), keep, "{name}");
        }
        // a count from the package's total: the page applied to it
        let post = Plan::build(
            &opts("--count --offset 10 --limit 5"),
            Some(1000),
            Some("name"),
        )
        .unwrap()
        .post
        .unwrap();
        let counts = [1137, 12, 3].map(|t| post.count_from_total(t));
        assert_eq!(counts, ["5\n", "2\n", "0\n"]);
    }

    #[test]
    fn local_rows_cap_only_when_asked() {
        let rows: Vec<Json> = (0..150).map(|i| json!({"n": i})).collect();
        let lines = |cap| {
            let p = Plan::local(&QueryArgs::default(), cap).unwrap();
            let hint = p.hint;
            let out = p.process(rows.clone(), Format::Jsonl, true).unwrap();
            (out.lines().count(), hint)
        };
        assert_eq!(lines(Some(100)), (100, true));
        assert_eq!(lines(None), (150, false));
    }

    #[test]
    fn fields_naming_nothing_is_an_error() {
        let rows = [
            json!({"name": "a", "size": 1}),
            json!({"name": "b", "tags": []}),
        ];
        let check = |f: &[&str]| {
            let f: Vec<String> = f.iter().map(ToString::to_string).collect();
            check_fields(&rows, &f).map_err(|e| e.to_string())
        };
        assert!(check(&["name", "nosuch"]).is_ok() && check(&["tags"]).is_ok());
        assert!(check_fields(&[], &["nosuch".into()]).is_ok());
        let e = check(&["nosuch"]).unwrap_err();
        assert!(e.contains("fields here: name, size, tags"), "{e}");
        let e = check(&["count"]).unwrap_err();
        assert!(e.ends_with("; --count prints the row count"), "{e}");
    }

    #[test]
    fn sort_is_total_over_mixed_and_missing_fields() {
        let rows = [
            json!({"v": "zeta"}),
            json!({"v": 3}),
            json!({}),
            json!({"v": "0x10"}),
            json!({"v": true}),
            json!({"v": "0x9"}),
            json!({"v": null}),
            json!({"v": 1.5}),
        ];
        let order = |keys: &str| {
            let r = Order::parse(keys).sort(rows.to_vec());
            Json::from(r.iter().map(|x| x["v"].clone()).collect::<Vec<_>>()).to_string()
        };
        assert_eq!(order("v"), r#"[1.5,3,"0x9","0x10","zeta",true,null,null]"#);
        // descending reverses within a kind; missing stays last
        assert_eq!(order("-v"), r#"[3,1.5,"0x10","0x9","zeta",true,null,null]"#);
        // ties keep the order they came in; a second key breaks them
        let ties: Vec<Json> = [(1, "b"), (0, "x"), (1, "a"), (0, "x")]
            .iter()
            .enumerate()
            .map(|(i, (k, s))| json!({"k": k, "s": s, "i": i}))
            .collect();
        let ids = |keys: &str| -> Vec<u64> {
            (Order::parse(keys).sort(ties.clone()))
                .iter()
                .map(|r| r["i"].as_u64().unwrap())
                .collect()
        };
        assert_eq!(ids("k"), [1, 3, 0, 2]);
        assert_eq!(ids("-k,s"), [2, 0, 1, 3]);
    }

    #[test]
    fn a_sort_between_kinds_and_within_them() {
        let order = |keys: &str, values: Json| {
            let rows = values.as_array().unwrap().iter().map(|v| json!({"v": v}));
            let sorted = Order::parse(keys).sort(rows.collect());
            Json::from(sorted.iter().map(|r| r["v"].clone()).collect::<Vec<_>>()).to_string()
        };
        let mixed = json!([null, [2], "b", "00401000", 7, false, "0x9", "B", -1, {"a": 1}, "deadbeef", 7.5]);
        assert_eq!(
            order("v", mixed.clone()),
            r#"[-1,7,7.5,"0x9","00401000","B","b","deadbeef",[2],false,{"a":1},null]"#
        );
        assert_eq!(
            order("-v", mixed),
            r#"[7.5,7,-1,"00401000","0x9","deadbeef","b","B",{"a":1},false,[2],null]"#
        );
        // as doubles these are equal
        let big = json!([
            9_007_199_254_740_993_u64,
            9_007_199_254_740_992_u64,
            u64::MAX,
            i64::MIN
        ]);
        assert_eq!(
            order(" v ,", big),
            "[-9223372036854775808,9007199254740992,9007199254740993,18446744073709551615]"
        );
    }

    #[test]
    fn a_page_of_a_count() {
        for (line, total, want) in [
            ("--count", 7, "7\n"),
            ("--count --limit 0", 7, "7\n"),
            ("--count --limit 0 --offset 2", 7, "5\n"),
            ("--count --limit 5 --offset 2", 7, "5\n"),
            ("--count --limit 5 --offset 9", 7, "0\n"),
        ] {
            let post = || {
                Plan::build(&opts(line), Some(3), None)
                    .unwrap()
                    .post
                    .unwrap()
            };
            assert_eq!(post().count_from_total(total), want, "{line}");
            let rows = (0..total).map(|i| json!({"i": i})).collect();
            assert_eq!(
                post().process(rows, Format::Table, true).unwrap(),
                want,
                "{line}"
            );
        }
    }

    #[test]
    fn columns_kept_and_dropped() {
        let row = || json!({"a": 1, "b": 2, "c": 3});
        for (fields, want) in [
            ("c, a,,nosuch", r#"{"c":3,"a":1}"#),
            ("-a, c", r#"{"b":2}"#),
            ("-a,-c", r#"{"b":2}"#),
            ("-nosuch", r#"{"a":1,"b":2,"c":3}"#),
        ] {
            assert_eq!(
                project_object(row(), fields).unwrap().to_string(),
                want,
                "{fields}"
            );
        }
        assert_eq!(project_object(json!([1]), "a").unwrap(), json!([1]));
        for fields in ["nosuch", "", " , ", "-"] {
            assert!(
                matches!(project_object(row(), fields), Err(Error::Usage(_))),
                "{fields:?}"
            );
        }
    }

    #[test]
    fn rows_left_of_a_part() {
        let rows = || vec![json!({"n": 1}), json!("text"), json!({"n": "x"})];
        let kept = |line: &str, part| {
            let post = Plan::build(&opts(line), None, None).unwrap().post.unwrap();
            post.kept(rows(), true, part)
                .map(|r| Json::from(r).to_string())
        };
        // the rows elsewhere may have the field
        assert_eq!(kept("--fields m", true).unwrap(), r#"[{},"text",{}]"#);
        assert!(kept("--fields m", false).is_err());
        assert_eq!(kept("--offset 1 --limit 1", false).unwrap(), r#"["text"]"#);
        assert_eq!(kept("--offset 9 --limit 1", false).unwrap(), "[]");
        // an error in any row is the answer, whatever the limit
        assert!(kept("-f 'n = 1' --limit 1", false).is_ok());
        assert!(kept("-f 'n != x' --limit 1", false).is_err());
    }
}

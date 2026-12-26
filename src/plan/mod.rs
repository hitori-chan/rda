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

mod fields;
mod order;

use rda_common::filter::Filter;
use serde_json::Value as Json;

use crate::error::Result;
use crate::render::Format;

use fields::{absent_fields, check_fields};

pub use fields::project_object;
pub use order::{Columns, Order};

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
            crate::say::note(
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
                crate::say::note_after(&format!("{limit} of {all} rows: --limit 0 for all"));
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
mod tests;

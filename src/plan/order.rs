//! `--sort`: rows by their fields, and which columns that takes.

use std::cmp::Ordering;

use rda_common::filter::{Number, address_value, member};
use serde_json::Value as Json;

use crate::error::{Error, Result};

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
    pub(super) fn apply(&self, row: &mut Json) {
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
pub struct Order(pub(super) Vec<SortKey>);

#[derive(Debug)]
pub(super) struct SortKey {
    pub(super) field: String,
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
    pub(super) fn sort(&self, mut rows: Vec<Json>) -> Vec<Json> {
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

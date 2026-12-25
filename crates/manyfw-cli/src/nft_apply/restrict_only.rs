//! The foreign objects of an `nft -j list ruleset` listing that can only make
//! the host drop or reject more (owner decision, 2026-12-25, ADR-0007).
//!
//! Every object removed here either drops a packet or leaves its evaluation
//! going exactly as it would without the object. So two listings that are the
//! same without them differ only in which packets are also dropped. Whatever
//! is not read exactly as such an object stays.

use super::TABLE;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The deepest chain of jumps the kernel runs.
const JUMP_DEPTH: usize = 16;

/// Removes them, from foreign `ip`, `ip6` and `inet` tables that are not
/// dormant and hold no base chain but `filter` ones:
///
/// - a rule of read-only matches and anonymous counters that ends in `drop`,
///   `reject`, or a `jump` to a chain removed here;
/// - a regular chain, or a `filter` base chain with policy `accept`, whose
///   every rule is such a rule or a bare `return`, and that nothing else
///   refers to: those rules and the chain;
/// - the declaration of a plain set that no remaining object names;
/// - a table left with nothing.
///
/// A chain that a `goto`, a verdict map or any other statement refers to stays
/// whole.
pub(super) fn strip_restrict_only(listing: &mut Value) {
    let Some(entries) = listing.get_mut("nftables").and_then(Value::as_array_mut) else {
        return;
    };
    let mut tables = BTreeMap::<(String, String), Vec<usize>>::new();
    for (index, entry) in entries.iter().enumerate() {
        if let Some(table) = table_of(entry) {
            tables.entry(table).or_default().push(index);
        }
    }
    let mut removed = BTreeSet::new();
    for ((family, name), indices) in &tables {
        if !matches!(family.as_str(), "ip" | "ip6" | "inet") || (family == "inet" && name == TABLE)
        {
            continue;
        }
        let objects = indices
            .iter()
            .map(|index| (*index, &entries[*index]))
            .collect::<Vec<_>>();
        removed.extend(Table::read(&objects).map_or_else(Vec::new, |table| table.removable()));
    }
    let mut index = 0;
    entries.retain(|_| {
        index += 1;
        !removed.contains(&(index - 1))
    });
}

/// The kind and body of a listing entry.
fn object(entry: &Value) -> Option<(&str, &Map<String, Value>)> {
    let fields = entry.as_object().filter(|fields| fields.len() == 1)?;
    let (kind, body) = fields.iter().next()?;
    Some((kind, body.as_object()?))
}

/// The family and table an entry belongs to.
fn table_of(entry: &Value) -> Option<(String, String)> {
    let (kind, body) = object(entry)?;
    let name = if kind == "table" { "name" } else { "table" };
    Some((
        body.get("family")?.as_str()?.to_owned(),
        body.get(name)?.as_str()?.to_owned(),
    ))
}

fn only_keys(body: &Map<String, Value>, keys: &[&str]) -> bool {
    body.keys().all(|key| keys.contains(&key.as_str()))
}

/// How a rule that can be one of the removed ones ends.
enum Verdict<'a> {
    /// `drop` or `reject`.
    Drop,
    /// `return` with nothing but counters before it.
    BareReturn,
    Jump(&'a str),
}

/// The verdict of a rule made of read-only matches, anonymous counters and
/// one final verdict; `None` for every other rule.
fn verdict(rule: &Map<String, Value>) -> Option<Verdict<'_>> {
    if !only_keys(
        rule,
        &["family", "table", "chain", "handle", "expr", "comment"],
    ) {
        return None;
    }
    let (last, before) = rule.get("expr")?.as_array()?.split_last()?;
    let mut matches = false;
    for item in before {
        let (key, value) = single(item)?;
        match key {
            "counter" if anonymous_counter(value) => {}
            "match" if read_only_match(value) => matches = true,
            // `iptables-nft` lists an extension by name only. A match can
            // only narrow what the final verdict applies to, and the
            // admission reads its options from the `iptables-save` dumps.
            // `multiport` reads ports and keeps no state.
            "xt" if is_xt(value, "match", "multiport") => matches = true,
            _ => return None,
        }
    }
    let (key, value) = single(last)?;
    match key {
        "drop" if value.is_null() => Some(Verdict::Drop),
        "reject"
            if value.is_null()
                || value
                    .as_object()
                    .is_some_and(|reject| only_keys(reject, &["type", "expr"])) =>
        {
            Some(Verdict::Drop)
        }
        "xt" if is_xt(value, "target", "REJECT") => Some(Verdict::Drop),
        "return" if value.is_null() && !matches => Some(Verdict::BareReturn),
        "jump" => Some(Verdict::Jump(target(value)?)),
        _ => None,
    }
}

fn single(value: &Value) -> Option<(&str, &Value)> {
    let fields = value.as_object().filter(|fields| fields.len() == 1)?;
    fields
        .iter()
        .next()
        .map(|(key, value)| (key.as_str(), value))
}

fn target(value: &Value) -> Option<&str> {
    let jump = value.as_object().filter(|jump| jump.len() == 1)?;
    jump.get("target")?.as_str()
}

fn is_xt(value: &Value, kind: &str, name: &str) -> bool {
    value.as_object().is_some_and(|xt| {
        let is = |key, expected| xt.get(key).and_then(Value::as_str) == Some(expected);
        xt.len() == 2 && is("type", kind) && is("name", name)
    })
}

fn anonymous_counter(value: &Value) -> bool {
    value.is_null()
        || value
            .as_object()
            .is_some_and(|counter| only_keys(counter, &["packets", "bytes"]))
}

/// A match of packet, meta or conntrack fields against literal values or a
/// named set.
fn read_only_match(value: &Value) -> bool {
    value.as_object().is_some_and(|matching| {
        only_keys(matching, &["op", "left", "right"])
            && matching.get("left").is_some_and(read_field)
            && matching.get("right").is_some_and(literal)
    })
}

fn read_field(value: &Value) -> bool {
    match single(value) {
        Some(("payload" | "meta" | "ct", field)) => field.is_object(),
        // A bit mask over such a field, as for TCP flags.
        Some(("&", operands)) => operands.as_array().is_some_and(|operands| {
            matches!(operands.as_slice(), [field, mask] if read_field(field) && literal(mask))
        }),
        _ => false,
    }
}

fn literal(value: &Value) -> bool {
    match value {
        Value::String(_) | Value::Number(_) | Value::Bool(_) => true,
        Value::Array(values) => values.iter().all(literal),
        Value::Object(_) => match single(value) {
            Some(("set" | "range", inner)) => literal(inner),
            Some(("prefix", prefix)) => prefix.as_object().is_some_and(|prefix| {
                only_keys(prefix, &["addr", "len"]) && prefix.values().all(literal)
            }),
            _ => false,
        },
        Value::Null => false,
    }
}

/// Every chain any `jump` or `goto` anywhere inside `value` names.
fn referred<'a>(value: &'a Value, found: &mut Vec<&'a str>) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                if key == "jump" || key == "goto" {
                    found.extend(value.get("target").and_then(Value::as_str));
                }
                referred(value, found);
            }
        }
        Value::Array(values) => values.iter().for_each(|value| referred(value, found)),
        _ => {}
    }
}

/// Every set name anywhere inside `value` refers to, as `@name`.
fn named_sets<'a>(value: &'a Value, found: &mut BTreeSet<&'a str>) {
    match value {
        Value::String(text) => found.extend(text.strip_prefix('@')),
        Value::Array(values) => values.iter().for_each(|value| named_sets(value, found)),
        Value::Object(fields) => fields.values().for_each(|value| named_sets(value, found)),
        _ => {}
    }
}

/// A listing position and the body of the object there.
type Listed<'a> = (usize, &'a Map<String, Value>);

/// One foreign table whose objects may be removed.
struct Table<'a> {
    objects: &'a [(usize, &'a Value)],
    table: usize,
    chains: BTreeMap<&'a str, Listed<'a>>,
    rules: BTreeMap<&'a str, Vec<Listed<'a>>>,
    /// Chains referred to other than by the final `jump` of a plain rule.
    kept_chains: BTreeSet<&'a str>,
}

impl<'a> Table<'a> {
    /// `None` when nothing of the table may be removed: it is dormant or
    /// carries another key, holds a base chain of another type, or is not
    /// listed as expected.
    fn read(objects: &'a [(usize, &'a Value)]) -> Option<Self> {
        let mut table = None;
        let mut chains = BTreeMap::new();
        let mut rules = BTreeMap::<&str, Vec<_>>::new();
        let mut kept_chains = BTreeSet::new();
        for (index, entry) in objects {
            let (kind, body) = object(entry)?;
            match kind {
                "table" => {
                    if !only_keys(body, &["family", "name", "handle", "comment"])
                        || table.replace(*index).is_some()
                    {
                        return None;
                    }
                }
                "chain" => {
                    let base = ["type", "hook", "prio", "policy"]
                        .iter()
                        .any(|key| body.contains_key(*key));
                    if base && body.get("type").and_then(Value::as_str) != Some("filter") {
                        return None;
                    }
                    if chains
                        .insert(body.get("name")?.as_str()?, (*index, body))
                        .is_some()
                    {
                        return None;
                    }
                }
                "rule" => {
                    let chain = body.get("chain")?.as_str()?;
                    rules.entry(chain).or_default().push((*index, body));
                }
                _ => {}
            }
            let plain_jump = kind == "rule" && matches!(verdict(body), Some(Verdict::Jump(_)));
            if !plain_jump {
                let mut found = Vec::new();
                referred(entry, &mut found);
                kept_chains.extend(found);
            }
        }
        Some(Self {
            objects,
            table: table?,
            chains,
            rules,
            kept_chains,
        })
    }

    /// Whether `chain` can only drop or return, whatever reaches it. A cycle
    /// or a chain nested deeper than the kernel runs is not.
    fn restrictive<'b>(
        &'b self,
        chain: &'b str,
        seen: &mut BTreeMap<&'b str, bool>,
        depth: usize,
    ) -> bool {
        if depth > JUMP_DEPTH
            || !self.chains.contains_key(chain)
            || self.kept_chains.contains(chain)
        {
            return false;
        }
        if let Some(known) = seen.get(chain) {
            return *known;
        }
        // Not restrictive while it is being judged: a cycle stays.
        seen.insert(chain, false);
        let answer = self
            .rules
            .get(chain)
            .into_iter()
            .flatten()
            .all(|(_, rule)| match verdict(rule) {
                Some(Verdict::Drop | Verdict::BareReturn) => true,
                Some(Verdict::Jump(target)) => self.restrictive(target, seen, depth + 1),
                None => false,
            });
        seen.insert(chain, answer);
        answer
    }

    /// The listing positions to remove.
    fn removable(&self) -> Vec<usize> {
        let mut seen = BTreeMap::new();
        let mut removed = BTreeSet::new();
        for (chain, rules) in &self.rules {
            if !self.chains.contains_key(chain) || self.kept_chains.contains(chain) {
                continue;
            }
            let restrictive = self.restrictive(chain, &mut seen, 0);
            for (index, rule) in rules {
                let goes = match verdict(rule) {
                    Some(Verdict::Drop) => true,
                    // It skips the rules after it: only where all of them
                    // could only drop.
                    Some(Verdict::BareReturn) => restrictive,
                    Some(Verdict::Jump(target)) => self.restrictive(target, &mut seen, 1),
                    None => false,
                };
                if goes {
                    removed.insert(*index);
                }
            }
        }
        for (chain, (index, body)) in &self.chains {
            let regular = only_keys(body, &["family", "table", "name", "handle", "comment"]);
            let accepting = only_keys(
                body,
                &[
                    "family", "table", "name", "handle", "comment", "type", "hook", "prio",
                    "policy",
                ],
            ) && body.get("policy").and_then(Value::as_str) == Some("accept")
                && matches!(
                    body.get("hook").and_then(Value::as_str),
                    Some("input" | "forward" | "output" | "prerouting" | "postrouting")
                );
            if (regular || accepting) && self.restrictive(chain, &mut seen, 0) {
                removed.insert(*index);
            }
        }
        // The sets an object that stays names.
        let mut named = BTreeSet::new();
        for (index, entry) in self.objects {
            if !removed.contains(index) {
                named_sets(entry, &mut named);
            }
        }
        for (index, entry) in self.objects {
            let Some(("set", set)) = object(entry) else {
                continue;
            };
            let name = set.get("name").and_then(Value::as_str);
            if plain_set(set) && name.is_some_and(|name| !named.contains(name)) {
                removed.insert(*index);
            }
        }
        if self
            .objects
            .iter()
            .all(|(index, _)| *index == self.table || removed.contains(index))
        {
            removed.insert(self.table);
        }
        removed.into_iter().collect()
    }
}

/// A set whose declaration says nothing but what it holds.
fn plain_set(set: &Map<String, Value>) -> bool {
    let flag = |flag: &Value| matches!(flag.as_str(), Some("constant" | "interval" | "timeout"));
    only_keys(
        set,
        &[
            "family",
            "table",
            "name",
            "handle",
            "type",
            "flags",
            "elem",
            "count",
            "timeout",
            "gc-interval",
            "size",
            "policy",
            "comment",
            "auto-merge",
        ],
    ) && match set.get("flags") {
        None => true,
        Some(Value::Array(flags)) => flags.iter().all(flag),
        Some(one) => flag(one),
    }
}

#[cfg(test)]
mod tests;

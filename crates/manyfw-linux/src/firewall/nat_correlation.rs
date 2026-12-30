//! Correlation of an iptables-nft frontend's nat dump with the nftables
//! listing of the same capture.
//!
//! The frontend dump and the listing show the same kernel tables twice. The
//! NAT verifier reads Docker's rules from the dump and locates them in the
//! listing, so the two must describe the same rules in the same order. This
//! compares, chain by chain and rule by rule, every predicate the listing
//! shows (addresses, interfaces, protocols, ports, address-type guards,
//! connection state, comments, extension matches by name, and targets) with
//! the dump line at the same position. Evidence that contradicts itself, or
//! that one side shows in a form the other cannot be read against, is
//! inconsistent.
//!
//! Forms the two views legitimately differ in, from real iptables-nft hosts
//! (iptables 1.8.10, nft 1.0.9):
//!
//! - `iptables-save` declares every built-in chain of the table (`INPUT`,
//!   `POSTROUTING`, ...) even when iptables-nft never created it, so an
//!   empty, accepting built-in chain may be absent from the listing;
//! - a host address prints as `/32` or `/128` in the dump and bare in the
//!   listing;
//! - `-p tcp -m tcp --dport N` lists only as `tcp dport N` (the protocol is
//!   the port match's dependency);
//! - an extension the listing cannot translate (`addrtype`) lists as an
//!   opaque `xt` match or target by name; where nft translates it natively
//!   (`fib daddr type local`, `dnat`, `masquerade`, `ct state`, `meta mark`)
//!   either form is accepted;
//! - `iface+` in the dump is `iface*` in the listing; counters differ.
//!
//! `-m mark [!] --mark V[/M]` lists natively as `meta mark & M == V` (`!=`
//! when negated), and without the `&` when the mask is every bit (no `/M`,
//! or `0xffffffff`): value, mask and negation must be equal. Seen in
//! Tailscale's `ts-postrouting` (iptables 1.8.11, nft 1.1.6). `connmark`
//! has no native form here and stays opaque.

use std::collections::BTreeMap;

use serde_json::Value;

/// The nat table's built-in chains and their hooks.
const BUILTIN_CHAINS: [(&str, &str); 4] = [
    ("PREROUTING", "prerouting"),
    ("INPUT", "input"),
    ("OUTPUT", "output"),
    ("POSTROUTING", "postrouting"),
];

/// Options that start a new predicate (not an extension's option).
const CORE_FLAGS: [&str; 16] = [
    "-s",
    "--source",
    "-d",
    "--destination",
    "-i",
    "--in-interface",
    "-o",
    "--out-interface",
    "-p",
    "--protocol",
    "-m",
    "--match",
    "-j",
    "--jump",
    "-g",
    "--goto",
];

/// The `*nat` section of an `iptables-save -c` dump (header to `COMMIT`),
/// without comments and without the rules' leading `[packets:bytes]`: the
/// one nat dump every consumer of a capture reads. Empty when the dump has
/// no nat table.
pub(super) fn nat_section(dump: &str) -> String {
    let mut section = String::new();
    let mut inside = false;
    for line in dump.lines().map(str::trim) {
        if let Some(table) = line.strip_prefix('*') {
            inside = table == "nat";
            if inside {
                section.push_str("*nat\n");
            }
            continue;
        }
        if !inside || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "COMMIT" {
            section.push_str("COMMIT\n");
            inside = false;
            continue;
        }
        // Rule counters lead (`[packets:bytes] -A ...`); a chain's policy
        // counters trail (`:PREROUTING ACCEPT [packets:bytes]`).
        let line = super::strip_save_counters(line);
        let line = match line.strip_prefix(':') {
            Some(_) => line
                .rsplit_once(' ')
                .filter(|(_, counters)| {
                    counters
                        .strip_prefix('[')
                        .and_then(|rest| rest.strip_suffix(']'))
                        .and_then(|rest| rest.split_once(':'))
                        .is_some_and(|(packets, bytes)| {
                            packets.bytes().all(|byte| byte.is_ascii_digit())
                                && bytes.bytes().all(|byte| byte.is_ascii_digit())
                        })
                })
                .map_or(line, |(declaration, _)| declaration),
            None => line,
        };
        section.push_str(line);
        section.push('\n');
    }
    section
}

/// Whether the nat section `nat` (see [`nat_section`]) describes the same
/// chains, rules, order, and predicates as the listing's `nft_family` nat
/// table. The error names the first disagreement.
pub(super) fn correlate_nat(nat: &str, listing: &Value, nft_family: &str) -> Result<(), String> {
    // A whole dump is read for its nat section only (a section is its own
    // nat section; headerless text is taken as nat rules).
    let section;
    let nat = if nat.lines().any(|line| line.trim_start().starts_with('*')) {
        section = nat_section(nat);
        section.as_str()
    } else {
        nat
    };
    let mut declared = BTreeMap::<String, String>::new();
    let mut dumped = BTreeMap::<String, Vec<&str>>::new();
    for line in nat.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix(':') {
            let mut parts = rest.split_whitespace();
            let (Some(name), Some(policy)) = (parts.next(), parts.next()) else {
                return Err(format!("unreadable chain declaration `{line}`"));
            };
            if declared
                .insert(name.to_owned(), policy.to_owned())
                .is_some()
            {
                return Err(format!("nat chain {name} is declared twice"));
            }
        } else if let Some(rest) = line.strip_prefix("-A ") {
            let chain = rest.split_whitespace().next().unwrap_or_default();
            if !declared.contains_key(chain) {
                return Err(format!("a rule of the undeclared nat chain {chain}"));
            }
            dumped.entry(chain.to_owned()).or_default().push(line);
        } else if !(line.is_empty() || line == "*nat" || line == "COMMIT") {
            return Err(format!("unreadable nat dump line `{line}`"));
        }
    }

    let entries = listing
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| "the nftables listing is unreadable".to_owned())?;
    let text =
        |object: &Value, name: &str| object.get(name).and_then(Value::as_str).map(str::to_owned);
    let in_nat = |object: &Value| {
        text(object, "family").as_deref() == Some(nft_family)
            && text(object, "table").as_deref() == Some("nat")
    };
    let mut listed_chains = BTreeMap::<String, &Value>::new();
    let mut listed_rules = BTreeMap::<String, Vec<&Value>>::new();
    for entry in entries {
        if let Some(chain) = entry.get("chain").filter(|chain| in_nat(chain)) {
            let name = text(chain, "name").ok_or("a nat chain without a name")?;
            listed_chains.insert(name, chain);
        } else if let Some(rule) = entry.get("rule").filter(|rule| in_nat(rule)) {
            let chain = text(rule, "chain").ok_or("a nat rule without a chain")?;
            listed_rules.entry(chain).or_default().push(rule);
        }
    }
    if let Some(chain) = listed_rules
        .keys()
        .find(|chain| !listed_chains.contains_key(*chain))
    {
        return Err(format!(
            "the listing has rules of the unlisted nat chain {chain}"
        ));
    }

    for (name, chain) in &listed_chains {
        let Some(policy) = declared.get(name) else {
            return Err(format!(
                "the listing's nat chain {name} is not in the frontend dump"
            ));
        };
        let builtin = BUILTIN_CHAINS
            .iter()
            .find(|(builtin, _)| builtin == name)
            .map(|(_, hook)| *hook);
        match (builtin, chain.get("hook").and_then(Value::as_str)) {
            (Some(hook), Some(listed)) if listed == hook => {
                let listed_policy = chain
                    .get("policy")
                    .and_then(Value::as_str)
                    .unwrap_or("accept");
                if !policy.eq_ignore_ascii_case(listed_policy) {
                    return Err(format!(
                        "nat chain {name} has policy {policy} in the frontend dump and {listed_policy} in the listing"
                    ));
                }
            }
            (None, None) if policy == "-" => {}
            _ => {
                return Err(format!(
                    "nat chain {name} is not the same kind of chain in the frontend dump and the listing"
                ));
            }
        }
    }
    for (name, policy) in &declared {
        if listed_chains.contains_key(name) {
            continue;
        }
        // iptables-save prints every built-in chain of the table, also one
        // iptables-nft never created: only such an empty, accepting chain
        // may be absent from the listing.
        let builtin = BUILTIN_CHAINS.iter().any(|(builtin, _)| builtin == name);
        if !(builtin && policy == "ACCEPT" && !dumped.contains_key(name)) {
            return Err(format!(
                "the frontend dump's nat chain {name} is not in the listing"
            ));
        }
    }

    for name in listed_chains.keys() {
        let dump_rules = dumped.get(name).map(Vec::as_slice).unwrap_or_default();
        let nft_rules = listed_rules
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if dump_rules.len() != nft_rules.len() {
            return Err(format!(
                "nat chain {name} has {} rules in the frontend dump and {} in the listing",
                dump_rules.len(),
                nft_rules.len()
            ));
        }
        for (position, (line, rule)) in dump_rules.iter().zip(nft_rules).enumerate() {
            correlate_rule(line, rule, &declared)
                .map_err(|detail| format!("nat chain {name} rule {}: {detail}", position + 1))?;
        }
    }
    Ok(())
}

/// One dump line against the listed rule at the same position: every
/// predicate of the line has a counterpart in the rule, and the rule has no
/// predicate left over.
fn correlate_rule(
    line: &str,
    rule: &Value,
    declared: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut predicates = dump_predicates(line, declared)?;
    let mut features = nft_features(rule);
    drop_implied_protocols(&mut features, |feature| feature);
    drop_implied_protocols(&mut predicates, |alternatives| &alternatives[0]);
    let mut used = vec![false; features.len()];
    for alternatives in &predicates {
        let Some(index) = features.iter().enumerate().position(|(index, feature)| {
            !used[index]
                && alternatives
                    .iter()
                    .any(|alternative| alternative == feature)
        }) else {
            return Err(format!(
                "the frontend dump's `{}` is not in the listed rule ({})",
                alternatives[0],
                features.join(", ")
            ));
        };
        used[index] = true;
    }
    if let Some((feature, _)) = features.iter().zip(&used).find(|(_, used)| !**used) {
        return Err(format!(
            "the listed rule's `{feature}` is not in the frontend dump line `{line}`"
        ));
    }
    Ok(())
}

/// Removes `proto:==:<p>` when a port predicate of `<p>` is present: the
/// listing shows the protocol only as the port match's dependency.
fn drop_implied_protocols<T>(items: &mut Vec<T>, key: impl Fn(&T) -> &String) {
    let ported = items
        .iter()
        .filter_map(|item| key(item).strip_prefix("port:"))
        .filter_map(|rest| rest.split(':').next())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    items.retain(|item| {
        key(item)
            .strip_prefix("proto:==:")
            .is_none_or(|protocol| !ported.iter().any(|ported| ported == protocol))
    });
}

/// Each predicate of a dump line, as the alternatives the listing may show
/// it as (the first is the canonical form).
fn dump_predicates(
    line: &str,
    declared: &BTreeMap<String, String>,
) -> Result<Vec<Vec<String>>, String> {
    let tokens = tokenize(line).ok_or_else(|| format!("unreadable quoting in `{line}`"))?;
    if tokens.len() < 2 || tokens[0] != "-A" {
        return Err(format!("unreadable rule `{line}`"));
    }
    let is_core = |token: &str| CORE_FLAGS.contains(&token);
    let mut predicates = Vec::new();
    let mut index = 2;
    while index < tokens.len() {
        let mut negated = false;
        if tokens[index] == "!" {
            negated = true;
            index += 1;
        }
        let op = if negated { "!=" } else { "==" };
        let Some(flag) = tokens.get(index).map(String::as_str) else {
            return Err(format!("a dangling negation in `{line}`"));
        };
        let value = tokens.get(index + 1).map(String::as_str);
        match flag {
            "-s" | "--source" | "-d" | "--destination" => {
                let field = if flag.starts_with("-s") || flag == "--source" {
                    "saddr"
                } else {
                    "daddr"
                };
                let network = value
                    .and_then(parse_network)
                    .ok_or_else(|| format!("unreadable address in `{line}`"))?;
                predicates.push(vec![format!("addr:{field}:{op}:{network}")]);
                index += 2;
            }
            "-i" | "--in-interface" | "-o" | "--out-interface" => {
                let key = if flag.starts_with("-i") || flag == "--in-interface" {
                    "iifname"
                } else {
                    "oifname"
                };
                let name = value.ok_or_else(|| format!("no interface in `{line}`"))?;
                let name = name
                    .strip_suffix('+')
                    .map_or_else(|| name.to_owned(), |prefix| format!("{prefix}*"));
                predicates.push(vec![format!("if:{key}:{op}:{name}")]);
                index += 2;
            }
            "-p" | "--protocol" => {
                let protocol = value.ok_or_else(|| format!("no protocol in `{line}`"))?;
                predicates.push(vec![format!("proto:{op}:{}", protocol_name(protocol))]);
                index += 2;
            }
            "-m" | "--match" => {
                if negated {
                    return Err(format!("a negated extension in `{line}`"));
                }
                let module = value.ok_or_else(|| format!("no extension in `{line}`"))?;
                index += 2;
                let mut options = Vec::<(bool, String, Vec<String>)>::new();
                while index < tokens.len() {
                    let token = tokens[index].as_str();
                    let option_negated = token == "!";
                    let option = if option_negated {
                        tokens.get(index + 1).map(String::as_str)
                    } else {
                        Some(token)
                    };
                    let Some(option) =
                        option.filter(|option| option.starts_with("--") && !is_core(option))
                    else {
                        break;
                    };
                    index += 1 + usize::from(option_negated);
                    let mut values = Vec::new();
                    while let Some(value) = tokens.get(index) {
                        if value.starts_with('-') || value == "!" {
                            break;
                        }
                        values.push(value.clone());
                        index += 1;
                    }
                    options.push((option_negated, option.to_owned(), values));
                }
                predicates.extend(extension_predicates(module, &options, line)?);
            }
            "-j" | "--jump" | "-g" | "--goto" => {
                if negated {
                    return Err(format!("a negated target in `{line}`"));
                }
                let target = value.ok_or_else(|| format!("no target in `{line}`"))?;
                let options = tokens[index + 2..].to_vec();
                predicates.push(target_predicate(
                    flag.starts_with("-g") || flag == "--goto",
                    target,
                    &options,
                    declared,
                    line,
                )?);
                index = tokens.len();
            }
            _ => return Err(format!("unsupported predicate `{flag}` in `{line}`")),
        }
    }
    Ok(predicates)
}

fn extension_predicates(
    module: &str,
    options: &[(bool, String, Vec<String>)],
    line: &str,
) -> Result<Vec<Vec<String>>, String> {
    let single = |values: &[String]| match values {
        [value] => Ok(value.clone()),
        _ => Err(format!("an unreadable `-m {module}` option in `{line}`")),
    };
    Ok(match module {
        "tcp" | "udp" => {
            let mut predicates = Vec::new();
            for (negated, option, values) in options {
                let field = match option.as_str() {
                    "--dport" | "--destination-port" => "dport",
                    "--sport" | "--source-port" => "sport",
                    _ => {
                        return Err(format!("unsupported `-m {module} {option}` in `{line}`"));
                    }
                };
                let op = if *negated { "!=" } else { "==" };
                let ports = single(values)?.replace(':', "-");
                predicates.push(vec![format!("port:{module}:{field}:{op}:{ports}")]);
            }
            predicates
        }
        "addrtype" => {
            let native = match options {
                [(false, option, values)]
                    if option == "--dst-type" && values.as_slice() == ["LOCAL"] =>
                {
                    Some("fib:daddr:local".to_owned())
                }
                _ => None,
            };
            vec![
                std::iter::once("xtmatch:addrtype".to_owned())
                    .chain(native)
                    .collect(),
            ]
        }
        "mark" => {
            let native = match options {
                [(negated, option, values)] if option == "--mark" => match values.as_slice() {
                    [value] => {
                        mark_match(value).map(|(value, mask)| mark_feature(*negated, value, mask))
                    }
                    _ => None,
                },
                _ => None,
            };
            vec![
                native
                    .into_iter()
                    .chain(std::iter::once("xtmatch:mark".to_owned()))
                    .collect(),
            ]
        }
        "comment" => match options {
            [(false, option, values)] if option == "--comment" => {
                vec![vec![
                    format!("comment:{}", single(values)?),
                    "xtmatch:comment".to_owned(),
                ]]
            }
            _ => return Err(format!("an unreadable comment in `{line}`")),
        },
        "conntrack" | "state" => {
            let native = match options {
                [(negated, option, values)] if option == "--ctstate" || option == "--state" => {
                    let op = if *negated { "!=" } else { "==" };
                    Some(format!("ctstate:{op}:{}", states(&single(values)?)))
                }
                _ => None,
            };
            vec![
                std::iter::once(format!("xtmatch:{module}"))
                    .chain(native)
                    .collect(),
            ]
        }
        _ => vec![vec![format!("xtmatch:{module}")]],
    })
}

/// The value and mask of a `--mark V[/M]` argument; no `/M` is every bit.
fn mark_match(argument: &str) -> Option<(u32, u32)> {
    let number = |text: &str| match text.strip_prefix("0x") {
        Some(digits) if digits.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            u32::from_str_radix(digits, 16).ok()
        }
        // A leading zero would be octal to iptables, which prints hex.
        None if text == "0"
            || (!text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit())) =>
        {
            text.parse().ok()
        }
        _ => None,
    };
    match argument.split_once('/') {
        Some((value, mask)) => Some((number(value)?, number(mask)?)),
        None => Some((number(argument)?, u32::MAX)),
    }
}

/// The canonical form of a packet-mark match, from either view.
fn mark_feature(negated: bool, value: u32, mask: u32) -> String {
    let op = if negated { "!=" } else { "==" };
    format!("mark:{op}:{value}/{mask}")
}

/// A listed `meta mark` match, bare or masked. Only `==` and `!=` of plain
/// numbers are read.
fn nft_mark_feature(op: &str, left: &Value, right: &Value) -> Option<String> {
    let negated = match op {
        "==" => false,
        "!=" => true,
        _ => return None,
    };
    let number = |value: &Value| value.as_u64().and_then(|value| u32::try_from(value).ok());
    let is_mark = |key: &Value| *key == serde_json::json!({"meta": {"key": "mark"}});
    let mask = match left.get("&") {
        Some(operands) => {
            let [key, mask] = operands.as_array()?.as_slice() else {
                return None;
            };
            if !is_mark(key) {
                return None;
            }
            number(mask)?
        }
        None if is_mark(left) => u32::MAX,
        None => return None,
    };
    Some(mark_feature(negated, number(right)?, mask))
}

fn target_predicate(
    goto: bool,
    target: &str,
    options: &[String],
    declared: &BTreeMap<String, String>,
    line: &str,
) -> Result<Vec<String>, String> {
    let user_chain = declared.get(target).is_some_and(|policy| policy == "-")
        && !BUILTIN_CHAINS.iter().any(|(builtin, _)| *builtin == target);
    if user_chain {
        return Ok(vec![format!(
            "{}:{target}",
            if goto { "goto" } else { "jump" }
        )]);
    }
    if goto {
        return Err(format!(
            "a goto to the undeclared chain {target} in `{line}`"
        ));
    }
    if !options.is_empty() && matches!(target, "ACCEPT" | "DROP" | "RETURN") {
        return Err(format!("unreadable target options in `{line}`"));
    }
    Ok(match target {
        "ACCEPT" => vec!["verdict:accept".to_owned()],
        "DROP" => vec!["verdict:drop".to_owned()],
        "RETURN" => vec!["verdict:return".to_owned()],
        "DNAT" => {
            let native = match options {
                [option, value] if option == "--to-destination" => super::parse_nat_target(value)
                    .map(|(address, port)| format!("dnat:{address}:{port}"))
                    .or_else(|| {
                        value
                            .parse::<std::net::IpAddr>()
                            .ok()
                            .map(|address| format!("dnat:{address}"))
                    }),
                _ => None,
            };
            std::iter::once("xttarget:DNAT".to_owned())
                .chain(native)
                .collect()
        }
        "MASQUERADE" if options.is_empty() => {
            vec!["xttarget:MASQUERADE".to_owned(), "masquerade".to_owned()]
        }
        _ => vec![format!("xttarget:{target}")],
    })
}

/// The listed rule's predicates, in the dump predicates' canonical forms.
/// Anything this cannot read becomes `unknown:...`, which nothing in a dump
/// matches.
fn nft_features(rule: &Value) -> Vec<String> {
    let mut features = Vec::new();
    for expression in rule
        .get("expr")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let unknown = || format!("unknown:{expression}");
        let Some((key, inner)) = expression.as_object().and_then(|object| {
            let mut fields = object.iter();
            match (fields.next(), fields.next()) {
                (Some(field), None) => Some(field),
                _ => None,
            }
        }) else {
            features.push(unknown());
            continue;
        };
        let feature = match key.as_str() {
            "counter" => continue,
            "match" => nft_match_feature(inner),
            "xt" => match (
                inner.get("type").and_then(Value::as_str),
                inner.get("name").and_then(Value::as_str),
            ) {
                (Some(kind @ ("match" | "target")), Some(name)) => Some(format!("xt{kind}:{name}")),
                _ => None,
            },
            "jump" | "goto" => inner
                .get("target")
                .and_then(Value::as_str)
                .map(|target| format!("{key}:{target}")),
            "accept" | "drop" | "return" if inner.is_null() => Some(format!("verdict:{key}")),
            "dnat" => {
                let address = inner.get("addr").and_then(Value::as_str);
                let port = inner.get("port").and_then(Value::as_u64);
                let only_known = inner.as_object().is_some_and(|object| {
                    object
                        .keys()
                        .all(|key| matches!(key.as_str(), "addr" | "port"))
                });
                match (address, port, only_known) {
                    (Some(address), Some(port), true) => {
                        let address = address
                            .parse::<std::net::IpAddr>()
                            .map_or_else(|_| address.to_owned(), |address| address.to_string());
                        Some(format!("dnat:{address}:{port}"))
                    }
                    (Some(address), None, true) => Some(format!("dnat:{address}")),
                    _ => None,
                }
            }
            "masquerade" if inner.is_null() => Some("masquerade".to_owned()),
            _ => None,
        };
        features.push(feature.unwrap_or_else(unknown));
    }
    if let Some(comment) = rule.get("comment") {
        features.push(comment.as_str().map_or_else(
            || format!("unknown:{comment}"),
            |comment| format!("comment:{comment}"),
        ));
    }
    features
}

fn nft_match_feature(matcher: &Value) -> Option<String> {
    let op = match matcher.get("op").and_then(Value::as_str)? {
        "==" | "in" => "==",
        "!=" => "!=",
        _ => return None,
    };
    let left = matcher.get("left")?;
    let right = matcher.get("right")?;
    if let Some(mark) = matcher
        .get("op")
        .and_then(Value::as_str)
        .and_then(|listed| nft_mark_feature(listed, left, right))
    {
        return Some(mark);
    }
    if let Some(payload) = left.get("payload") {
        let protocol = payload.get("protocol").and_then(Value::as_str)?;
        let field = payload.get("field").and_then(Value::as_str)?;
        return match (protocol, field) {
            ("ip" | "ip6", "saddr" | "daddr") => {
                let network = match right {
                    Value::String(address) => parse_network(address)?,
                    _ => {
                        let prefix = right.get("prefix")?;
                        parse_network(&format!(
                            "{}/{}",
                            prefix.get("addr").and_then(Value::as_str)?,
                            prefix.get("len").and_then(Value::as_u64)?
                        ))?
                    }
                };
                Some(format!("addr:{field}:{op}:{network}"))
            }
            ("tcp" | "udp", "dport" | "sport") => {
                let ports = match right {
                    Value::Number(port) => port.as_u64()?.to_string(),
                    _ => {
                        let range = right.get("range")?.as_array()?;
                        let [low, high] = range.as_slice() else {
                            return None;
                        };
                        format!("{}-{}", low.as_u64()?, high.as_u64()?)
                    }
                };
                Some(format!("port:{protocol}:{field}:{op}:{ports}"))
            }
            _ => None,
        };
    }
    if let Some(meta) = left.get("meta") {
        let key = meta.get("key").and_then(Value::as_str)?;
        let value = right.as_str()?;
        return match key {
            "iifname" | "oifname" => Some(format!("if:{key}:{op}:{value}")),
            "l4proto" => Some(format!("proto:{op}:{}", protocol_name(value))),
            _ => None,
        };
    }
    if let Some(fib) = left.get("fib") {
        let daddr_only = fib
            .get("flags")
            .and_then(Value::as_array)
            .is_some_and(|flags| flags.len() == 1 && flags[0].as_str() == Some("daddr"));
        return (fib.get("result").and_then(Value::as_str) == Some("type")
            && daddr_only
            && right.as_str() == Some("local")
            && op == "==")
            .then(|| "fib:daddr:local".to_owned());
    }
    if left.pointer("/ct/key").and_then(Value::as_str) == Some("state") {
        let listed = match right {
            Value::String(state) => vec![state.clone()],
            Value::Array(states) => states
                .iter()
                .map(|state| state.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()?,
            _ => right
                .get("set")?
                .as_array()?
                .iter()
                .map(|state| state.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()?,
        };
        return Some(format!("ctstate:{op}:{}", states(&listed.join(","))));
    }
    None
}

/// Connection states, lowercase and sorted.
fn states(list: &str) -> String {
    let mut states = list
        .split(',')
        .map(|state| state.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    states.sort();
    states.join(",")
}

fn protocol_name(protocol: &str) -> String {
    match protocol.to_ascii_lowercase().as_str() {
        "6" => "tcp".to_owned(),
        "17" => "udp".to_owned(),
        "1" => "icmp".to_owned(),
        "58" | "icmpv6" | "ipv6-icmp" => "icmpv6".to_owned(),
        other => other.to_owned(),
    }
}

/// An address or network, as its network (`10.0.0.1` is `10.0.0.1/32`).
fn parse_network(value: &str) -> Option<ipnet::IpNet> {
    value
        .parse::<ipnet::IpNet>()
        .ok()
        .or_else(|| {
            value
                .parse::<std::net::IpAddr>()
                .ok()
                .map(ipnet::IpNet::from)
        })
        .map(|network| network.trunc())
}

/// `iptables-save` tokens: whitespace-separated, a double-quoted token may
/// hold spaces and `\"`/`\\` escapes. `None` for an unterminated quote.
fn tokenize(line: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut characters = line.chars().peekable();
    loop {
        while characters
            .peek()
            .is_some_and(|character| character.is_whitespace())
        {
            characters.next();
        }
        let Some(&first) = characters.peek() else {
            return Some(tokens);
        };
        let mut token = String::new();
        if first == '"' {
            characters.next();
            loop {
                match characters.next()? {
                    '\\' => token.push(characters.next()?),
                    '"' => break,
                    character => token.push(character),
                }
            }
        } else {
            while let Some(&character) = characters.peek() {
                if character.is_whitespace() {
                    break;
                }
                token.push(character);
                characters.next();
            }
        }
        tokens.push(token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! captured {
        ($name:literal) => {
            include_str!(concat!(
                "../../../manyfw-cli/src/nft_apply/fixtures/conflicts/captured/",
                $name
            ))
        };
    }

    /// The real KVM captures (iptables 1.8.10 nf_tables, nft 1.0.9): ruleset
    /// listing, IPv4 dump, IPv6 dump.
    const REAL: [(&str, &str, &str, &str); 6] = [
        (
            "docker-iptables-published",
            captured!("docker-iptables-published-ruleset.json"),
            captured!("docker-iptables-published-iptables-save-v4.txt"),
            captured!("docker-iptables-published-ip6tables-save-v6.txt"),
        ),
        (
            "ufw-with-docker-iptables",
            captured!("ufw-with-docker-iptables-ruleset.json"),
            captured!("ufw-with-docker-iptables-iptables-save-v4.txt"),
            captured!("ufw-with-docker-iptables-ip6tables-save-v6.txt"),
        ),
        (
            "firewalld-with-docker-iptables",
            captured!("firewalld-with-docker-iptables-ruleset.json"),
            captured!("firewalld-with-docker-iptables-iptables-save-v4.txt"),
            captured!("firewalld-with-docker-iptables-ip6tables-save-v6.txt"),
        ),
        (
            "foreign-input-drop",
            captured!("foreign-input-drop-ruleset.json"),
            captured!("foreign-input-drop-iptables-save-v4.txt"),
            captured!("foreign-input-drop-ip6tables-save-v6.txt"),
        ),
        (
            "legacy-active",
            captured!("legacy-active-ruleset.json"),
            captured!("legacy-active-iptables-save-v4.txt"),
            captured!("legacy-active-ip6tables-save-v6.txt"),
        ),
        (
            "docker-nftables-published",
            captured!("docker-nftables-published-ruleset.json"),
            captured!("docker-nftables-published-iptables-save-v4.txt"),
            captured!("docker-nftables-published-ip6tables-save-v6.txt"),
        ),
    ];

    /// KVM run 47414055784: the count comparison refused a genuine Docker
    /// host because `iptables-save` declares the built-in chains iptables-nft
    /// never created (`INPUT`, and `POSTROUTING` for IPv6). Every real
    /// capture correlates.
    #[test]
    fn the_real_captures_correlate() {
        for (name, ruleset, v4, v6) in REAL {
            let listing: Value = serde_json::from_str(ruleset).unwrap();
            for (dump, family) in [(v4, "ip"), (v6, "ip6")] {
                correlate_nat(&nat_section(dump), &listing, family)
                    .unwrap_or_else(|error| panic!("{name} {family}: {error}"));
            }
        }
    }

    fn docker_published() -> (Value, String) {
        let (_, ruleset, v4, _) = REAL[0];
        (serde_json::from_str(ruleset).unwrap(), nat_section(v4))
    }

    fn nat_rules_mut<'a>(listing: &'a mut Value, chain: &str) -> Vec<&'a mut Value> {
        listing["nftables"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter(|entry| {
                entry["rule"]["family"] == "ip"
                    && entry["rule"]["table"] == "nat"
                    && entry["rule"]["chain"] == chain
            })
            .collect()
    }

    /// An equal-count replacement: the listing's DOCKER rule translates
    /// another port than the dump's.
    #[test]
    fn an_equal_count_replacement_does_not_correlate() {
        let (mut listing, nat) = docker_published();
        for rule in nat_rules_mut(&mut listing, "DOCKER") {
            for expression in rule["rule"]["expr"].as_array_mut().unwrap() {
                if expression["match"]["left"]["payload"]["field"] == "dport" {
                    expression["match"]["right"] = serde_json::json!(18082);
                }
            }
        }
        let error = correlate_nat(&nat, &listing, "ip").unwrap_err();
        assert!(error.contains("nat chain DOCKER rule 1"), "{error}");
        // The dump's own line changed instead (the same rule count).
        let (listing, nat) = docker_published();
        let changed = nat.replace("--dport 18081", "--dport 18082");
        assert!(correlate_nat(&changed, &listing, "ip").is_err());
    }

    /// Reordered rules: the same rules, another order.
    #[test]
    fn reordered_rules_do_not_correlate() {
        let (_, nat) = docker_published();
        let listing: Value = serde_json::from_str(REAL[0].1).unwrap();
        let second = "-A DOCKER ! -i docker0 -p tcp -m tcp --dport 18082 -j DNAT --to-destination 172.17.0.3:8080\n";
        let nat = nat.replace("COMMIT\n", &format!("{second}COMMIT\n"));
        let mut listing = listing;
        let entries = listing["nftables"].as_array_mut().unwrap();
        let position = entries
            .iter()
            .position(|entry| {
                entry["rule"]["family"] == "ip"
                    && entry["rule"]["table"] == "nat"
                    && entry["rule"]["chain"] == "DOCKER"
            })
            .unwrap();
        let mut added = entries[position].clone();
        for expression in added["rule"]["expr"].as_array_mut().unwrap() {
            if expression["match"]["left"]["payload"]["field"] == "dport" {
                expression["match"]["right"] = serde_json::json!(18082);
            }
        }
        added["rule"]["handle"] = serde_json::json!(99);
        // In order, both views correlate.
        let mut in_order = listing.clone();
        in_order["nftables"]
            .as_array_mut()
            .unwrap()
            .insert(position + 1, added.clone());
        correlate_nat(&nat, &in_order, "ip").unwrap();
        // The listing holds them the other way round.
        listing["nftables"]
            .as_array_mut()
            .unwrap()
            .insert(position, added);
        let error = correlate_nat(&nat, &listing, "ip").unwrap_err();
        assert!(error.contains("nat chain DOCKER rule 1"), "{error}");
    }

    /// A changed guard: the dump's PREROUTING jump carries the address-type
    /// guard, the listing's does not (or the other way round).
    #[test]
    fn a_changed_guard_does_not_correlate() {
        let (mut listing, nat) = docker_published();
        for rule in nat_rules_mut(&mut listing, "PREROUTING") {
            rule["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .retain(|expression| expression.get("xt").is_none());
        }
        let error = correlate_nat(&nat, &listing, "ip").unwrap_err();
        assert!(error.contains("addrtype"), "{error}");
        let (listing, nat) = docker_published();
        let unguarded = nat.replace(
            "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
            "-A PREROUTING -j DOCKER",
        );
        assert!(correlate_nat(&unguarded, &listing, "ip").is_err());
        // A native guard is the same predicate.
        let (mut native, nat) = docker_published();
        for rule in nat_rules_mut(&mut native, "PREROUTING") {
            for expression in rule["rule"]["expr"].as_array_mut().unwrap() {
                if expression.get("xt").is_some() {
                    *expression = serde_json::json!({"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}});
                }
            }
        }
        correlate_nat(&nat, &native, "ip").unwrap();
    }

    /// Chains in one view only, other than an empty accepting built-in.
    #[test]
    fn chains_in_one_view_only_do_not_correlate() {
        let (listing, nat) = docker_published();
        // A user chain the listing does not hold.
        let extra = nat.replace(":DOCKER -\n", ":DOCKER -\n:EXTRA -\n");
        assert!(correlate_nat(&extra, &listing, "ip").is_err());
        // A built-in chain the listing does not hold, with a rule or a drop
        // policy.
        let with_rule = nat.replace("COMMIT\n", "-A INPUT -j RETURN\nCOMMIT\n");
        assert!(correlate_nat(&with_rule, &listing, "ip").is_err());
        let dropping = nat.replace(":INPUT ACCEPT", ":INPUT DROP");
        assert!(correlate_nat(&dropping, &listing, "ip").is_err());
        // A listed nat chain the dump does not declare (the frontend could
        // not print the table).
        assert!(correlate_nat("", &listing, "ip").is_err());
        // No nat table in either view.
        correlate_nat("", &serde_json::json!({"nftables":[]}), "ip").unwrap();
    }

    /// Reduced from a real Tailscale and Docker host (see the fixtures'
    /// README): `ts-postrouting` masquerades by packet mark, which the
    /// listing prints natively. Listing, IPv4 dump, IPv6 dump.
    const TAILSCALE: (&str, &str, &str) = (
        include_str!(
            "../../../manyfw-cli/src/nft_apply/fixtures/conflicts/tailscale-docker-ruleset.json"
        ),
        include_str!(
            "../../../manyfw-cli/src/nft_apply/fixtures/conflicts/tailscale-docker-iptables-save-v4.txt"
        ),
        include_str!(
            "../../../manyfw-cli/src/nft_apply/fixtures/conflicts/tailscale-docker-ip6tables-save-v6.txt"
        ),
    );

    const MARK_RULE: &str = "-A ts-postrouting -m mark --mark 0x40000/0xff0000 -j MASQUERADE";

    #[test]
    fn a_native_mark_match_correlates_in_both_families() {
        let (ruleset, v4, v6) = TAILSCALE;
        let listing: Value = serde_json::from_str(ruleset).unwrap();
        for (dump, family) in [(v4, "ip"), (v6, "ip6")] {
            let nat = nat_section(dump);
            assert!(nat.contains(MARK_RULE), "{family}");
            correlate_nat(&nat, &listing, family)
                .unwrap_or_else(|error| panic!("{family}: {error}"));
            // The same numbers, written in decimal.
            let decimal = nat.replace("0x40000/0xff0000", "262144/16711680");
            correlate_nat(&decimal, &listing, family).unwrap();
        }
    }

    #[test]
    fn a_different_mark_match_does_not_correlate() {
        let (ruleset, v4, v6) = TAILSCALE;
        let listing: Value = serde_json::from_str(ruleset).unwrap();
        for (dump, family) in [(v4, "ip"), (v6, "ip6")] {
            let nat = nat_section(dump);
            for (what, changed) in [
                ("value", "-m mark --mark 0x80000/0xff0000"),
                ("mask", "-m mark --mark 0x40000/0xffff0000"),
                ("no mask", "-m mark --mark 0x40000"),
                ("negation", "-m mark ! --mark 0x40000/0xff0000"),
                ("octal", "-m mark --mark 01000000/0xff0000"),
                ("another option", "-m mark --set-mark 0x40000/0xff0000"),
            ] {
                let changed = nat.replace("-m mark --mark 0x40000/0xff0000", changed);
                let error = correlate_nat(&changed, &listing, family).unwrap_err();
                assert!(
                    error.contains("ts-postrouting rule 1"),
                    "{family} {what}: {error}"
                );
            }
            // The mark match in one view only.
            let unmarked = nat.replace("-m mark --mark 0x40000/0xff0000 ", "");
            assert!(
                correlate_nat(&unmarked, &listing, family).is_err(),
                "{family}"
            );
            let mut bare = listing.clone();
            for entry in bare["nftables"].as_array_mut().unwrap() {
                if entry["rule"]["chain"] == "ts-postrouting" {
                    entry["rule"]["expr"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|expression| expression.get("match").is_none());
                }
            }
            assert!(correlate_nat(&nat, &bare, family).is_err(), "{family}");
        }
    }

    /// Without `/M`, or with every bit in it, the listing holds no `&`.
    #[test]
    fn a_full_mask_is_the_bare_mark() {
        let bare = |op: &str| {
            nft_mark_feature(
                op,
                &serde_json::json!({"meta": {"key": "mark"}}),
                &serde_json::json!(5),
            )
        };
        for argument in ["5", "0x5", "0x5/0xffffffff", "5/4294967295"] {
            let (value, mask) = mark_match(argument).unwrap();
            assert_eq!(
                bare("=="),
                Some(mark_feature(false, value, mask)),
                "{argument}"
            );
            assert_eq!(
                bare("!="),
                Some(mark_feature(true, value, mask)),
                "{argument}"
            );
        }
        assert_eq!(bare("<"), None);
        for unreadable in ["", "0x", "+5", "-5", "05", "5/", "5/0x", "0x100000000"] {
            assert_eq!(mark_match(unreadable), None, "{unreadable}");
        }
    }

    #[test]
    fn quoted_comments_are_one_token() {
        assert_eq!(
            tokenize(r#"-A X -m comment --comment "a \"b\" c" -j RETURN"#).unwrap(),
            [
                "-A",
                "X",
                "-m",
                "comment",
                "--comment",
                "a \"b\" c",
                "-j",
                "RETURN"
            ]
        );
        assert!(tokenize(r#"-A X -m comment --comment "open"#).is_none());
    }
}

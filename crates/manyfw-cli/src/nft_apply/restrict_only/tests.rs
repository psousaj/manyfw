//! What a change may add or remove while a transaction waits, on trimmed
//! listings of the KVM fail2ban guests (run of 2026-12-25) and hand-built
//! objects. No test reads or writes a firewall.

use super::super::coexistence_tests::{accepted, live};
use super::super::tests_v2::listed;
use super::super::{readmitted, ruleset_fingerprint, state_is};
use super::strip_restrict_only;
use crate::observe::tests::captured_listing;
use manyfw_core::transaction::TransactionPlan;
use manyfw_linux::CapturedFirewall;
use serde_json::{Value, json};

const BEFORE: &str = include_str!("../fixtures/fail2ban/before.json");
const BANNED: &str = include_str!("../fixtures/fail2ban/iptables-banned.json");
const BANNED_SAVE: &str = include_str!("../fixtures/fail2ban/iptables-banned.save");
const UNBANNED: &str = include_str!("../fixtures/fail2ban/iptables-unbanned.json");
const UNBANNED_SAVE: &str = include_str!("../fixtures/fail2ban/iptables-unbanned.save");
const NFT_BANNED: &str = include_str!("../fixtures/fail2ban/nft-banned.json");

/// A listing and the `iptables-save` that goes with it (empty: no table).
#[derive(Clone)]
struct Host {
    listing: Value,
    save: String,
}

fn host(listing: &str, save: &str) -> Host {
    Host {
        listing: serde_json::from_str(listing).unwrap(),
        save: save.to_owned(),
    }
}

fn before() -> Host {
    host(BEFORE, "")
}

fn banned() -> Host {
    host(BANNED, BANNED_SAVE)
}

impl Host {
    fn entries(&mut self) -> &mut Vec<Value> {
        self.listing["nftables"].as_array_mut().unwrap()
    }

    /// With `objects` added to the listing.
    fn with(mut self, objects: &[Value]) -> Self {
        self.entries().extend(objects.iter().cloned());
        self
    }

    /// With the table `plan` applies loaded.
    fn applied(self, plan: &TransactionPlan) -> Self {
        let mut table = listed(plan);
        let objects = table["nftables"].as_array_mut().unwrap();
        objects.retain(|object| object.get("metainfo").is_none());
        let objects = std::mem::take(objects);
        self.with(&objects)
    }

    fn capture(&self) -> CapturedFirewall {
        let mut captured = captured_listing(&self.listing);
        if !self.save.is_empty() {
            captured
                .outputs
                .insert("iptables-save".into(), self.save.clone().into_bytes());
        }
        captured
    }

    fn fingerprint(&self) -> String {
        ruleset_fingerprint(&self.listing).unwrap()
    }
}

/// SSH from `source`, everything else denied.
fn plan(source: &str) -> TransactionPlan {
    let policy = format!(
        "version = 2\ndefault_action = \"deny\"\n\n[[rules]]\nid = \"ssh\"\nsource = \"{source}\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 10\n"
    );
    accepted(before().capture(), &policy).1
}

/// No ban of the fixtures reaches it.
fn harmless() -> TransactionPlan {
    plan("cidr:198.51.100.0/24")
}

/// Every ban of the fixtures reaches it.
fn reached() -> TransactionPlan {
    plan("cidr:0.0.0.0/0")
}

/// The gate Apply and `confirm` put a moved state through: `then` was
/// recorded, `now` is live.
fn gate(plan: &TransactionPlan, then: &Host, now: &Host) -> Result<bool, String> {
    let expected = then.clone().applied(plan).fingerprint();
    let now = now.clone().applied(plan);
    if state_is(&now.fingerprint(), &expected) {
        return Ok(true);
    }
    readmitted(&expected, &now.capture(), |captured| live(plan, captured))
        .map_err(|error| error.to_string())
}

/// fail2ban's iptables action with a second address banned.
fn banned_twice() -> Host {
    let mut host = banned();
    let entries = host.entries();
    let at = entries
        .iter()
        .position(|entry| entry["rule"]["chain"] == "f2b-sshd")
        .unwrap();
    let mut second = entries[at].clone();
    second["rule"]["handle"] = json!(9);
    second["rule"]["expr"][0]["match"]["right"] = json!("192.0.2.77");
    entries.insert(at, second);
    let first = "-A f2b-sshd -s 203.0.113.9/32";
    assert!(host.save.contains(first));
    host.save = host.save.replace(
        first,
        "-A f2b-sshd -s 192.0.2.77/32 -j REJECT --reject-with icmp-port-unreachable\n-A f2b-sshd -s 203.0.113.9/32",
    );
    host
}

/// fail2ban's nftables action with its ban lifted: the set stays, empty.
fn nft_unbanned() -> Host {
    let mut host = host(NFT_BANNED, "");
    for entry in host.entries() {
        if let Some(set) = entry.get_mut("set") {
            set.as_object_mut().unwrap().remove("elem");
        }
    }
    host
}

/// A first ban, a later one and an unban of both fail2ban actions: admitted
/// when no ban reaches an allow of the plan, refused when one does.
#[test]
fn a_ban_that_only_restricts_is_judged_not_rolled_back() {
    let cases = [
        ("first iptables ban", before(), banned()),
        ("later iptables ban", banned(), banned_twice()),
        ("iptables unban", banned(), host(UNBANNED, UNBANNED_SAVE)),
        ("iptables action stopped", banned(), before()),
        ("first nftables ban", before(), host(NFT_BANNED, "")),
        ("nftables unban", host(NFT_BANNED, ""), nft_unbanned()),
    ];
    let bans = [
        "first iptables ban",
        "later iptables ban",
        "first nftables ban",
    ];
    for (name, then, now) in cases {
        let plan = harmless();
        assert_ne!(
            now.clone().applied(&plan).fingerprint(),
            then.clone().applied(&plan).fingerprint(),
            "{name}"
        );
        assert_eq!(gate(&plan, &then, &now), Ok(true), "{name}");
        let judged = gate(&reached(), &then, &now);
        if bans.contains(&name) {
            let refusal = judged.expect_err(name);
            assert!(refusal.contains("allow rule ssh"), "{name}: {refusal}");
        } else {
            assert_eq!(judged, Ok(true), "{name}");
        }
    }
}

fn accept_port(port: u16) -> Value {
    json!({"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 90,
        "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
            "right": port}}, {"accept": null}]}})
}

/// The reject of the ban in the iptables fixture, changed by `change`.
fn with_reject(mut host: Host, change: impl FnOnce(&mut Vec<Value>)) -> Host {
    let rule = host
        .entries()
        .iter_mut()
        .find(|entry| entry["rule"]["chain"] == "f2b-sshd")
        .unwrap();
    change(rule["rule"]["expr"].as_array_mut().unwrap());
    host
}

fn entry<'a>(host: &'a mut Host, kind: &str, key: &str, value: &str) -> &'a mut Value {
    host.entries()
        .iter_mut()
        .find(|entry| entry[kind][key] == value)
        .unwrap()
}

/// Everything else is not even judged: it rolls back as any change did.
#[test]
fn any_change_that_could_allow_more_is_not_admitted() {
    let plan = harmless();
    let nat = |statement: Value| {
        banned().with(&[
            json!({"table": {"family": "ip", "name": "nat"}}),
            json!({"chain": {"family": "ip", "table": "nat", "name": "PREROUTING",
                "type": "nat", "hook": "prerouting", "prio": -100, "policy": "accept"}}),
            json!({"rule": {"family": "ip", "table": "nat", "chain": "PREROUTING", "handle": 2,
                "expr": [statement]}}),
        ])
    };
    let in_reject =
        |statement: Value| with_reject(banned(), |expr| expr.insert(expr.len() - 1, statement));
    let verdict = |verdict: Value| {
        with_reject(banned(), |expr| {
            *expr.last_mut().unwrap() = verdict;
        })
    };
    let mut policy_drop = banned();
    entry(&mut policy_drop, "chain", "name", "INPUT")["chain"]["policy"] = json!("drop");
    let mut goto = banned();
    for rule in goto.entries() {
        if rule["rule"]["chain"] == "INPUT" {
            let expr = rule["rule"]["expr"].as_array_mut().unwrap();
            *expr.last_mut().unwrap() = json!({"goto": {"target": "f2b-sshd"}});
        }
    }
    let mut dormant = banned();
    entry(&mut dormant, "table", "name", "filter")["table"]["flags"] = json!("dormant");
    let mut owned_changed = banned().applied(&plan);
    owned_changed
        .entries()
        .push(json!({"rule": {"family": "inet", "table": "manyfw",
        "chain": "input", "handle": 99, "expr": [{"drop": null}]}}));
    let mut owned_lost = banned().applied(&plan);
    let entries = owned_lost.entries();
    let last = entries
        .iter()
        .rposition(|entry| entry["rule"]["table"] == "manyfw")
        .unwrap();
    entries.remove(last);
    let docker = |address: &str| {
        banned().with(&[
            json!({"chain": {"family": "ip", "table": "filter", "name": "DOCKER", "handle": 7}}),
            json!({"rule": {"family": "ip", "table": "filter", "chain": "DOCKER", "handle": 8,
                "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip",
                    "field": "daddr"}}, "right": address}}, {"accept": null}]}}),
        ])
    };
    let cases = [
        ("an accept", banned().with(&[accept_port(8080)])),
        ("a redirect", nat(json!({"redirect": {"port": 22}}))),
        (
            "a dnat",
            nat(json!({"dnat": {"addr": "192.0.2.9", "port": 22}})),
        ),
        ("a policy of drop", policy_drop),
        (
            "a mark",
            in_reject(json!({"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}})),
        ),
        ("a log", in_reject(json!({"log": {"prefix": "ban "}}))),
        (
            "a limit",
            in_reject(json!({"limit": {"rate": 5, "per": "second"}})),
        ),
        ("a named counter", in_reject(json!({"counter": "bans"}))),
        (
            "an unknown statement",
            in_reject(json!({"frobnicate": null})),
        ),
        (
            "an unknown xt match",
            in_reject(json!({"xt": {"type": "match", "name": "recent"}})),
        ),
        (
            "another xt target",
            verdict(json!({"xt": {"type": "target", "name": "LOG"}})),
        ),
        ("an unnamed xt", verdict(json!({"xt": null}))),
        (
            "a drop swapped for accept",
            verdict(json!({"accept": null})),
        ),
        ("a queue", verdict(json!({"queue": {"num": 1}}))),
        ("a goto", goto),
        ("a dormant table", dormant),
        (
            "a flush ruleset",
            Host {
                listing: json!({"nftables": [
            {"metainfo": {"version": "1.0.9", "json_schema_version": 1}}]}),
                save: String::new(),
            },
        ),
        ("a rule in ManyFW's table", owned_changed),
        ("a rule gone from ManyFW's table", owned_lost),
    ];
    for (name, now) in cases {
        let then = banned();
        let expected = then.applied(&plan).fingerprint();
        // These two hold ManyFW's table as they are.
        let now = if name.contains("ManyFW") || name == "a flush ruleset" {
            now
        } else {
            now.applied(&plan)
        };
        assert!(!state_is(&now.fingerprint(), &expected), "{name}");
        assert_eq!(
            readmitted(&expected, &now.capture(), |_| panic!("{name}: judged")),
            Ok(false),
            "{name}"
        );
    }
    // A foreign accept that goes away, and a container engine's reload that
    // moves what it accepts.
    for (name, then, now) in [
        (
            "an accept removed",
            banned().with(&[accept_port(8080)]),
            banned(),
        ),
        ("a reload", docker("172.17.0.2"), docker("172.17.0.3")),
    ] {
        let expected = then.applied(&plan).fingerprint();
        assert_eq!(
            readmitted(&expected, &now.applied(&plan).capture(), |_| panic!(
                "{name}: judged"
            )),
            Ok(false),
            "{name}"
        );
    }
}

fn residual(objects: &[Value]) -> Vec<Value> {
    let mut listing = json!({ "nftables": objects });
    strip_restrict_only(&mut listing);
    listing["nftables"].as_array().unwrap().clone()
}

const FAMILY: &str = "inet";

fn table() -> Value {
    json!({"table": {"family": FAMILY, "name": "t"}})
}

fn base_chain(name: &str, policy: &str) -> Value {
    json!({"chain": {"family": FAMILY, "table": "t", "name": name, "type": "filter",
        "hook": "input", "prio": 0, "policy": policy}})
}

fn regular(name: &str) -> Value {
    json!({"chain": {"family": FAMILY, "table": "t", "name": name}})
}

fn rule(chain: &str, expr: Value) -> Value {
    json!({"rule": {"family": FAMILY, "table": "t", "chain": chain, "expr": expr}})
}

fn port() -> Value {
    json!({"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
        "right": {"set": [22, {"range": [80, 90]}]}}})
}

fn drop_in(chain: &str) -> Value {
    rule(chain, json!([port(), {"counter": {}}, {"drop": null}]))
}

fn jump(chain: &str, target: &str) -> Value {
    rule(chain, json!([{"jump": {"target": target}}]))
}

fn returns(chain: &str) -> Value {
    rule(chain, json!([{"counter": {}}, {"return": null}]))
}

/// A chain stays whenever removing it could hide something that lets more
/// traffic through, or that something else reaches in another way.
#[test]
fn a_chain_is_removed_only_when_it_can_only_restrict() {
    let accept = rule("input", json!([{"accept": null}]));
    // Restrictive altogether: the chains, their rules and the table go.
    let gone = [
        table(),
        base_chain("input", "accept"),
        regular("ban"),
        regular("more"),
        regular("unused"),
        jump("input", "ban"),
        jump("ban", "more"),
        drop_in("ban"),
        returns("ban"),
        drop_in("more"),
        returns("input"),
    ];
    assert_eq!(residual(&gone), Vec::<Value>::new());

    // Beside an accept only the drops and the jumps to restrictive chains go:
    // a `return` there could skip the accept.
    let mixed = [
        table(),
        base_chain("input", "accept"),
        regular("ban"),
        returns("input"),
        jump("input", "ban"),
        drop_in("input"),
        accept.clone(),
        drop_in("ban"),
    ];
    assert_eq!(
        residual(&mixed),
        [
            table(),
            base_chain("input", "accept"),
            returns("input"),
            accept.clone(),
        ]
    );

    // A chain that is no longer restrictive is there again, with its jump.
    let opened = [
        table(),
        base_chain("input", "accept"),
        regular("ban"),
        jump("input", "ban"),
        drop_in("ban"),
        rule("ban", json!([{"accept": null}])),
    ];
    assert_eq!(
        residual(&opened),
        [
            table(),
            base_chain("input", "accept"),
            regular("ban"),
            jump("input", "ban"),
            rule("ban", json!([{"accept": null}])),
        ]
    );

    // A policy of drop is kept, the drops under it are not.
    assert_eq!(
        residual(&[table(), base_chain("input", "drop"), drop_in("input")]),
        [table(), base_chain("input", "drop")]
    );

    // Reached by `goto`, by a verdict map or by a jump that does more: all of
    // the chain stays.
    let ban = [regular("ban"), drop_in("ban"), returns("ban")];
    let references = [
        rule("input", json!([{"goto": {"target": "ban"}}])),
        rule(
            "input",
            json!([{"vmap": {"key": {"meta": {"key": "iifname"}},
            "data": {"set": [["lo", {"jump": {"target": "ban"}}]]}}}]),
        ),
        rule("input", json!([{"log": null}, {"jump": {"target": "ban"}}])),
        json!({"map": {"family": FAMILY, "table": "t", "name": "m", "type": "ifname",
            "map": "verdict", "elem": [["lo", {"goto": {"target": "ban"}}]]}}),
    ];
    for reference in references {
        let mut objects = vec![table(), base_chain("input", "accept")];
        objects.extend(ban.clone());
        objects.push(reference.clone());
        let left = residual(&objects);
        for object in &ban {
            assert!(left.contains(object), "{reference}: {object}");
        }
    }

    // A cycle is kept.
    let cycle = [
        table(),
        regular("a"),
        regular("b"),
        jump("a", "b"),
        jump("b", "a"),
    ];
    assert_eq!(residual(&cycle), cycle);
}

/// A set's declaration goes only with every rule that reads it; maps, other
/// objects, other families, `nat` tables and dormant tables are never touched.
#[test]
fn a_declaration_is_removed_only_when_only_restrictive_rules_read_it() {
    let set = json!({"set": {"family": FAMILY, "table": "t", "name": "s", "type": "ipv4_addr",
        "handle": 2, "flags": ["interval"]}});
    let reads = |verdict: &str| {
        rule(
            "input",
            json!([{"match": {"op": "==",
            "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@s"}},
            {verdict: null}]),
        )
    };
    let chain = base_chain("input", "accept");
    assert_eq!(
        residual(&[table(), set.clone(), chain.clone(), reads("drop")]),
        Vec::<Value>::new()
    );
    let read_by_an_accept = [table(), set.clone(), chain.clone(), reads("accept")];
    assert_eq!(residual(&read_by_an_accept), read_by_an_accept);

    let mut dynamic = set.clone();
    dynamic["set"]["flags"] = json!(["dynamic"]);
    assert_eq!(residual(&[table(), dynamic.clone()]), [table(), dynamic]);

    for object in [
        json!({"map": {"family": FAMILY, "table": "t", "name": "m", "type": "ipv4_addr",
            "map": "verdict"}}),
        json!({"flowtable": {"family": FAMILY, "table": "t", "name": "f", "hook": "ingress",
            "prio": 0, "dev": "eth0"}}),
        json!({"counter": {"family": FAMILY, "table": "t", "name": "c"}}),
        json!({"quota": {"family": FAMILY, "table": "t", "name": "q", "bytes": 1}}),
    ] {
        assert_eq!(
            residual(&[table(), object.clone()]),
            [table(), object.clone()]
        );
    }

    for (family, name) in [
        ("bridge", "t"),
        ("netdev", "t"),
        ("arp", "t"),
        ("inet", "manyfw"),
    ] {
        let objects = [
            json!({"table": {"family": family, "name": name}}),
            json!({"chain": {"family": family, "table": name, "name": "input", "type": "filter",
                "hook": "input", "prio": 0, "policy": "accept"}}),
            json!({"rule": {"family": family, "table": name, "chain": "input",
                "expr": [{"drop": null}]}}),
        ];
        assert_eq!(residual(&objects), objects, "{family} {name}");
    }
    let nat = [
        table(),
        json!({"chain": {"family": FAMILY, "table": "t", "name": "pre", "type": "nat",
            "hook": "prerouting", "prio": -100, "policy": "accept"}}),
        base_chain("input", "accept"),
        drop_in("input"),
    ];
    assert_eq!(residual(&nat), nat);
    let dormant = [
        json!({"table": {"family": FAMILY, "name": "t", "flags": ["dormant"]}}),
        base_chain("input", "accept"),
        drop_in("input"),
    ];
    assert_eq!(residual(&dormant), dormant);
}

/// Rules that do, or might do, anything besides drop or pass.
fn other_rules(chain: &str) -> Vec<Value> {
    let before_drop = |statement: Value| rule(chain, json!([port(), statement, {"drop": null}]));
    let mut rules: Vec<Value> = [
        json!({"counter": "named"}),
        json!({"counter": {"packets": 0, "extra": 1}}),
        json!({"log": null}),
        json!({"limit": {"rate": 1, "per": "second"}}),
        json!({"quota": {"val": 1, "val_unit": "mbytes"}}),
        json!({"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}}),
        json!({"mangle": {"key": {"ct": {"key": "mark"}}, "value": 1}}),
        json!({"notrack": null}),
        json!({"set": {"op": "add", "elem": {"payload": {"protocol": "ip", "field": "saddr"}},
            "set": "@s"}}),
        json!({"xt": {"type": "match", "name": "recent"}}),
        json!({"xt": null}),
        json!({"match": {"op": "==", "left": {"fib": {"result": "type", "flags": "daddr"}},
            "right": "local"}}),
        json!({"match": {"op": "==", "left": {"numgen": {"mode": "inc", "mod": 2}}, "right": 0}}),
        json!({"match": {"op": "==", "left": {"meta": {"key": "l4proto"}},
            "right": {"map": {"key": 1, "data": "@m"}}}}),
    ]
    .into_iter()
    .map(before_drop)
    .collect();
    rules.extend(
        [
            json!([{"accept": null}]),
            json!([port(), {"accept": null}]),
            json!([{"queue": {"num": 1}}]),
            json!([{"dnat": {"addr": "192.0.2.1"}}]),
            json!([{"snat": {"addr": "192.0.2.1"}}]),
            json!([{"masquerade": null}]),
            json!([{"redirect": null}]),
            json!([{"tproxy": {"port": 1}}]),
            json!([{"synproxy": null}]),
            json!([{"flow": {"op": "add", "flowtable": "@f"}}]),
            json!([{"goto": {"target": "ban"}}]),
            json!([{"jump": {"target": "ban"}}, {"counter": {}}]),
            json!([{"jump": {"target": "absent"}}]),
            json!([port(), {"return": null}]),
            json!([{"vmap": {"key": {"meta": {"key": "iifname"}}, "data": "@m"}}]),
            json!([{"xt": {"type": "target", "name": "MASQUERADE"}}]),
            json!([{"xt": {"type": "match", "name": "REJECT"}}]),
            json!([{"reject": {"type": "icmp", "expr": "port-unreachable", "extra": 1}}]),
            json!([{"drop": null}, {"accept": null}]),
            json!([{"drop": null, "accept": null}]),
            json!([]),
        ]
        .into_iter()
        .map(|expr| rule(chain, expr)),
    );
    let mut unknown_key = drop_in(chain);
    unknown_key["rule"]["index"] = json!(0);
    rules.push(unknown_key);
    rules
}

/// A small deterministic generator: the listings are the same on every run.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % bound
    }
}

/// Whatever restrictive rules and chains surround it, a rule that could let
/// more through is still there afterwards, and what is removed is only ever a
/// drop, a reject, a bare return, a jump or a declaration.
#[test]
fn stripping_never_hides_a_rule_that_could_let_more_through() {
    let mut random = Random(7);
    for round in 0..600 {
        let chains = ["input", "ban", "more"];
        let mut objects = vec![
            table(),
            base_chain(
                "input",
                if random.below(2) == 0 {
                    "accept"
                } else {
                    "drop"
                },
            ),
            regular("ban"),
            regular("more"),
        ];
        for _ in 0..random.below(8) {
            let chain = chains[random.below(3)];
            objects.push(match random.below(4) {
                0 => drop_in(chain),
                1 => returns(chain),
                2 => jump(chain, "ban"),
                _ => jump(chain, "more"),
            });
        }
        let others = other_rules(chains[random.below(3)]);
        let other = others[round % others.len()].clone();
        let at = 4 + random.below(objects.len() - 3);
        objects.insert(at, other.clone());
        let left = residual(&objects);
        assert!(
            left.contains(&other),
            "round {round}: {other}\n{objects:#?}"
        );
        for object in &objects {
            if left.contains(object) {
                continue;
            }
            let removable = object.get("chain").is_some()
                || object.get("table").is_some()
                || object["rule"]["expr"]
                    .as_array()
                    .and_then(|expr| expr.last())
                    .is_some_and(|last| {
                        ["drop", "return", "jump"]
                            .iter()
                            .any(|verdict| last.get(verdict).is_some())
                    });
            assert!(removable, "round {round}: removed {object}");
        }
        // Nothing is added or reordered, and a second pass changes nothing.
        let mut rest = objects.iter();
        for object in &left {
            assert!(rest.any(|one| one == object), "round {round}: {object}");
        }
        assert_eq!(residual(&left), left, "round {round}");
    }
}

/// A record main or v0.5.0 wrote holds the whole ruleset's fingerprint alone:
/// an unchanged ruleset is that state, and nothing is admitted again.
#[test]
fn a_record_of_the_earlier_format_is_judged_whole() {
    let plan = harmless();
    let then = host(NFT_BANNED, "").applied(&plan);
    let now = nft_unbanned().applied(&plan);
    let current = then.fingerprint();
    assert!(current.starts_with("restrict-v1:"), "{current}");
    let plain = current.rsplit(':').next().unwrap().to_owned();
    assert_eq!(plain.len(), 64);
    assert!(state_is(&current, &plain));
    assert!(!state_is(&plain, &current));
    assert!(!state_is(&now.fingerprint(), &plain));
    assert_eq!(
        readmitted(&plain, &now.capture(), |_| panic!("not judged")),
        Ok(false)
    );
}

/// A match of one of the ports a packet of [`verdict`] has.
fn only(port: u64) -> Value {
    json!({"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
        "right": port}})
}

/// The verdict of `chain` of `objects` on a packet to `port`: the object that
/// refused it, or `Ok` when it was accepted (`Some`) or returned (`None`).
fn walk<'a>(objects: &'a [Value], chain: &str, port: u64) -> Result<Option<()>, &'a Value> {
    for object in objects {
        if object["rule"]["chain"] != chain {
            continue;
        }
        let (last, before) = object["rule"]["expr"]
            .as_array()
            .unwrap()
            .split_last()
            .unwrap();
        if before.iter().any(|item| {
            item["match"]["right"]
                .as_u64()
                .is_some_and(|one| one != port)
        }) {
            continue;
        }
        if last.get("drop").is_some() || last.get("reject").is_some() {
            return Err(object);
        }
        if last.get("accept").is_some() {
            return Ok(Some(()));
        }
        if last.get("return").is_some() {
            return Ok(None);
        }
        let target = last["jump"]["target"].as_str().unwrap();
        if walk(objects, target, port)?.is_some() {
            return Ok(Some(()));
        }
    }
    Ok(None)
}

/// What every base chain says of a packet to `port`, as the kernel runs them.
fn verdict(objects: &[Value], port: u64) -> Result<(), &Value> {
    for object in objects {
        let chain = &object["chain"];
        let Some(policy) = chain["policy"].as_str() else {
            continue;
        };
        let name = chain["name"].as_str().unwrap();
        if walk(objects, name, port)?.is_none() && policy == "drop" {
            return Err(object);
        }
    }
    Ok(())
}

fn generated_rule(random: &mut Random) -> Value {
    // Jumps go one way only: nft refuses a loop.
    let (chain, targets): (_, &[&str]) = match random.below(4) {
        0 => ("input", &["ban", "more"]),
        1 => ("second", &["ban", "more"]),
        2 => ("ban", &["more"]),
        _ => ("more", &[]),
    };
    let last = match random.below(6) {
        0 => json!({"drop": null}),
        1 => json!({"reject": null}),
        2 => json!({"accept": null}),
        3 => return returns(chain),
        _ => match targets.len() {
            0 => json!({"drop": null}),
            count => json!({"jump": {"target": targets[random.below(count)]}}),
        },
    };
    let mut expr = Vec::new();
    if random.below(3) != 0 {
        expr.push(only(1 + random.below(3) as u64));
    }
    expr.push(last);
    rule(chain, Value::Array(expr))
}

/// The claim the fingerprint rests on, checked by running the rulesets: a
/// listing accepts nothing its residual refuses, so two listings with one
/// residual differ only in what a removed object of theirs drops.
#[test]
fn stripping_only_ever_accepts_more() {
    let mut random = Random(11);
    let mut equal = std::collections::BTreeMap::<String, Vec<Vec<Value>>>::new();
    let (mut removed, mut differing) = (0, 0);
    for round in 0..6000 {
        let mut objects = vec![table(), base_chain("input", "accept")];
        if random.below(2) == 0 {
            let policy = ["accept", "drop"][random.below(2)];
            objects.push(base_chain("second", policy));
        }
        objects.extend([regular("ban"), regular("more")]);
        for _ in 0..random.below(6) {
            let one = generated_rule(&mut random);
            let chain = one["rule"]["chain"].clone();
            if chain != "second"
                || objects
                    .iter()
                    .any(|object| object["chain"]["name"] == "second")
            {
                objects.push(one);
            }
        }
        let left = residual(&objects);
        removed += usize::from(left.len() < objects.len());
        for port in 1..=4 {
            if verdict(&objects, port).is_ok() {
                assert_eq!(verdict(&left, port), Ok(()), "round {round}: {objects:#?}");
            }
        }
        let same = equal
            .entry(serde_json::to_string(&left).unwrap())
            .or_default();
        for other in same.iter().take(40) {
            for port in 1..=4 {
                for (one, another) in [(&objects, other), (other, &objects)] {
                    let Err(refused) = verdict(another, port) else {
                        continue;
                    };
                    if verdict(one, port).is_err() {
                        continue;
                    }
                    differing += 1;
                    assert!(
                        !left.contains(refused)
                            && ["drop", "reject"].iter().any(|kind| {
                                refused["rule"]["expr"]
                                    .as_array()
                                    .and_then(|expr| expr.last())
                                    .is_some_and(|last| last.get(kind).is_some())
                            }),
                        "round {round} port {port}: {refused}\n{one:#?}\n{another:#?}"
                    );
                }
            }
        }
        same.push(objects);
    }
    // The generator does reach what it is about.
    assert!(removed > 500 && differing > 500, "{removed} {differing}");
}

/// An `xt` object of other keys than nft lists today is not read, and is no
/// panic.
#[test]
fn an_unexpected_xt_object_stays() {
    for xt in [
        json!({"name": "REJECT", "rev": 0}),
        json!({"type": "target", "rev": 0}),
        json!({"a": 1, "b": 2}),
    ] {
        let objects = [
            table(),
            base_chain("input", "accept"),
            rule("input", json!([{"xt": xt.clone()}, {"drop": null}])),
            rule("input", json!([{"xt": xt}])),
        ];
        assert_eq!(residual(&objects), objects);
    }
}

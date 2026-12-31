//! Docker's dual-stack rules as it writes them, in both of its firewall
//! backends (moby `iptabler` and `nftabler`, docker-v29.10.2). Every IPv6
//! translation skips link-local sources (`! -s fe80::/10`): no plan, admission
//! or later check may treat that as anything but Docker's own rule.

use super::*;

/// A UDP service, dual-stack.
pub(super) const RESOLVER: Container = (
    "resolver",
    &[("app", "172.18.0.6"), ("app", "fd00:18::6")],
    &[("0.0.0.0", 8306, 8306), ("::", 8306, 8306)],
);

const BRIDGES: [(&str, &str, Option<&str>); 3] = [
    (APP_BRIDGE, "172.18.0.0/16", Some("fd00:18::/64")),
    (DATA_BRIDGE, "172.19.0.0/16", Some("fd00:19::/64")),
    ("docker0", "172.17.0.0/16", None),
];

/// One translation of Docker's, read from a nat dump of the model.
struct Dnat {
    v6: bool,
    link_local_skip: bool,
    host: Option<String>,
    bridge: String,
    protocol: String,
    host_port: u16,
    target: String,
    port: u16,
}

fn translations(save: &str, v6: bool) -> Vec<Dnat> {
    save.lines()
        .filter(|line| line.contains("-A DOCKER ") && line.contains("-j DNAT"))
        .map(|line| {
            let words = line.split_whitespace().collect::<Vec<_>>();
            let after = |flag: &str| {
                words
                    .windows(2)
                    .find(|pair| pair[0] == flag)
                    .map(|pair| pair[1].to_owned())
            };
            let destination = after("--to-destination").unwrap();
            let (target, port) = destination.rsplit_once(':').unwrap();
            Dnat {
                v6,
                link_local_skip: line.contains("! -s fe80::/10"),
                host: after("-d").map(|host| host.split('/').next().unwrap().to_owned()),
                bridge: after("-i").unwrap(),
                protocol: after("-p").unwrap(),
                host_port: after("--dport").unwrap().parse().unwrap(),
                target: target.trim_matches(['[', ']']).to_owned(),
                port: port.parse().unwrap(),
            }
        })
        .collect()
}

fn family(v6: bool) -> &'static str {
    if v6 { "ip6" } else { "ip" }
}

fn matched(op: &str, left: Value, right: Value) -> Value {
    serde_json::json!({"match": {"op": op, "left": left, "right": right}})
}

fn meta(key: &str) -> Value {
    serde_json::json!({"meta": {"key": key}})
}

fn payload(protocol: &str, field: &str) -> Value {
    serde_json::json!({"payload": {"protocol": protocol, "field": field}})
}

fn counter() -> Value {
    serde_json::json!({"counter": {"packets": 0, "bytes": 0}})
}

fn prefix(subnet: &str) -> Value {
    let (address, length) = subnet.split_once('/').unwrap();
    serde_json::json!({"prefix": {"addr": address, "len": length.parse::<u8>().unwrap()}})
}

fn listing_of(host: &Host) -> Value {
    host.listing
        .clone()
        .unwrap_or_else(|| serde_json::from_str(RULESET).unwrap())
}

/// `lines` as `iptables-save -c` writes them.
fn saved(lines: &[String]) -> String {
    let lines = lines
        .iter()
        .map(|line| format!("[0:0] {line}"))
        .collect::<Vec<_>>();
    lines.join("\n") + "\n"
}

/// Inserts `lines` before the `COMMIT` of `table`.
fn into_table(save: &str, table: &str, lines: &[String]) -> String {
    let start = save.find(&format!("*{table}\n")).unwrap();
    let commit = start + save[start..].find("COMMIT\n").unwrap();
    format!("{}{}{}", &save[..commit], saved(lines), &save[commit..])
}

/// [`dual_stack`] or [`public_proxy`] with what Docker writes around its IPv6
/// translations too: the direct-access drops, the forward rules of the
/// dual-stack bridges and their masquerade.
pub(super) fn with_ipv6_rules(mut host: Host) -> Host {
    assert!(host.ipv6 && !host.native);
    let dnats = translations(&host.v6, true);
    let mut listing = listing_of(&host);
    let entries = listing["nftables"].as_array_mut().unwrap();
    let mut handle = 3000;
    let mut rule = |table: &str, chain: &str, expr: Vec<Value>| {
        handle += 1;
        serde_json::json!({"rule": {"family": "ip6", "table": table, "chain": chain,
            "handle": handle, "expr": expr}})
    };
    let (mut raw, mut filter, mut nat) = (Vec::new(), Vec::new(), Vec::new());
    entries.push(serde_json::json!({"table": {"family": "ip6", "name": "raw", "handle": 40}}));
    entries.push(
        serde_json::json!({"chain": {"family": "ip6", "table": "raw",
        "name": "PREROUTING", "handle": 1, "type": "filter", "hook": "prerouting",
        "prio": -300, "policy": "accept"}}),
    );
    for dnat in &dnats {
        let (target, bridge, port) = (&dnat.target, &dnat.bridge, dnat.port);
        let to = matched("==", payload("ip6", "daddr"), target.as_str().into());
        let outside = matched("!=", meta("iifname"), bridge.as_str().into());
        raw.push(format!(
            "-A PREROUTING -d {target}/128 ! -i {bridge} -j DROP"
        ));
        entries.push(rule(
            "raw",
            "PREROUTING",
            vec![
                to.clone(),
                outside.clone(),
                counter(),
                serde_json::json!({"drop": null}),
            ],
        ));
        filter.push(format!(
            "-A DOCKER -d {target}/128 ! -i {bridge} -o {bridge} -p {0} -m {0} --dport {port} -j ACCEPT",
            dnat.protocol
        ));
        entries.push(rule(
            "filter",
            "DOCKER",
            vec![
                to,
                outside,
                matched("==", meta("oifname"), bridge.as_str().into()),
                matched("==", payload(&dnat.protocol, "dport"), port.into()),
                counter(),
                serde_json::json!({"accept": null}),
            ],
        ));
    }
    for (bridge, _, subnet) in BRIDGES {
        let Some(subnet) = subnet else { continue };
        filter.extend([
            format!("-A DOCKER ! -i {bridge} -o {bridge} -j DROP"),
            format!("-A DOCKER-BRIDGE -o {bridge} -j DOCKER"),
            format!("-A DOCKER-FORWARD -i {bridge} -j ACCEPT"),
        ]);
        entries.push(rule(
            "filter",
            "DOCKER",
            vec![
                matched("!=", meta("iifname"), bridge.into()),
                matched("==", meta("oifname"), bridge.into()),
                counter(),
                serde_json::json!({"drop": null}),
            ],
        ));
        entries.push(rule(
            "filter",
            "DOCKER-BRIDGE",
            vec![
                matched("==", meta("oifname"), bridge.into()),
                counter(),
                serde_json::json!({"jump": {"target": "DOCKER"}}),
            ],
        ));
        entries.push(rule(
            "filter",
            "DOCKER-FORWARD",
            vec![
                matched("==", meta("iifname"), bridge.into()),
                counter(),
                serde_json::json!({"accept": null}),
            ],
        ));
        nat.push(format!(
            "-A POSTROUTING -s {subnet} ! -o {bridge} -j MASQUERADE"
        ));
        entries.push(rule(
            "nat",
            "POSTROUTING",
            vec![
                matched("==", payload("ip6", "saddr"), prefix(subnet)),
                matched("!=", meta("oifname"), bridge.into()),
                counter(),
                serde_json::json!({"xt": {"type": "target", "name": "MASQUERADE"}}),
            ],
        ));
    }
    // The raw table, which the capture's IPv6 dump does not have.
    host.v6 = format!(
        "# Generated by ip6tables-save v1.8.11 (nf_tables)\n*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n# Completed\n{}",
        host.v6
    );
    host.v6 = into_table(&host.v6, "raw", &raw);
    host.v6 = into_table(&host.v6, "filter", &filter);
    // Masquerade comes before Tailscale's jump in the listing and the dump.
    let jump = "[0:0] -A POSTROUTING -j ts-postrouting\n";
    host.v6 = host.v6.replace(jump, &format!("{}{jump}", saved(&nat)));
    let ts = entries
        .iter()
        .position(|entry| {
            entry["rule"]["family"] == "ip6"
                && entry["rule"]["chain"] == "POSTROUTING"
                && entry.to_string().contains("ts-postrouting")
        })
        .unwrap();
    let moved = entries.remove(ts);
    entries.push(moved);
    host.listing = Some(listing);
    host
}

/// The host of `model` (iptables rules) with Docker's native nftables backend
/// holding the same publications instead, and no xtables NAT or prerouting
/// rule: with Tailscale's, native DNAT is not certified.
pub(super) fn native(mut model: Host) -> Host {
    let dnats = translations(&model.v4, false)
        .into_iter()
        .chain(translations(&model.v6, true))
        .collect::<Vec<_>>();
    let docker = |line: &str| {
        line.contains("DOCKER")
            || line.contains("br-")
            || line.contains("docker0")
            || line.contains(" -A PREROUTING -d ")
    };
    let strip = |save: &str| {
        let mut dropped = false;
        save.split_inclusive('\n')
            .filter(|line| {
                dropped = match line.trim_end() {
                    "*nat" | "*mangle" => true,
                    "COMMIT" => false,
                    _ => dropped,
                };
                !(docker(line) || (dropped && line.contains(" -A ")))
            })
            .collect::<String>()
            .replace(":FORWARD DROP", ":FORWARD ACCEPT")
    };
    model.v4 = strip(&model.v4);
    model.v6 = strip(&model.v6);
    let mut listing = listing_of(&model);
    let entries = listing["nftables"].as_array_mut().unwrap();
    entries.retain(|entry| {
        let (rule, chain) = (&entry["rule"], &entry["chain"]);
        if chain.is_object() {
            return !chain["name"].as_str().unwrap().starts_with("DOCKER");
        }
        !(rule.is_object()
            && matches!(rule["family"].as_str(), Some("ip" | "ip6"))
            && (matches!(rule["table"].as_str(), Some("raw" | "mangle" | "nat"))
                || docker(&rule.to_string())))
    });
    for entry in entries.iter_mut() {
        if entry["chain"]["table"] == "filter" && entry["chain"]["name"] == "FORWARD" {
            entry["chain"]["policy"] = "accept".into();
        }
    }
    let mut handle = 0;
    for v6 in [false, true] {
        entries.extend(docker_bridges(&dnats, v6, &mut handle));
    }
    model.listing = Some(listing);
    model.native = true;
    model
}

/// The `docker-bridges` table of one family as `nft --json` lists it.
fn docker_bridges(dnats: &[Dnat], v6: bool, handle: &mut u64) -> Vec<Value> {
    let ip = family(v6);
    let bridges = BRIDGES
        .iter()
        .filter_map(|(bridge, v4_subnet, v6_subnet)| {
            let subnet = if v6 { (*v6_subnet)? } else { *v4_subnet };
            Some((*bridge, subnet))
        })
        .collect::<Vec<_>>();
    let mut next = || {
        *handle += 1;
        *handle
    };
    let mut objects = vec![
        serde_json::json!({"table": {"family": ip, "name": "docker-bridges", "handle": next()}}),
    ];
    let maps = [
        ("filter-forward-in-jumps", "filter-forward-in__"),
        ("filter-forward-out-jumps", "filter-forward-out__"),
        ("nat-postrouting-in-jumps", "nat-postrouting-in__"),
        ("nat-postrouting-out-jumps", "nat-postrouting-out__"),
    ];
    for (name, chain) in maps {
        let elements = bridges
            .iter()
            .map(|(bridge, _)| {
                serde_json::json!([bridge, {"jump": {"target": format!("{chain}{bridge}")}}])
            })
            .collect::<Vec<_>>();
        objects.push(serde_json::json!({"map": {"family": ip, "name": name,
            "table": "docker-bridges", "type": "ifname", "handle": next(), "map": "verdict",
            "elem": elements}}));
    }
    let base = [
        ("filter-FORWARD", Some(("filter", "forward", 0))),
        ("nat-OUTPUT", Some(("nat", "output", -100))),
        ("nat-POSTROUTING", Some(("nat", "postrouting", 100))),
        ("nat-PREROUTING", Some(("nat", "prerouting", -100))),
        ("nat-prerouting-and-output", None),
        ("raw-PREROUTING", Some(("filter", "prerouting", -300))),
    ];
    for (name, hooked) in base {
        let mut chain = serde_json::json!({"family": ip, "table": "docker-bridges",
            "name": name, "handle": next()});
        if let Some((kind, hook, priority)) = hooked {
            chain["type"] = kind.into();
            chain["hook"] = hook.into();
            chain["prio"] = priority.into();
            chain["policy"] = "accept".into();
        }
        objects.push(serde_json::json!({"chain": chain}));
    }
    for (_, chain) in maps {
        for (bridge, _) in &bridges {
            objects.push(
                serde_json::json!({"chain": {"family": ip, "table": "docker-bridges",
                "name": format!("{chain}{bridge}"), "handle": next()}}),
            );
        }
    }
    let mut rule = |chain: &str, comment: Option<&str>, expr: Vec<Value>| {
        let mut rule = serde_json::json!({"family": ip, "table": "docker-bridges",
            "chain": chain, "handle": next(), "expr": expr});
        if let Some(comment) = comment {
            rule["comment"] = comment.into();
        }
        serde_json::json!({"rule": rule})
    };
    let vmap = |key: &str, data: &str| serde_json::json!({"vmap": {"key": meta(key), "data": format!("@{data}")}});
    let accept = || serde_json::json!({"accept": null});
    let drop = || serde_json::json!({"drop": null});
    let jump = || serde_json::json!({"jump": {"target": "nat-prerouting-and-output"}});
    let local = || {
        matched(
            "==",
            serde_json::json!({"fib": {"result": "type", "flags": ["daddr"]}}),
            "local".into(),
        )
    };
    let established = || {
        matched(
            "in",
            serde_json::json!({"ct": {"key": "state"}}),
            serde_json::json!(["established", "related"]),
        )
    };
    let loopback = if v6 {
        Value::from("::1")
    } else {
        prefix("127.0.0.0/8")
    };
    objects.extend([
        rule(
            "filter-FORWARD",
            None,
            vec![vmap("oifname", "filter-forward-in-jumps")],
        ),
        rule(
            "filter-FORWARD",
            None,
            vec![vmap("iifname", "filter-forward-out-jumps")],
        ),
        rule(
            "nat-OUTPUT",
            None,
            vec![
                matched("!=", payload(ip, "daddr"), loopback),
                local(),
                counter(),
                jump(),
            ],
        ),
        rule(
            "nat-POSTROUTING",
            None,
            vec![vmap("iifname", "nat-postrouting-out-jumps")],
        ),
        rule(
            "nat-POSTROUTING",
            None,
            vec![vmap("oifname", "nat-postrouting-in-jumps")],
        ),
        rule("nat-PREROUTING", None, vec![local(), counter(), jump()]),
    ]);
    let ours = dnats
        .iter()
        .filter(|dnat| dnat.v6 == v6)
        .collect::<Vec<_>>();
    for dnat in &ours {
        let mut expr = vec![matched("!=", meta("iifname"), dnat.bridge.as_str().into())];
        if dnat.link_local_skip {
            expr.push(not_link_local());
        }
        if let Some(host) = &dnat.host {
            expr.push(matched("==", payload(ip, "daddr"), host.as_str().into()));
        }
        expr.extend([
            matched(
                "==",
                payload(&dnat.protocol, "dport"),
                dnat.host_port.into(),
            ),
            counter(),
            serde_json::json!({"dnat": {"addr": dnat.target, "port": dnat.port}}),
        ]);
        objects.push(rule("nat-prerouting-and-output", Some("DNAT"), expr));
        objects.push(rule(
            "raw-PREROUTING",
            Some("DROP DIRECT ACCESS"),
            vec![
                matched("==", payload(ip, "daddr"), dnat.target.as_str().into()),
                matched("!=", meta("iifname"), dnat.bridge.as_str().into()),
                counter(),
                drop(),
            ],
        ));
    }
    for (bridge, subnet) in &bridges {
        let into = format!("filter-forward-in__{bridge}");
        objects.push(rule(&into, None, vec![established(), counter(), accept()]));
        objects.push(rule(
            &into,
            Some("ICC"),
            vec![
                matched("==", meta("iifname"), (*bridge).into()),
                counter(),
                accept(),
            ],
        ));
        for dnat in ours.iter().filter(|dnat| dnat.bridge == *bridge) {
            objects.push(rule(
                &into,
                None,
                vec![
                    matched("==", payload(ip, "daddr"), dnat.target.as_str().into()),
                    matched("==", payload(&dnat.protocol, "dport"), dnat.port.into()),
                    counter(),
                    accept(),
                ],
            ));
        }
        objects.push(rule(
            &into,
            Some("UNPUBLISHED PORT DROP"),
            vec![counter(), drop()],
        ));
        let out = format!("filter-forward-out__{bridge}");
        objects.push(rule(&out, None, vec![established(), counter(), accept()]));
        objects.push(rule(&out, Some("OUTGOING"), vec![counter(), accept()]));
        objects.push(rule(
            &format!("nat-postrouting-out__{bridge}"),
            Some("MASQUERADE"),
            vec![
                matched("!=", meta("oifname"), (*bridge).into()),
                matched("==", payload(ip, "saddr"), prefix(subnet)),
                counter(),
                serde_json::json!({"masquerade": null}),
            ],
        ));
    }
    objects
}

/// Dual-stack TCP and UDP publications, in Docker's iptables form.
fn iptables() -> Host {
    let mut host = public_proxy(false);
    host.resolver = true;
    let udp = |target: &str, skip: &str| {
        format!(
            "[0:0] -A DOCKER {skip}! -i {APP_BRIDGE} -p udp -m udp --dport 8306 -j DNAT --to-destination {target}:8306\n"
        )
    };
    let after = |save: &str, mark: &str, rule: String| {
        let at = save.find(mark).unwrap() + mark.len();
        format!("{}{rule}{}", &save[..at], &save[at..])
    };
    host.v4 = after(
        &host.v4,
        "--to-destination 172.17.0.2:8203\n",
        udp("172.18.0.6", ""),
    );
    host.v4 = after(
        &host.v4,
        "--dport 8203 -j ACCEPT\n",
        format!(
            "[0:0] -A DOCKER -d 172.18.0.6/32 ! -i {APP_BRIDGE} -o {APP_BRIDGE} -p udp -m udp --dport 8306 -j ACCEPT\n"
        ),
    );
    host.v6 = after(
        &host.v6,
        "--to-destination [fd00:18::2]:8201\n",
        udp("[fd00:18::6]", "! -s fe80::/10 "),
    );
    let mut listing = listing_of(&host);
    let entries = listing["nftables"].as_array_mut().unwrap();
    let published = |v6: bool| {
        let mut expr = vec![matched("!=", meta("iifname"), APP_BRIDGE.into())];
        if v6 {
            expr.insert(0, not_link_local());
        }
        expr.extend([
            matched("==", payload("udp", "dport"), 8306.into()),
            counter(),
            serde_json::json!({"xt": {"type": "target", "name": "DNAT"}}),
        ]);
        expr
    };
    // Where the dumps have it: after the capture's last translation.
    for (v6, handle, after_port) in [(false, 4000, "8203"), (true, 4001, "8201")] {
        let at = entries
            .iter()
            .position(|entry| {
                entry["rule"]["family"] == family(v6)
                    && entry["rule"]["table"] == "nat"
                    && entry["rule"]["chain"] == "DOCKER"
                    && entry.to_string().contains(after_port)
            })
            .unwrap();
        entries.insert(
            at + 1,
            serde_json::json!({"rule": {"family": family(v6), "table": "nat",
                "chain": "DOCKER", "handle": handle, "expr": published(v6)}}),
        );
    }
    let accept = entries
        .iter()
        .rposition(|entry| {
            entry["rule"]["family"] == "ip"
                && entry["rule"]["chain"] == "DOCKER"
                && entry.to_string().contains("8203")
                && entry["rule"]["table"] == "filter"
        })
        .unwrap();
    entries.insert(
        accept + 1,
        serde_json::json!({"rule": {"family": "ip", "table": "filter", "chain": "DOCKER",
        "handle": 4002, "expr": [
            matched("==", payload("ip", "daddr"), "172.18.0.6".into()),
            matched("!=", meta("iifname"), APP_BRIDGE.into()),
            matched("==", meta("oifname"), APP_BRIDGE.into()),
            matched("==", payload("udp", "dport"), 8306.into()),
            counter(),
            {"accept": null}
        ]}}),
    );
    host.listing = Some(listing);
    with_ipv6_rules(host)
}

/// The KVM scenario's shape: a zone with subnets in both families reaching
/// this host and everything published, and public ports.
const CLIENTS: &str = r#"
[zones.clients]
interfaces = ["tailscale0"]
subnets = ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"]

[[rules]]
id = "clients-host"
source = "zone:clients"
destination = "host:self"
protocol = "tcp"
port_scope = "any"
action = "allow"
priority = 12

[[rules]]
id = "clients-published"
source = "zone:clients"
destination = "host:published"
protocol = "tcp"
port_scope = "any"
action = "allow"
priority = 22

[[rules]]
id = "clients-udp"
source = "zone:clients"
destination = "host:published"
protocol = "udp"
port_scope = "any"
action = "allow"
priority = 23

[[rules]]
id = "containers-published"
source = "docker:*"
destination = "host:published"
protocol = "tcp"
port_scope = "any"
action = "allow"
priority = 41
"#;

fn policy() -> String {
    format!("{INTENT}{CLIENTS}{PUBLIC_WEB}")
}

fn in_both_backends() -> [(&'static str, Host); 2] {
    [("iptables", iptables()), ("nftables", native(iptables()))]
}

/// Plan, admission, restore judgement, the later checks of the confirmed
/// plan, and a container recreated elsewhere, on Docker's real dual-stack
/// rules.
#[test]
fn docker_dual_stack_publications_need_no_apply_in_either_backend() {
    let text = policy();
    for (label, host) in in_both_backends() {
        eprintln!("{label}");
        let plan = host.confirmed(&text);
        assert_eq!(host.later_checks(&plan), Vec::<String>::new(), "{label}");
        // Every translation of a published port is verified, both families.
        let operations = plan
            .operations
            .iter()
            .filter_map(|operation| operation.planned_operation.clone())
            .collect::<Vec<_>>();
        let (verified, unverified) =
            crate::nft_apply::verified_published_dnats(&operations, &host.captured(), || {
                host.live_links()
            })
            .unwrap();
        assert_eq!(unverified, Vec::<String>::new(), "{label}");
        for (target, port) in [
            ("fd00:18::2", 8201),
            ("fd00:18::6", 8306),
            ("fd00:18::5", 443),
        ] {
            assert!(
                verified.iter().any(|dnat| dnat.host_port == port
                    && dnat.targets == [target.parse::<IpAddr>().unwrap()]),
                "{label}: {target}: {verified:?}"
            );
        }
    }
}

/// The link-local sources Docker's translation skips are followed: a foreign
/// rule after it that translates them takes them from an allow of every
/// source.
#[test]
fn a_foreign_translation_of_the_link_local_sources_docker_skips_refuses() {
    let text = policy();
    for (label, mut host) in in_both_backends() {
        let mut listing = listing_of(&host);
        listing["nftables"].as_array_mut().unwrap().extend([
            serde_json::json!({"table": {"family": "ip6", "name": "vps_dnat", "handle": 60}}),
            serde_json::json!({"chain": {"family": "ip6", "table": "vps_dnat", "name": "pre",
                "handle": 1, "type": "nat", "hook": "prerouting", "prio": -90,
                "policy": "accept"}}),
            serde_json::json!({"rule": {"family": "ip6", "table": "vps_dnat", "chain": "pre",
            "handle": 2, "expr": [
                matched("==", payload("ip6", "saddr"), prefix("fe80::/10")),
                matched("==", payload("tcp", "dport"), 443.into()),
                {"dnat": {"addr": "2001:db8::99", "port": 443}}
            ]}}),
        ]);
        host.listing = Some(listing);
        let refusals = host.refusals(&text);
        assert!(
            refusals
                .iter()
                .any(|reason| reason.contains("public-web") && reason.contains("2001:db8::99")),
            "{label}: {refusals:?}"
        );
    }
}

/// A foreign IPv6 translation of a published port is still drift, though
/// Docker's own leaves link-local sources to it.
#[test]
fn a_foreign_ipv6_translation_of_a_published_port_still_refuses() {
    let text = policy();
    for (label, mut host) in in_both_backends() {
        let plan = host.confirmed(&text);
        let mut listing = listing_of(&host);
        listing["nftables"].as_array_mut().unwrap().extend([
            serde_json::json!({"table": {"family": "ip6", "name": "vps_dnat", "handle": 60}}),
            serde_json::json!({"chain": {"family": "ip6", "table": "vps_dnat", "name": "pre",
                "handle": 1, "type": "nat", "hook": "prerouting", "prio": -90,
                "policy": "accept"}}),
            serde_json::json!({"rule": {"family": "ip6", "table": "vps_dnat", "chain": "pre",
            "handle": 2, "expr": [
                matched("==", payload("tcp", "dport"), 8201.into()),
                {"dnat": {"addr": "2001:db8::99", "port": 8201}}
            ]}}),
        ]);
        host.listing = Some(listing);
        assert!(!host.later_checks(&plan).is_empty(), "{label}");
        let refusals = host.refusals(&text);
        assert!(
            refusals
                .iter()
                .any(|reason| reason.contains("2001:db8::99")),
            "{label}: {refusals:?}"
        );
    }
}

/// Only Docker's own exclusion, exactly `fe80::/10`, is left to INPUT: any
/// other source exclusion on an IPv6 translation refuses.
#[test]
fn any_other_source_exclusion_of_an_ipv6_translation_refuses() {
    let text = policy();
    for excluded in ["fe80::/64", "fe80::/9", "2001:db8::/32"] {
        for (label, mut host) in in_both_backends() {
            let mut listing = listing_of(&host);
            if label == "iptables" {
                host.v6 = host.v6.replace(
                    "! -s fe80::/10 ! -i br-0a1b2c3d4e5f -p udp",
                    &format!("! -s {excluded} ! -i br-0a1b2c3d4e5f -p udp"),
                );
            }
            let translation = listing["nftables"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|entry| {
                    let text = entry.to_string();
                    entry["rule"]["family"] == "ip6"
                        && text.contains("8306")
                        && text.contains("fe80::")
                })
                .unwrap();
            let source = translation["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|item| item["match"]["left"]["payload"]["field"] == "saddr")
                .unwrap();
            source["match"]["right"] = prefix(excluded);
            host.listing = Some(listing);
            let refusals = host.refusals(&text);
            assert!(
                refusals
                    .iter()
                    .any(|reason| reason.contains("rule clients-udp")),
                "{label} {excluded}: {refusals:?}"
            );
            // The refusal says which translation could not be verified.
            assert!(
                refusals
                    .iter()
                    .any(|reason| reason.starts_with("not verified: ")
                        && reason.contains("udp port 8306 to fd00:18::6")),
                "{label} {excluded}: {refusals:?}"
            );
        }
    }
}

/// A `docker:<id>` allow keeps its requirement: its sources must be proven
/// never link-local, since it has no INPUT half.
#[test]
fn a_named_container_allow_still_needs_sources_that_are_never_link_local() {
    let allow = |source: &str| {
        format!(
            "version = 2\ndefault_action = \"deny\"\n\n[zones.tailnet]\ninterfaces = [\"tailscale0\"]\n\n[zones.tailnet6]\ninterfaces = [\"tailscale0\"]\nsubnets = [\"fd7a:115c:a1e0::/48\"]\n\n[[rules]]\nid = \"web6\"\nsource = \"{source}\"\ndestination = \"docker:web\"\nprotocol = \"tcp\"\nports = [8201]\naction = \"allow\"\npriority = 50\n"
        )
    };
    for (label, host) in in_both_backends() {
        host.admit(&allow("zone:tailnet6"));
        // An interface-only zone has no IPv6 sources to prove.
        let refusals = host.refusals(&allow("zone:tailnet"));
        assert!(
            refusals
                .iter()
                .any(|reason| reason.contains("docker:web") || reason.contains("web6")),
            "{label}: {refusals:?}"
        );
    }
}

/// `host` with a dual-stack `--internal` network, as each backend writes its
/// drops.
fn with_dual_stack_internal_network(mut host: Host) -> Host {
    const BRIDGE: &str = "br-3c4d5e6f7a8b";
    let mut listing = listing_of(&host);
    let entries = listing["nftables"].as_array_mut().unwrap();
    let mut handle = 5000;
    let mut next = || {
        handle += 1;
        handle
    };
    let drop_unless = |key: &str| {
        vec![
            matched("!=", meta(key), BRIDGE.into()),
            counter(),
            serde_json::json!({"drop": null}),
        ]
    };
    for (v6, subnet) in [(false, "10.99.0.0/24"), (true, "fd00:99::/64")] {
        let ip = family(v6);
        if host.native {
            for (chain, map, key) in [
                ("filter-forward-in", "filter-forward-in-jumps", "iifname"),
                ("filter-forward-out", "filter-forward-out-jumps", "oifname"),
            ] {
                let name = format!("{chain}__{BRIDGE}");
                let elements = entries
                    .iter_mut()
                    .find(|entry| entry["map"]["family"] == ip && entry["map"]["name"] == map)
                    .unwrap()["map"]["elem"]
                    .as_array_mut()
                    .unwrap();
                elements.push(serde_json::json!([BRIDGE, {"jump": {"target": name}}]));
                entries.push(serde_json::json!({"chain": {"family": ip,
                    "table": "docker-bridges", "name": name, "handle": next()}}));
                entries.push(serde_json::json!({"rule": {"family": ip,
                    "table": "docker-bridges", "chain": name, "handle": next(),
                    "expr": drop_unless(key)}}));
            }
            continue;
        }
        let rules = [
            (
                format!("! -s {subnet} ! -i {BRIDGE} -o {BRIDGE}"),
                "saddr",
                "iifname",
                "oifname",
            ),
            (
                format!("! -d {subnet} -i {BRIDGE} ! -o {BRIDGE}"),
                "daddr",
                "oifname",
                "iifname",
            ),
        ];
        let mut lines = Vec::new();
        for (words, field, outside, inside) in rules {
            lines.push(format!("-A DOCKER-INTERNAL {words} -j DROP"));
            entries.push(serde_json::json!({"rule": {"family": ip, "table": "filter",
            "chain": "DOCKER-INTERNAL", "handle": next(), "expr": [
                matched("!=", payload(ip, field), prefix(subnet)),
                matched("!=", meta(outside), BRIDGE.into()),
                matched("==", meta(inside), BRIDGE.into()),
                counter(),
                {"drop": null}
            ]}}));
        }
        let save = if v6 { &mut host.v6 } else { &mut host.v4 };
        *save = into_table(save, "filter", &lines);
    }
    host.listing = Some(listing);
    host.foreign_bridge = Some(BRIDGE);
    host
}

/// An `--internal` network created after Apply drops nothing a published
/// allow forwards, in either family or backend.
#[test]
fn a_dual_stack_internal_network_is_not_drift() {
    let text = policy();
    for ((label, host), (_, later)) in in_both_backends().into_iter().zip(in_both_backends()) {
        let plan = host.confirmed(&text);
        let internal = with_dual_stack_internal_network(later);
        assert_eq!(
            internal.later_checks(&plan),
            Vec::<String>::new(),
            "{label}"
        );
        internal.admit(&text);
    }
}

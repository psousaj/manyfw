use crate::{
    Action, DiagnosticCode, ErrorCode, InterfaceSelector, NatAction, NatChain, PortRange,
    PortScope, Protocol, Selector, parse_and_normalize,
};

const V2: &str = r#"
version = 2
default_action = "deny"

[zones.lan]
interfaces = ["eth0"]
subnets = ["192.168.10.0/24"]

[zones.office]
subnets = ["198.51.100.0/24"]

[zones.wan]
interfaces = ["eth1"]

[[rules]]
id = "ssh-lan"
source = "zone:lan"
destination = "host:self"
protocol = "tcp"
ports = [22]
action = "allow"
priority = 10

[[rules]]
id = "web-any"
source = "any"
destination = "host:local-address:2001:DB8::10"
protocol = "tcp"
ports = [443]
action = "allow"
priority = 20

[[rules]]
id = "office-to-backup"
source = "zone:office"
destination = "cidr:10.20.0.5"
protocol = "tcp"
ports = [873]
action = "allow"
priority = 30

[[rules]]
id = "lan-to-wan"
source = "cidr:192.168.10.0/24"
destination = "zone:wan"
protocol = "udp"
port_scope = "any"
action = "deny"
priority = 40

[[rules]]
id = "app-to-host"
source = "docker:app"
destination = "host:self"
protocol = "tcp"
ports = [5432]
action = "allow"
priority = 50

[[rules]]
id = "host-no-smtp"
source = "host:self"
destination = "any"
protocol = "tcp"
ports = [25]
action = "deny"
priority = 60

[[rules]]
id = "host-to-app"
source = "host:local-address:192.0.2.1"
destination = "docker:app"
protocol = "tcp"
ports = [8080]
action = "allow"
priority = 70

[[nat]]
id = "game"
chain = "dstnat"
action = "dnat"
source = "any"
destination = "host:local-address:203.0.113.10"
protocol = "udp"
ports = [27015]
to_address = "10.8.0.2"
to_port = 27015
priority = 10

[[nat]]
id = "vpn-out"
chain = "srcnat"
action = "masquerade"
source = "cidr:10.8.0.0/24"
destination = "zone:wan"
priority = 10

[[nat]]
id = "proxy"
chain = "dstnat"
action = "redirect"
source = "zone:lan"
destination = "host:self"
protocol = "tcp"
ports = ["8000-8010"]
to_port = "9000-9010"
priority = 5
"#;

fn error(input: &str) -> ErrorCode {
    parse_and_normalize(input).unwrap_err().code()
}

fn error_message(input: &str) -> String {
    parse_and_normalize(input).unwrap_err().to_string()
}

/// A minimal v2 document with `body` appended.
fn v2(body: &str) -> String {
    format!(
        "version = 2\ndefault_action = \"deny\"\n\n[zones.lan]\ninterfaces = [\"eth0\"]\n\n[zones.dual]\nsubnets = [\"192.0.2.0/24\", \"2001:db8::/64\"]\n\n{body}"
    )
}

fn rule(source: &str, destination: &str, action: &str) -> String {
    v2(&format!(
        "[[rules]]\nid = \"r\"\nsource = \"{source}\"\ndestination = \"{destination}\"\nprotocol = \"tcp\"\nports = [80]\naction = \"{action}\"\npriority = 1\n"
    ))
}

const DNAT: &str = "[[nat]]\nid = \"n\"\nchain = \"dstnat\"\naction = \"dnat\"\nsource = \"any\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [80]\nto_address = \"10.0.0.2\"\npriority = 1\n";

fn nat(replace: &str, with: &str) -> String {
    assert!(DNAT.contains(replace), "{replace}");
    v2(&DNAT.replace(replace, with))
}

const MASQUERADE: &str = "[[nat]]\nid = \"m\"\nchain = \"srcnat\"\naction = \"masquerade\"\nsource = \"cidr:10.8.0.0/24\"\ndestination = \"any\"\npriority = 1\n";

fn srcnat(replace: &str, with: &str) -> String {
    assert!(MASQUERADE.contains(replace), "{replace}");
    v2(&MASQUERADE.replace(replace, with))
}

#[test]
fn parses_and_normalizes_every_v2_construct() {
    let report = parse_and_normalize(V2).unwrap();
    let policy = &report.policy;
    assert_eq!(policy.version, 2);
    assert_eq!(policy.default_action, Action::Deny);
    assert!(policy.zones["office"].interfaces.is_empty());
    assert_eq!(policy.zones["office"].subnets.len(), 1);
    assert_eq!(
        policy.zones["wan"].interfaces,
        vec![InterfaceSelector::Exact("eth1".into())]
    );
    let rule = |id: &str| policy.rules.iter().find(|rule| rule.id == id).unwrap();
    assert_eq!(rule("ssh-lan").destination, Selector::Host("self".into()));
    assert_eq!(rule("web-any").source, Selector::Any);
    // The local address is stored in canonical form.
    assert_eq!(
        rule("web-any").destination,
        Selector::Host("local-address:2001:db8::10".into())
    );
    assert_eq!(
        rule("office-to-backup").destination,
        Selector::Cidr("10.20.0.5/32".parse().unwrap())
    );
    assert_eq!(rule("lan-to-wan").destination, Selector::Zone("wan".into()));
    assert_eq!(rule("app-to-host").source, Selector::Docker("app".into()));
    assert_eq!(rule("host-no-smtp").destination, Selector::Any);
    assert_eq!(
        rule("host-to-app").source,
        Selector::Host("local-address:192.0.2.1".into())
    );

    // NAT sorts dstnat before srcnat, then by priority.
    let ids = policy
        .nat
        .iter()
        .map(|entry| entry.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["proxy", "game", "vpn-out"]);
    let game = &policy.nat[1];
    assert_eq!(game.chain, NatChain::Dstnat);
    assert_eq!(game.action, NatAction::Dnat);
    assert_eq!(game.source, Selector::Any);
    assert_eq!(game.protocol, Some(Protocol::Udp));
    assert_eq!(game.to_address, Some("10.8.0.2".parse().unwrap()));
    assert_eq!(
        game.to_port,
        Some(PortRange {
            start: 27015,
            end: 27015
        })
    );
    let masquerade = &policy.nat[2];
    assert_eq!(masquerade.action, NatAction::Masquerade);
    assert_eq!(masquerade.protocol, None);
    assert_eq!(masquerade.ports, PortScope::NotApplicable);
    assert_eq!(masquerade.to_address, None);
    let proxy = &policy.nat[0];
    assert_eq!(proxy.action, NatAction::Redirect);
    assert_eq!(
        proxy.to_port,
        Some(PortRange {
            start: 9000,
            end: 9010
        })
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == DiagnosticCode::BroadPortScope)
    );
}

#[test]
fn v2_normalization_is_declaration_order_independent() {
    let first = parse_and_normalize(V2).unwrap();
    let blocks = V2.split("\n[[").collect::<Vec<_>>();
    let mut reordered = blocks[0].to_owned();
    for block in blocks[1..].iter().rev() {
        reordered.push_str("\n[[");
        reordered.push_str(block);
    }
    assert_eq!(parse_and_normalize(&reordered).unwrap(), first);
}

#[test]
fn v2_serialization_round_trips_and_carries_nat() {
    let policy = parse_and_normalize(V2).unwrap().policy;
    let json = serde_json::to_value(&policy).unwrap();
    assert_eq!(json["nat"].as_array().unwrap().len(), 3);
    assert_eq!(json["rules"][1]["source"], "Any");
    let back: crate::NormalizedPolicy = serde_json::from_value(json).unwrap();
    assert_eq!(back, policy);
}

#[test]
fn v1_output_and_errors_are_unchanged() {
    let v1 = "version = 1\ndefault_action = \"deny\"\n";
    let policy = parse_and_normalize(v1).unwrap().policy;
    assert!(policy.nat.is_empty());
    assert_eq!(
        serde_json::to_string(&policy).unwrap(),
        r#"{"version":1,"default_action":"Deny","zones":{},"rules":[]}"#
    );
    // A v1 JSON policy without `nat` still deserializes.
    let back: crate::NormalizedPolicy =
        serde_json::from_str(r#"{"version":1,"default_action":"Deny","zones":{},"rules":[]}"#)
            .unwrap();
    assert_eq!(back, policy);

    // v1 keeps rejecting every v2 construct exactly as before.
    let message = error_message("version = 1\ndefault_action = \"deny\"\nextra = true");
    assert!(!message.contains("`nat`"), "{message}");
    assert_eq!(
        error("version = 1\ndefault_action = \"deny\"\n[[nat]]\nid = \"n\"\n"),
        ErrorCode::InvalidToml
    );
    let v1_rule = |source: &str, destination: &str| {
        format!(
            "version = 1\ndefault_action = \"deny\"\n[zones.lan]\ninterfaces = [\"eth0\"]\n[[rules]]\nid = \"r\"\nsource = \"{source}\"\ndestination = \"{destination}\"\nprotocol = \"tcp\"\nports = [80]\naction = \"allow\"\npriority = 1\n"
        )
    };
    assert_eq!(
        error(&v1_rule("any", "host:self")),
        ErrorCode::InvalidSelector
    );
    assert_eq!(
        error_message(&v1_rule("any", "host:self")),
        "invalid policy (InvalidSelector): selector \"any\" must use a qualified prefix"
    );
    assert_eq!(
        error_message(&v1_rule("zone:lan", "cidr:10.0.0.1")),
        "invalid policy (InvalidSelectorPosition): selector \"10.0.0.1\" is not valid as destination; allowed types: identity:, docker:, host:"
    );
    assert_eq!(
        error(&v1_rule("docker:app", "host:self")),
        ErrorCode::InvalidSelectorPosition
    );
    assert_eq!(
        error(&v1_rule("host:self", "docker:app")),
        ErrorCode::InvalidSelectorPosition
    );
    // A v1 zone still needs interfaces, and v1 keeps `reject` and `[services]`.
    assert_eq!(
        error(
            "version = 1\ndefault_action = \"deny\"\n[zones.office]\nsubnets = [\"192.0.2.0/24\"]\n"
        ),
        ErrorCode::InvalidToml
    );
    assert!(parse_and_normalize("version = 1\ndefault_action = \"reject\"\n").is_ok());
    // v1 keeps any host id unvalidated.
    assert!(parse_and_normalize(&v1_rule("zone:lan", "host:local-address:not-an-ip")).is_ok());
}

#[test]
fn rejects_unsupported_versions() {
    assert_eq!(
        error("version = 3\ndefault_action = \"deny\"\n"),
        ErrorCode::UnsupportedSchema
    );
    assert!(error_message("version = 3\ndefault_action = \"deny\"\n").contains("1 and 2"));
}

#[test]
fn v2_rejects_services_reject_default_and_missing_default() {
    let services = v2(
        "[services.web]\ntarget = \"host:self\"\nallow = [\"lan\"]\nprotocol = \"tcp\"\nports = [80]\npriority = 1\n",
    );
    assert_eq!(error(&services), ErrorCode::UnsupportedSchema);
    assert!(error_message(&services).contains("[services]"));
    assert_eq!(
        error("version = 2\ndefault_action = \"reject\"\n"),
        ErrorCode::InvalidDefaultAction
    );
    assert_eq!(error("version = 2\n"), ErrorCode::MissingField);
    assert_eq!(
        error("version = 2\ndefault_action = \"deny\"\nextra = 1\n"),
        ErrorCode::InvalidToml
    );
}

#[test]
fn v2_zones_need_interfaces_or_subnets() {
    assert_eq!(
        error("version = 2\ndefault_action = \"deny\"\n[zones.empty]\n"),
        ErrorCode::InvalidZone
    );
    assert_eq!(
        error(
            "version = 2\ndefault_action = \"deny\"\n[zones.empty]\ninterfaces = []\nsubnets = []\n"
        ),
        ErrorCode::InvalidZone
    );
    assert_eq!(
        error("version = 2\ndefault_action = \"deny\"\n[zones.bad]\nsubnets = [\"nope\"]\n"),
        ErrorCode::InvalidCidr
    );
    assert_eq!(
        error("version = 2\ndefault_action = \"deny\"\n[zones.bad]\ninterfaces = [\"a/b\"]\n"),
        ErrorCode::InvalidInterface
    );
    assert!(
        parse_and_normalize(
            "version = 2\ndefault_action = \"deny\"\n[zones.ifonly]\ninterfaces = [\"eth0\"]\n"
        )
        .is_ok()
    );
}

#[test]
fn v2_selector_positions() {
    for (source, destination) in [
        ("zone:lan", "zone:dual"),
        ("cidr:192.0.2.0/24", "cidr:198.51.100.0/24"),
        ("identity:x", "identity:y"),
        ("docker:app", "host:self"),
        ("docker:app", "cidr:192.0.2.0/24"),
        ("host:self", "docker:app"),
        ("host:self", "any"),
        ("host:self", "zone:lan"),
        ("any", "host:self"),
        ("any", "docker:app"),
    ] {
        assert!(
            parse_and_normalize(&rule(source, destination, "allow")).is_ok(),
            "{source} -> {destination}"
        );
    }
    for (source, destination) in [
        ("zone:lan", "any"),
        ("any", "any"),
        ("cidr:192.0.2.0/24", "any"),
        ("docker:app", "any"),
        ("identity:x", "any"),
        ("host:self", "host:local-address:192.0.2.1"),
        ("docker:a", "docker:b"),
    ] {
        assert_eq!(
            error(&rule(source, destination, "allow")),
            ErrorCode::InvalidSelectorPosition,
            "{source} -> {destination}"
        );
    }
}

#[test]
fn v2_docker_source_is_allow_only() {
    assert_eq!(
        error(&rule("docker:app", "host:self", "deny")),
        ErrorCode::InvalidAction
    );
    assert_eq!(
        error(&rule("docker:app", "host:self", "reject")),
        ErrorCode::InvalidAction
    );
    assert!(error_message(&rule("docker:app", "host:self", "deny")).contains("allow"));
}

#[test]
fn v2_selector_values() {
    assert_eq!(
        error(&rule("anything", "host:self", "allow")),
        ErrorCode::InvalidSelector
    );
    assert!(error_message(&rule("ANY", "host:self", "allow")).contains("\"any\""));
    for destination in [
        "host:local-address:not-an-ip",
        "host:local-address:0.0.0.0",
        "host:local-address:::",
        "host:local-address:224.0.0.1",
        "host:local-address:192.0.2.0/24",
    ] {
        assert_eq!(
            error(&rule("zone:lan", destination, "allow")),
            ErrorCode::InvalidSelector,
            "{destination}"
        );
    }
    // Other host ids parse; the planner blocks them as unresolved.
    assert!(parse_and_normalize(&rule("zone:lan", "host:local-host", "allow")).is_ok());
    assert_eq!(
        error(&rule("zone:missing", "host:self", "allow")),
        ErrorCode::InvalidSelector
    );
}

#[test]
fn v2_destination_cidr_families() {
    let icmp = |source: &str, destination: &str, protocol: &str| {
        v2(&format!(
            "[[rules]]\nid = \"r\"\nsource = \"{source}\"\ndestination = \"{destination}\"\nprotocol = \"{protocol}\"\naction = \"allow\"\npriority = 1\n"
        ))
    };
    assert_eq!(
        error(&icmp("host:self", "cidr:2001:db8::/64", "icmp")),
        ErrorCode::InvalidProtocol
    );
    assert_eq!(
        error(&icmp("host:self", "cidr:192.0.2.0/24", "icmpv6")),
        ErrorCode::InvalidProtocol
    );
    assert!(parse_and_normalize(&icmp("host:self", "cidr:192.0.2.0/24", "icmp")).is_ok());
    assert_eq!(
        error(&rule("cidr:192.0.2.0/24", "cidr:2001:db8::/64", "allow")),
        ErrorCode::InvalidCidr
    );
}

#[test]
fn v2_rule_analysis_treats_any_as_containing_every_cidr() {
    let conflict = v2(
        "[[rules]]\nid = \"a\"\nsource = \"any\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [80]\naction = \"allow\"\npriority = 1\n\n[[rules]]\nid = \"b\"\nsource = \"cidr:192.0.2.0/24\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [80]\naction = \"deny\"\npriority = 1\n",
    );
    assert_eq!(error(&conflict), ErrorCode::Conflict);
    let redundant = conflict.replace(
        "action = \"deny\"\npriority = 1",
        "action = \"allow\"\npriority = 2",
    );
    let report = parse_and_normalize(&redundant).unwrap();
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == DiagnosticCode::Redundant)
    );
}

#[test]
fn nat_accepts_each_action_shape() {
    for body in [
        DNAT.to_owned(),
        DNAT.replace(
            "to_address = \"10.0.0.2\"\n",
            "to_address = \"10.0.0.2\"\nto_port = 8080\n",
        ),
        DNAT.replace("action = \"dnat\"", "action = \"redirect\"")
            .replace("to_address = \"10.0.0.2\"\n", ""),
        DNAT.replace("action = \"dnat\"", "action = \"redirect\"")
            .replace("to_address = \"10.0.0.2\"\n", "to_port = 3128\n"),
        DNAT.replace(
            "destination = \"host:self\"",
            "destination = \"cidr:203.0.113.0/24\"",
        ),
        DNAT.replace("destination = \"host:self\"", "destination = \"any\""),
        DNAT.replace("source = \"any\"", "source = \"zone:lan\""),
        MASQUERADE.to_owned(),
        MASQUERADE.replace("destination = \"any\"", "destination = \"zone:lan\""),
        MASQUERADE.replace(
            "action = \"masquerade\"",
            "action = \"snat\"\nto_address = \"203.0.113.1\"",
        ),
        MASQUERADE.replace(
            "priority = 1",
            "protocol = \"udp\"\nports = [53]\npriority = 1",
        ),
        MASQUERADE.replace("priority = 1", "protocol = \"icmp\"\npriority = 1"),
    ] {
        let input = v2(&body);
        assert!(parse_and_normalize(&input).is_ok(), "{input}");
    }
}

#[test]
fn nat_requires_its_fields() {
    for field in [
        "id = \"n\"\n",
        "chain = \"dstnat\"\n",
        "action = \"dnat\"\n",
        "source = \"any\"\n",
        "destination = \"host:self\"\n",
        "protocol = \"tcp\"\n",
        "to_address = \"10.0.0.2\"\n",
        "priority = 1\n",
    ] {
        assert_eq!(error(&nat(field, "")), ErrorCode::MissingField, "{field}");
    }
    assert!(error_message(&nat("protocol = \"tcp\"\n", "")).contains("nat[].protocol"));
    assert_eq!(
        error(&srcnat("action = \"masquerade\"", "action = \"snat\"")),
        ErrorCode::MissingField
    );
    assert_eq!(error(&nat("ports = [80]\n", "")), ErrorCode::MissingField);
}

#[test]
fn nat_rejects_invalid_chains_actions_and_ids() {
    for (replace, with, code) in [
        (
            "chain = \"dstnat\"",
            "chain = \"prerouting\"",
            ErrorCode::InvalidNat,
        ),
        (
            "action = \"dnat\"",
            "action = \"snat\"",
            ErrorCode::InvalidNat,
        ),
        (
            "action = \"dnat\"",
            "action = \"masquerade\"",
            ErrorCode::InvalidNat,
        ),
        ("id = \"n\"", "id = \"Bad\"", ErrorCode::InvalidRuleId),
        ("id = \"n\"", "id = \"legacy.n\"", ErrorCode::InvalidRuleId),
        (
            "priority = 1",
            "priority = 1\nextra = 1",
            ErrorCode::InvalidToml,
        ),
        ("priority = 1", "priority = -1", ErrorCode::InvalidToml),
        ("ports = [80]", "ports = [0]", ErrorCode::InvalidPort),
        (
            "ports = [80]",
            "ports = [\"90-80\"]",
            ErrorCode::InvalidPort,
        ),
        ("ports = [80]", "ports = []", ErrorCode::InvalidPort),
        (
            "protocol = \"tcp\"",
            "protocol = \"sctp\"",
            ErrorCode::InvalidProtocol,
        ),
    ] {
        assert_eq!(error(&nat(replace, with)), code, "{with}");
    }
    for (replace, with) in [
        ("action = \"masquerade\"", "action = \"dnat\""),
        ("action = \"masquerade\"", "action = \"redirect\""),
    ] {
        assert_eq!(
            error(&srcnat(replace, with)),
            ErrorCode::InvalidNat,
            "{with}"
        );
    }
}

#[test]
fn nat_selector_positions() {
    for (replace, with) in [
        ("source = \"any\"", "source = \"host:self\""),
        ("source = \"any\"", "source = \"docker:app\""),
        ("source = \"any\"", "source = \"identity:x\""),
        ("destination = \"host:self\"", "destination = \"zone:lan\""),
        (
            "destination = \"host:self\"",
            "destination = \"docker:app\"",
        ),
        (
            "destination = \"host:self\"",
            "destination = \"identity:x\"",
        ),
    ] {
        assert_eq!(
            error(&nat(replace, with)),
            ErrorCode::InvalidSelectorPosition,
            "{with}"
        );
    }
    assert_eq!(
        error(&srcnat(
            "destination = \"any\"",
            "destination = \"host:self\""
        )),
        ErrorCode::InvalidSelectorPosition
    );
}

#[test]
fn nat_is_ipv4_only() {
    for (replace, with) in [
        ("source = \"any\"", "source = \"cidr:2001:db8::/64\""),
        ("source = \"any\"", "source = \"zone:dual\""),
        (
            "destination = \"host:self\"",
            "destination = \"host:local-address:2001:db8::1\"",
        ),
        (
            "destination = \"host:self\"",
            "destination = \"cidr:2001:db8::1\"",
        ),
        ("to_address = \"10.0.0.2\"", "to_address = \"2001:db8::2\""),
    ] {
        let input = nat(replace, with);
        assert_eq!(error(&input), ErrorCode::InvalidNat, "{with}");
        assert!(error_message(&input).contains("IPv4-only"), "{with}");
    }
    let icmpv6 = srcnat("priority = 1", "protocol = \"icmpv6\"\npriority = 1");
    assert_eq!(error(&icmpv6), ErrorCode::InvalidNat);
    assert!(error_message(&icmpv6).contains("IPv4-only"));
}

#[test]
fn nat_validates_protocol_ports_and_targets() {
    for (replace, with) in [
        ("protocol = \"tcp\"", "protocol = \"icmp\""),
        ("ports = [80]", "port_scope = \"any\""),
        ("to_address = \"10.0.0.2\"", "to_address = \"10.0.0.0/24\""),
        ("to_address = \"10.0.0.2\"", "to_address = \"host\""),
        ("to_address = \"10.0.0.2\"", "to_address = \"0.0.0.0\""),
        ("to_address = \"10.0.0.2\"", "to_address = \"127.0.0.1\""),
        ("to_address = \"10.0.0.2\"", "to_address = \"224.0.0.1\""),
        (
            "to_address = \"10.0.0.2\"",
            "to_address = \"255.255.255.255\"",
        ),
        // A to_port range needs one ports range of the same length.
        (
            "to_address = \"10.0.0.2\"",
            "to_address = \"10.0.0.2\"\nto_port = \"8000-8001\"",
        ),
    ] {
        assert_eq!(error(&nat(replace, with)), ErrorCode::InvalidNat, "{with}");
    }
    assert!(
        error_message(&nat(
            "to_address = \"10.0.0.2\"",
            "to_address = \"127.0.0.1\""
        ))
        .contains("redirect")
    );
    let range = DNAT
        .replace("ports = [80]", "ports = [\"8000-8010\"]")
        .replace(
            "to_address = \"10.0.0.2\"",
            "to_address = \"10.0.0.2\"\nto_port = \"9000-9010\"",
        );
    assert!(parse_and_normalize(&v2(&range)).is_ok());
    let two_ranges = range.replace(
        "ports = [\"8000-8010\"]",
        "ports = [\"8000-8005\", \"8007-8011\"]",
    );
    assert_eq!(error(&v2(&two_ranges)), ErrorCode::InvalidNat);
    assert_eq!(
        error(&nat(
            "to_address = \"10.0.0.2\"",
            "to_address = \"10.0.0.2\"\nto_port = 0"
        )),
        ErrorCode::InvalidPort
    );
    let redirect_with_address = DNAT.replace("action = \"dnat\"", "action = \"redirect\"");
    assert_eq!(error(&v2(&redirect_with_address)), ErrorCode::InvalidNat);

    for (replace, with) in [
        ("priority = 1", "to_address = \"203.0.113.1\"\npriority = 1"),
        ("priority = 1", "to_port = 80\npriority = 1"),
    ] {
        assert_eq!(
            error(&srcnat(replace, with)),
            ErrorCode::InvalidNat,
            "{with}"
        );
    }
    let snat_with_port = MASQUERADE.replace(
        "action = \"masquerade\"",
        "action = \"snat\"\nto_address = \"203.0.113.1\"\nto_port = 80",
    );
    assert_eq!(error(&v2(&snat_with_port)), ErrorCode::InvalidNat);
    // Without a protocol a srcnat entry matches everything and takes no ports.
    for with in [
        "ports = [53]\npriority = 1",
        "port_scope = \"any\"\npriority = 1",
    ] {
        assert_eq!(
            error(&srcnat("priority = 1", with)),
            ErrorCode::InvalidPortScope,
            "{with}"
        );
    }
    assert_eq!(
        error(&srcnat("priority = 1", "protocol = \"tcp\"\npriority = 1")),
        ErrorCode::MissingField
    );
}

#[test]
fn nat_ids_share_the_rule_namespace_and_analysis_refuses_ambiguity() {
    let shared = v2(&format!(
        "[[rules]]\nid = \"n\"\nsource = \"any\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [80]\naction = \"allow\"\npriority = 1\n\n{DNAT}"
    ));
    assert_eq!(error(&shared), ErrorCode::DuplicateRuleId);
    assert!(error_message(&shared).contains("share one namespace"));
    let twice = v2(&format!("{DNAT}\n{DNAT}"));
    assert_eq!(error(&twice), ErrorCode::DuplicateRuleId);
    let duplicate = v2(&format!(
        "{DNAT}\n{}",
        DNAT.replace("id = \"n\"", "id = \"n2\"")
    ));
    assert_eq!(error(&duplicate), ErrorCode::DuplicateRule);
    let conflict = v2(&format!(
        "{DNAT}\n{}",
        DNAT.replace("id = \"n\"", "id = \"n2\"")
            .replace("10.0.0.2", "10.0.0.3")
    ));
    assert_eq!(error(&conflict), ErrorCode::Conflict);
    // A masquerade without protocol overlaps a same-priority snat.
    let srcnat_conflict = v2(&format!(
        "{MASQUERADE}\n{}",
        MASQUERADE
            .replace("id = \"m\"", "id = \"m2\"")
            .replace(
                "action = \"masquerade\"",
                "action = \"snat\"\nto_address = \"203.0.113.1\""
            )
            .replace(
                "priority = 1",
                "protocol = \"udp\"\nports = [53]\npriority = 1"
            )
    ));
    assert_eq!(error(&srcnat_conflict), ErrorCode::Conflict);
    // Different priorities, chains, protocols or ports do not conflict.
    for second in [
        DNAT.replace("id = \"n\"", "id = \"n2\"")
            .replace("10.0.0.2", "10.0.0.3")
            .replace("priority = 1", "priority = 2"),
        DNAT.replace("id = \"n\"", "id = \"n2\"")
            .replace("10.0.0.2", "10.0.0.3")
            .replace("ports = [80]", "ports = [81]"),
        DNAT.replace("id = \"n\"", "id = \"n2\"")
            .replace("10.0.0.2", "10.0.0.3")
            .replace("protocol = \"tcp\"", "protocol = \"udp\""),
        MASQUERADE.to_owned(),
    ] {
        let input = v2(&format!("{DNAT}\n{second}"));
        assert!(parse_and_normalize(&input).is_ok(), "{input}");
    }
    // Symbolic selectors overlap unknowably and are reported.
    let symbolic = v2(&format!(
        "{DNAT}\n{}",
        DNAT.replace("id = \"n\"", "id = \"n2\"")
            .replace("source = \"any\"", "source = \"zone:lan\"")
            .replace("priority = 1", "priority = 2")
    ));
    let report = parse_and_normalize(&symbolic).unwrap();
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == DiagnosticCode::UnknownOverlap
            && diagnostic.location.as_deref() == Some("nat[id=\"n\"],nat[id=\"n2\"]")
    }));
}

#[test]
fn migration_diagnostic_targets_v1_only() {
    let v1 = parse_and_normalize("version = 1\ndefault_action = \"deny\"\n")
        .unwrap()
        .policy;
    let diagnostic = crate::migration_diagnostic(&v1).unwrap();
    assert_eq!(diagnostic.code, DiagnosticCode::Migration);
    assert_eq!(diagnostic.severity, crate::Severity::Info);
    assert!(diagnostic.message.contains("version 2"));
    let v2 = parse_and_normalize(V2).unwrap().policy;
    assert!(crate::migration_diagnostic(&v2).is_none());
    // The normalized v1 report itself carries no migration diagnostic.
    assert!(
        parse_and_normalize("version = 1\ndefault_action = \"deny\"\n")
            .unwrap()
            .diagnostics
            .is_empty()
    );
}

#[test]
fn nat_conflicts_compare_effective_port_mappings_on_the_overlap() {
    let entry = |id: &str, ports: &str, to_port: &str, priority: u32| {
        format!(
            "[[nat]]\nid = \"{id}\"\nchain = \"dstnat\"\naction = \"dnat\"\nsource = \"any\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [{ports}]\nto_address = \"10.0.0.2\"\nto_port = {to_port}\npriority = {priority}\n"
        )
    };
    let pair = |left: String, right: String| v2(&format!("{left}\n{right}"));
    // The reviewer's case: the same written `to_port` range maps port 8005
    // to 9005 in one entry and to 9000 in the other.
    for (left, right) in [
        (
            entry("a", "\"8000-8010\"", "\"9000-9010\"", 1),
            entry("b", "\"8005-8015\"", "\"9000-9010\"", 1),
        ),
        // A one-to-one range against a single target port, overlapping on
        // more than the one port where they agree.
        (
            entry("a", "\"8000-8010\"", "\"9000-9010\"", 1),
            entry("b", "\"8004-8006\"", "9005", 1),
        ),
        // Keeping the port against a single target port.
        (
            entry("a", "\"8000-8010\"", "\"8000-8010\"", 1),
            entry("b", "\"8005-8006\"", "9000", 1),
        ),
    ] {
        let input = pair(left, right);
        assert_eq!(error(&input), ErrorCode::Conflict, "{input}");
    }
    for (left, right) in [
        // Different written ranges, the same effective mapping (a shift of
        // 1000) on the overlap 8005-8010.
        (
            entry("a", "\"8000-8010\"", "\"9000-9010\"", 1),
            entry("b", "\"8005-8015\"", "\"9005-9015\"", 1),
        ),
        // A shift and a single port that agree on the one shared port.
        (
            entry("a", "\"8000-8010\"", "\"9000-9010\"", 1),
            entry("b", "8005", "9005", 1),
        ),
        // A kept port written two ways.
        (
            entry("a", "\"8000-8010\"", "\"8000-8010\"", 1),
            entry("b", "\"8005-8006\"", "\"8005-8006\"", 1),
        ),
        // Disjoint ports, or a different priority, never conflict.
        (
            entry("a", "\"8000-8010\"", "\"9000-9010\"", 1),
            entry("b", "\"8011-8015\"", "9000", 1),
        ),
        (
            entry("a", "\"8000-8010\"", "\"9000-9010\"", 1),
            entry("b", "\"8005-8015\"", "\"9000-9010\"", 2),
        ),
    ] {
        let input = pair(left, right);
        assert!(parse_and_normalize(&input).is_ok(), "{input}");
    }
}

#[test]
fn host_local_address_refuses_the_limited_broadcast_address() {
    assert_eq!(
        error(&rule(
            "zone:lan",
            "host:local-address:255.255.255.255",
            "allow"
        )),
        ErrorCode::InvalidSelector
    );
    assert!(
        parse_and_normalize(&rule("zone:lan", "host:local-address:192.0.2.255", "allow")).is_ok()
    );
}

#[test]
fn an_unsupported_version_is_refused_before_its_fields_are_decoded() {
    for input in [
        "version = 3\ndefault_action = \"deny\"\n[[nat]]\nid = \"n\"\n",
        "version = 3\ndefault_action = \"deny\"\nextra = true\n",
        "version = 0\n",
        "version = -1\n[services.x]\n",
    ] {
        assert_eq!(error(input), ErrorCode::UnsupportedSchema, "{input}");
    }
    // A missing or non-integer version keeps v1's errors.
    assert_eq!(
        error("default_action = \"deny\"\n[[nat]]\nid = \"n\"\n"),
        ErrorCode::InvalidToml
    );
    assert_eq!(error("version = \"2\"\n"), ErrorCode::InvalidToml);
    assert_eq!(
        error("default_action = \"deny\"\n"),
        ErrorCode::MissingField
    );
}

#[test]
fn nat_duplicates_compare_effective_translations() {
    let dnat = |id: &str, to_port: &str| {
        format!(
            "[[nat]]\nid = \"{id}\"\nchain = \"dstnat\"\naction = \"dnat\"\nsource = \"any\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [\"8000-8010\"]\nto_address = \"10.0.0.2\"\n{to_port}priority = 1\n"
        )
    };
    // Keeping the port and mapping 8000-8010 one to one onto 8000-8010 are
    // the same translation of the same matches.
    let duplicate = v2(&format!(
        "{}\n{}",
        dnat("keep", ""),
        dnat("mapped", "to_port = \"8000-8010\"\n")
    ));
    assert_eq!(error(&duplicate), ErrorCode::DuplicateRule);
    // A different effective mapping of the same matches is a conflict.
    let conflict = v2(&format!(
        "{}\n{}",
        dnat("keep", ""),
        dnat("shifted", "to_port = \"9000-9010\"\n")
    ));
    assert_eq!(error(&conflict), ErrorCode::Conflict);
}

/// A v2 document with an interface-only tailnet, a subnet-only zone, an
/// interface pattern, and `body`.
fn intent(body: &str) -> String {
    format!(
        "version = 2\ndefault_action = \"deny\"\n\n[zones.tailnet]\ninterfaces = [\"tailscale0\"]\n\n[zones.office]\nsubnets = [\"198.51.100.0/24\"]\n\n[zones.vpns]\ninterfaces = [\"wg*\"]\n\n[zones.everyone]\nsubnets = [\"0.0.0.0/0\"]\n\n[zones.wan]\ninterfaces = [\"eth0\"]\n\n{body}"
    )
}

fn intent_rule(id: &str, source: &str, destination: &str, rest: &str) -> String {
    format!(
        "[[rules]]\nid = \"{id}\"\nsource = \"{source}\"\ndestination = \"{destination}\"\n{rest}"
    )
}

const ANY_TCP: &str =
    "protocol = \"tcp\"\nport_scope = \"any\"\naction = \"allow\"\npriority = 20\n";
const TCP_22: &str = "protocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 20\n";

fn published(source: &str, rest: &str) -> String {
    intent(&intent_rule("p", source, "host:published", rest))
}

#[test]
fn v2_host_published_accepts_named_sources_with_exact_or_any_ports() {
    for source in [
        "zone:tailnet",
        "zone:office",
        "cidr:203.0.113.0/24",
        "docker:*",
    ] {
        parse_and_normalize(&published(source, TCP_22))
            .unwrap_or_else(|error| panic!("{source}: {error}"));
    }
    for rest in [
        ANY_TCP,
        "protocol = \"udp\"\nports = [\"1-65535\"]\naction = \"allow\"\npriority = 20\n",
    ] {
        parse_and_normalize(&published("zone:tailnet", rest)).unwrap();
    }
}

#[test]
fn v2_host_published_refuses_every_symbolic_source() {
    for source in [
        "docker:app",
        "host:self",
        "host:published",
        "zone:vpns",
        "identity:app",
    ] {
        let message = error_message(&published(source, TCP_22));
        assert!(message.contains("Invalid"), "{source}: {message}");
    }
}

/// A source open to the internet is given individually listed ports only,
/// with a warning that names them; a private one keeps ranges and any port.
#[test]
fn v2_a_public_published_source_takes_listed_ports_only() {
    let ports =
        |ports: &str| format!("protocol = \"tcp\"\n{ports}\naction = \"allow\"\npriority = 20\n");
    for source in [
        "any",
        "cidr:0.0.0.0/0",
        "cidr:::/0",
        "cidr:203.0.113.0/24",
        "cidr:2001:db8::/32",
        "cidr:10.0.0.0/7",
        "zone:everyone",
        "zone:office",
    ] {
        for wide in [
            "port_scope = \"any\"",
            "ports = [\"80-81\"]",
            "ports = [443, \"8000-8010\"]",
            "ports = [\"1-65535\"]",
        ] {
            let message = error_message(&published(source, &ports(wide)));
            assert!(
                message.contains("individually listed"),
                "{source} {wide}: {message}"
            );
        }
        // Adjacent listed ports are not a range.
        let report = parse_and_normalize(&published(source, &ports("ports = [81, 80, 443, 80]")))
            .unwrap_or_else(|error| panic!("{source}: {error:?}"));
        assert!(
            report.diagnostics.iter().any(|d| d
                .message
                .contains("tcp port(s) 80, 81, 443 (source ")
                && d.message
                    .contains("reachable from the internet, whoever serves them now or later")),
            "{source}: {:?}",
            report.diagnostics
        );
    }
    for source in [
        "zone:tailnet",
        "cidr:10.0.0.0/8",
        "cidr:192.168.1.0/24",
        "cidr:100.64.0.0/10",
        "cidr:fd00::/8",
        "docker:*",
    ] {
        for wide in ["port_scope = \"any\"", "ports = [\"8000-8010\"]"] {
            let report = parse_and_normalize(&published(source, &ports(wide)))
                .unwrap_or_else(|error| panic!("{source} {wide}: {error:?}"));
            assert!(
                !report
                    .diagnostics
                    .iter()
                    .any(|d| d.message.contains("internet")),
                "{source}: {:?}",
                report.diagnostics
            );
        }
    }
}

#[test]
fn v2_host_published_is_an_allow_of_tcp_or_udp_in_a_destination_only() {
    for rest in [
        "protocol = \"tcp\"\nports = [22]\naction = \"deny\"\npriority = 20\n",
        "protocol = \"tcp\"\nports = [22]\naction = \"reject\"\npriority = 20\n",
        "protocol = \"icmp\"\naction = \"allow\"\npriority = 20\n",
    ] {
        parse_and_normalize(&published("zone:tailnet", rest)).unwrap_err();
    }
    parse_and_normalize(&intent(&intent_rule("p", "host:published", "any", TCP_22))).unwrap_err();
    let nat_to_published = intent(
        "[[nat]]\nid = \"n\"\nchain = \"dstnat\"\naction = \"dnat\"\nsource = \"any\"\ndestination = \"host:published\"\nprotocol = \"tcp\"\nports = [80]\nto_address = \"10.0.0.2\"\npriority = 1\n",
    );
    assert_eq!(error(&nat_to_published), ErrorCode::InvalidSelectorPosition);
}

#[test]
fn v2_any_container_is_an_allow_source_to_this_host() {
    const RANGE: &str =
        "protocol = \"tcp\"\nports = [\"8000-8010\"]\naction = \"allow\"\npriority = 20\n";
    const FULL: &str =
        "protocol = \"tcp\"\nports = [\"1-65535\"]\naction = \"allow\"\npriority = 20\n";
    for destination in ["host:self", "host:published"] {
        for (rest, warned) in [
            (TCP_22, false),
            (RANGE, false),
            (ANY_TCP, true),
            (FULL, true),
        ] {
            let report =
                parse_and_normalize(&intent(&intent_rule("c", "docker:*", destination, rest)))
                    .unwrap_or_else(|error| panic!("{destination} {rest}: {error:?}"));
            assert_eq!(
                report.diagnostics.iter().any(|d| d
                    .message
                    .contains("every container reaches every tcp program")),
                warned,
                "{destination} {rest}: {:?}",
                report.diagnostics
            );
        }
    }
    for (destination, rest) in [
        (
            "host:self",
            "protocol = \"icmp\"\naction = \"allow\"\npriority = 20\n",
        ),
        (
            "host:self",
            "protocol = \"tcp\"\nports = [22]\naction = \"deny\"\npriority = 20\n",
        ),
        ("host:local-address:192.0.2.1", TCP_22),
        ("cidr:192.0.2.0/24", TCP_22),
        ("zone:wan", TCP_22),
        ("docker:app", TCP_22),
        ("docker:*", TCP_22),
        ("any", TCP_22),
    ] {
        parse_and_normalize(&intent(&intent_rule("c", "docker:*", destination, rest)))
            .map(|_| ())
            .expect_err(&format!("{destination} {rest}"));
    }
    // `docker:*` names no destination either.
    parse_and_normalize(&intent(&intent_rule(
        "c",
        "zone:tailnet",
        "docker:*",
        TCP_22,
    )))
    .unwrap_err();
}

fn deny_then_published(deny_source: &str, deny_rest: &str) -> String {
    intent(&format!(
        "{}\n{}",
        intent_rule("d", deny_source, "host:self", deny_rest),
        intent_rule("p", "zone:tailnet", "host:published", ANY_TCP),
    ))
}

#[test]
fn v2_a_deny_to_this_host_that_forwarding_would_bypass_is_refused_or_warned() {
    const DENY: &str = "protocol = \"tcp\"\nports = [22]\naction = \"deny\"\npriority = 10\n";
    for source in ["zone:tailnet", "any"] {
        assert_eq!(
            error(&deny_then_published(source, DENY)),
            ErrorCode::Conflict,
            "{source}"
        );
    }
    // Equal priority is refused too; a later deny is shadowed by the allow.
    let equal = DENY.replace("priority = 10", "priority = 20");
    assert_eq!(
        error(&deny_then_published("zone:tailnet", &equal)),
        ErrorCode::Conflict
    );
    let later = DENY.replace("priority = 10", "priority = 30");
    parse_and_normalize(&deny_then_published("zone:tailnet", &later)).unwrap();
    // Disjoint interfaces never meet; an unknown relation is refused.
    let report = parse_and_normalize(&deny_then_published("zone:wan", DENY)).unwrap();
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("forwarded")),
        "{:?}",
        report.diagnostics
    );
    let message = error_message(&deny_then_published("zone:office", DENY));
    assert!(
        message.contains("Conflict") && message.contains("forwarded"),
        "{message}"
    );
}

/// A deny to an address or zone may name this host, whose addresses `check`
/// does not know: it says so, unless nothing can overlap.
#[test]
fn v2_a_deny_to_a_network_before_a_published_allow_is_warned_by_check() {
    let policy = |source: &str, destination: &str, rest: &str, allow: &str| {
        intent(&format!(
            "{}\n{}",
            intent_rule("d", source, destination, rest),
            intent_rule("p", allow, "host:published", TCP_22),
        ))
    };
    const DENY: &str = "protocol = \"tcp\"\nports = [22]\naction = \"deny\"\npriority = 10\n";
    let warned = |text: String| {
        parse_and_normalize(&text)
            .unwrap_or_else(|error| panic!("{error:?}\n{text}"))
            .diagnostics
            .iter()
            .any(|d| {
                d.code == DiagnosticCode::UnknownOverlap
                    && d.message.contains("an address of this host")
                    && d.message.contains("docker:<id>")
            })
    };
    for destination in ["cidr:203.0.113.10", "cidr:0.0.0.0/0", "cidr:2001:db8::/32"] {
        assert!(
            warned(policy("zone:tailnet", destination, DENY, "zone:tailnet")),
            "{destination}"
        );
        assert!(
            warned(policy("any", destination, DENY, "zone:office")),
            "{destination}"
        );
    }
    // Loopback is never a published destination; disjoint sources, other
    // ports or protocols, a later deny, and a `docker:*` allow, which has no
    // FORWARD rule, are not warned about.
    let other_port = DENY.replace("[22]", "[23]");
    let other_protocol = DENY.replace("tcp", "udp");
    let later = DENY.replace("priority = 10", "priority = 30");
    for text in [
        policy("zone:tailnet", "cidr:127.0.0.0/8", DENY, "zone:tailnet"),
        policy("zone:wan", "cidr:203.0.113.10", DENY, "zone:tailnet"),
        policy(
            "zone:tailnet",
            "cidr:203.0.113.10",
            &other_port,
            "zone:tailnet",
        ),
        policy(
            "zone:tailnet",
            "cidr:203.0.113.10",
            &other_protocol,
            "zone:tailnet",
        ),
        policy("zone:tailnet", "cidr:203.0.113.10", &later, "zone:tailnet"),
        policy("any", "cidr:203.0.113.10", DENY, "docker:*"),
    ] {
        assert!(!warned(text.clone()), "{text}");
    }
}

#[test]
fn v2_overlapping_intent_allows_are_not_reported_as_unknown_overlaps() {
    let report = parse_and_normalize(&intent(&format!(
        "{}\n{}\n{}",
        intent_rule("a", "zone:tailnet", "host:self", ANY_TCP),
        intent_rule("p", "zone:tailnet", "host:published", ANY_TCP),
        intent_rule("c", "docker:*", "host:self", TCP_22),
    )))
    .unwrap();
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::UnknownOverlap),
        "{:?}",
        report.diagnostics
    );
}

#[test]
fn v2_a_spoofable_published_source_is_accepted_with_a_warning() {
    for source in ["zone:office", "cidr:203.0.113.0/24"] {
        let report = parse_and_normalize(&published(source, TCP_22)).unwrap();
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("spoof")),
            "{source}: {:?}",
            report.diagnostics
        );
    }
    let report = parse_and_normalize(&published("zone:tailnet", TCP_22)).unwrap();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
}

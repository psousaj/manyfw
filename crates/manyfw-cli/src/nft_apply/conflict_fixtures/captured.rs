//! The issue #55 allows the KVM suite proved, replayed against the real
//! captures of the same host shapes (`fixtures/conflicts/captured/`; KVM run
//! 47245246082, candidate af6fb0c, Ubuntu 24.04 guest). The SSH peer is the
//! QEMU user-network gateway 10.0.2.2 and the guest address 10.0.2.15
//! (`$SSH_CONNECTION` in `production-recovery.sh`); the host's local sources
//! are the captured `ip -j address` addresses. Each test names the KVM
//! scenario it mirrors and asserts that scenario's refusal text; cases the
//! suite did not run are marked as derived from the capture.

use super::*;

/// A file of one captured shape.
macro_rules! file {
    ($shape:literal, $suffix:literal) => {
        include_str!(concat!("../fixtures/conflicts/captured/", $shape, $suffix))
    };
}

macro_rules! capture {
    ($shape:literal, legacy: $legacy:expr) => {
        Fixture {
            local: &[],
            addresses_json: Some(file!($shape, "-addresses.json")),
            ruleset: file!($shape, "-ruleset.json"),
            v4: Some(file!($shape, "-iptables-save-v4.txt")),
            v6: Some(file!($shape, "-ip6tables-save-v6.txt")),
            legacy_v4: $legacy,
            legacy_tables_v4: Some(file!($shape, "-legacy-tables-v4.txt")),
        }
    };
}

// `docker-iptables-published` is the parent's `DOCKER_IPTABLES`.
const DOCKER_NFTABLES_CAPTURED: Fixture = capture!("docker-nftables-published", legacy: None);
const FOREIGN_INPUT_DROP: Fixture = capture!("foreign-input-drop", legacy: None);
const UFW_DOCKER_CAPTURED: Fixture = capture!("ufw-with-docker-iptables", legacy: None);
const FIREWALLD_DOCKER_CAPTURED: Fixture = capture!("firewalld-with-docker-iptables", legacy: None);
const LEGACY_CAPTURED: Fixture = capture!(
    "legacy-active",
    legacy: Some(file!("legacy-active", "-iptables-legacy-save-v4.txt"))
);

const PEER: &str = "10.0.2.2/32";
const GUEST: &str = "10.0.2.15";

/// Every capture, by shape name, for the measurement.
pub(super) const CAPTURED: [(&str, &Fixture); 6] = [
    ("captured docker-ipt", &DOCKER_IPTABLES),
    ("captured docker-nft", &DOCKER_NFTABLES_CAPTURED),
    ("captured foreign-drop", &FOREIGN_INPUT_DROP),
    ("captured ufw+fwd+dkr", &UFW_DOCKER_CAPTURED),
    ("captured firewalld+dkr", &FIREWALLD_DOCKER_CAPTURED),
    ("captured legacy", &LEGACY_CAPTURED),
];

#[test]
fn captures_are_nf_tables_dumps_of_one_guest() {
    // The dumps are only correlated with the nft listing when the save
    // command is the nf_tables variant; every capture used it.
    for versions in [
        file!("docker-iptables-published", "-save-versions.txt"),
        file!("docker-nftables-published", "-save-versions.txt"),
        file!("foreign-input-drop", "-save-versions.txt"),
        file!("ufw-with-docker-iptables", "-save-versions.txt"),
        file!("firewalld-with-docker-iptables", "-save-versions.txt"),
        file!("legacy-active", "-save-versions.txt"),
    ] {
        assert_eq!(
            versions,
            "iptables-save v1.8.10 (nf_tables)\nip6tables-save v1.8.10 (nf_tables)\n"
        );
    }
    for (_, fixture) in CAPTURED {
        assert!(fixture.ruleset.contains("\"version\": \"1.0.9\""));
        assert!(fixture.addresses().contains(&GUEST.parse().unwrap()));
    }
    // Only the legacy scenario had iptables-legacy tables registered.
    assert_eq!(file!("legacy-active", "-legacy-tables-v4.txt"), "filter\n");
    assert_eq!(
        file!("docker-iptables-published", "-legacy-tables-v4.txt"),
        ""
    );
}

#[test]
fn kvm_docker_iptables_published_port() {
    // issue55_docker_published_allow_applies: tcp/22 from the SSH peer.
    passes(&DOCKER_IPTABLES, &allow(22, PEER, Some(GUEST)));
    // issue55_docker_published_port_allow_refused: the published 18081 is
    // translated to the container ('translates the allowed traffic to').
    let message = refused(
        &DOCKER_IPTABLES,
        &allow(18081, PEER, Some(GUEST)),
        "foreign_drop_conflict",
        &[
            "conflicts with foreign rule table nat chain DOCKER hook Prerouting priority -100",
            "translates the allowed traffic to 172.17.0.2 port 8080",
        ],
    );
    assert!(
        message.contains("translates the allowed traffic to"),
        "{message}"
    );
    // issue55_foreign_drop_refuses_allow, after the foreign table is gone:
    // the same Docker host applies tcp/65436.
    passes(&DOCKER_IPTABLES, &allow(65436, PEER, Some(GUEST)));
}

#[test]
fn kvm_foreign_input_drop() {
    // issue55_foreign_drop_refuses_allow: the foreign inet input chain drops
    // tcp/65436; the allow for it is refused with the KVM text, while the
    // bundle's tcp/22 is not affected.
    let message = refused(
        &FOREIGN_INPUT_DROP,
        &allow(65436, PEER, Some(GUEST)),
        "foreign_drop_conflict",
        &[
            "conflicts with foreign rule table issue55_foreign chain input hook Input priority 0 handle 2",
        ],
    );
    assert!(
        message.contains(
            "conflicts with foreign rule table issue55_foreign chain input hook Input priority 0"
        ),
        "{message}"
    );
    passes(&FOREIGN_INPUT_DROP, &allow(22, PEER, Some(GUEST)));
}

#[test]
fn kvm_ufw_with_docker_iptables() {
    // `apt-get install ufw firewalld` also started firewalld: this capture
    // (and the KVM UFW scenarios) ran with firewalld's table present too.
    assert!(
        UFW_DOCKER_CAPTURED
            .ruleset
            .contains("\"table\": \"firewalld\"")
    );
    // issue55_ufw_permitted_allow_applies.
    passes(&UFW_DOCKER_CAPTURED, &allow(22, PEER, Some(GUEST)));
    // issue55_ufw_dropped_allow_refused: UFW's INPUT drop policy, proven;
    // firewalld's reject behind it is a further possible conflict.
    let message = refused(
        &UFW_DOCKER_CAPTURED,
        &allow(65436, PEER, Some(GUEST)),
        "foreign_drop_conflict",
        &["conflicts with foreign drop policy table filter chain INPUT hook Input priority 0"],
    );
    assert!(
        message.contains(
            "conflicts with foreign drop policy table filter chain INPUT hook Input priority 0"
        ),
        "{message}"
    );
}

#[test]
fn kvm_firewalld_with_docker_iptables() {
    // issue55_firewalld_permitted_allow_applies.
    passes(&FIREWALLD_DOCKER_CAPTURED, &allow(22, PEER, Some(GUEST)));
    // issue55_firewalld_dropped_allow_refused: the KVM needles.
    let message = refused(
        &FIREWALLD_DOCKER_CAPTURED,
        &allow(65436, PEER, Some(GUEST)),
        "foreign_drop_possible_conflict",
        &["table firewalld chain filter_INPUT_POLICIES"],
    );
    for needle in [
        "allow rule issue55-allow may conflict with foreign rule table firewalld chain ",
        " hook Input priority 10 handle ",
        "the foreign rule cannot be fully analyzed, so resolve it in its owning tool before applying",
    ] {
        assert!(message.contains(needle), "{needle}: {message}");
    }
}

#[test]
fn kvm_legacy_active() {
    // legacy_readable_nonconflicting_apply: tcp/65434 from loopback to this
    // host applies beside the legacy drop on 65499.
    passes(&LEGACY_CAPTURED, &allow(65434, "127.0.0.1/32", None));
    // Derived from the capture: that legacy drop refuses an allow for 65499.
    refused(
        &LEGACY_CAPTURED,
        &allow(65499, "127.0.0.1/32", None),
        "foreign_drop_conflict",
        &["table iptables-legacy/filter chain INPUT hook Input priority 0"],
    );
}

#[test]
fn derived_docker_nftables_published_port() {
    // Captured only (Issue #51 stage); the same allows as in iptables mode.
    passes(&DOCKER_NFTABLES_CAPTURED, &allow(22, PEER, Some(GUEST)));
    refused(
        &DOCKER_NFTABLES_CAPTURED,
        &allow(18081, PEER, Some(GUEST)),
        "foreign_drop_conflict",
        &[
            "table docker-bridges chain nat-prerouting-and-output",
            "translates the allowed traffic to 172.17.0.2 port 8080",
        ],
    );
}

#[test]
fn derived_docker_raw_drop_meets_allows_without_a_destination() {
    // A loopback allow that names no destination may be traffic to the
    // container address, which Docker's raw PREROUTING drop discards unless
    // it comes from docker0 (undecided on this path): a possible conflict.
    // Naming this host's address removes it.
    refused(
        &DOCKER_IPTABLES,
        &allow(65434, "127.0.0.1/32", None),
        "foreign_drop_possible_conflict",
        &["table raw chain PREROUTING hook Prerouting priority -300"],
    );
    passes(
        &DOCKER_IPTABLES,
        &allow(65434, "127.0.0.1/32", Some("127.0.0.1")),
    );
}

//! What the harness producers prove live before projecting a fact: the
//! shape of the owned `inet manyfw` table, and an `nft --check` probe of the
//! exact chain and rule constructs a plan needs (which never commits).
//! Shared by `docker-forward-bundle` (#51, #65 stage 2) and
//! `output-deny-bundle` (#65 stage 3). The probe itself is the product's
//! (`manyfw_linux::nft_probe`, #65 stage 6); this module only keeps the
//! producers' call signatures.

use manyfw_linux::nft_probe::{ProbeScope, verify_capabilities};
use std::collections::BTreeSet;

/// Every object of the listing that belongs to `inet manyfw`: the table
/// itself and every object naming it as its table (chains, rules, sets,
/// maps, flowtables, elements, counters, quotas, ...). Kinds other than the
/// table, its chains, and its rules are then refused by
/// [`verify_owned_table`]; none is left out of the check.
pub fn owned_table_objects(ruleset: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({"nftables": ruleset
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry.as_object().is_some_and(|fields| {
                fields.iter().any(|(kind, object)| {
                    object["family"] == "inet"
                        && (object["table"] == "manyfw"
                            || (kind == "table" && object["name"] == "manyfw"))
                })
            })
        })
        .cloned()
        .collect::<Vec<_>>()})
}

/// The chains of a verified `inet manyfw` listing: the marked table, its
/// `input` and `forward` chains at priority -300 and `output` chain at
/// -180 (#65 stage 3), all `policy accept` filter chains on their hooks,
/// and rules with ManyFW's comments. The CLI's own ownership verification
/// checks their expressions.
pub fn verify_owned_table(
    document: &serde_json::Value,
) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let objects = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or("live ManyFW table JSON is malformed")?;
    let mut table_count = 0;
    let mut chain_counts = std::collections::BTreeMap::<&str, usize>::new();
    let mut rule_chains = BTreeSet::new();
    let mut chains = BTreeSet::new();
    for object in objects {
        if object.as_object().is_none_or(|fields| fields.len() != 1) {
            return Err("live ManyFW table contains an ambiguous object".into());
        }
        if let Some(table) = object.get("table") {
            table_count += 1;
            if table["family"] != "inet"
                || table["name"] != "manyfw"
                || table["comment"] != "manyfw-owner-v1"
                || !object_fields_are(table, &["family", "name", "comment", "handle"])
            {
                return Err("live ManyFW table failed ownership verification".into());
            }
        } else if let Some(chain) = object.get("chain") {
            // The nat chains (#65 stage 4) on prerouting at -110 and
            // postrouting at 90.
            let (name, hook, kind, priority) = match chain["name"].as_str() {
                Some("input") => ("input", "input", "filter", -300),
                Some("forward") => ("forward", "forward", "filter", -300),
                Some("output") => ("output", "output", "filter", -180),
                Some("dstnat") => ("dstnat", "prerouting", "nat", -110),
                Some("srcnat") => ("srcnat", "postrouting", "nat", 90),
                _ => return Err("live ManyFW table contains an unrecognized chain".into()),
            };
            *chain_counts.entry(name).or_default() += 1;
            if chain["family"] != "inet"
                || chain["table"] != "manyfw"
                || chain["hook"] != hook
                || chain["type"] != kind
                || chain["prio"].as_i64() != Some(priority)
                || chain["policy"] != "accept"
                || !object_fields_are(
                    chain,
                    &[
                        "family", "table", "name", "type", "hook", "prio", "policy", "handle",
                    ],
                )
            {
                return Err("live ManyFW chain failed ownership verification".into());
            }
            chains.insert(name.to_owned());
        } else if let Some(rule) = object.get("rule") {
            let comment = rule["comment"].as_str().unwrap_or_default();
            // Schema v2 tables (#65 stages 2 and 3) add the invalid drops,
            // the ingress exemptions, forward defaults, and the output
            // chain's accepts.
            let valid = match rule["chain"].as_str() {
                Some("input") => {
                    comment.starts_with("manyfw-rule-v1-")
                        || comment.starts_with("manyfw-default-v1-")
                        || comment.starts_with("manyfw-exception-v1-")
                        || comment == "manyfw-exception-v2-invalid"
                        || comment.starts_with("manyfw-nat-accept-v1-")
                }
                Some("forward") => {
                    comment.starts_with("manyfw-rule-v1-")
                        || comment.starts_with("manyfw-default-v1-")
                        || comment.starts_with("manyfw-exemption-v2-")
                        || comment == "manyfw-forward-exception-v1-established-related"
                        || comment == "manyfw-forward-exception-v2-invalid"
                        || comment.starts_with("manyfw-nat-accept-v1-")
                }
                Some("dstnat" | "srcnat") => comment.starts_with("manyfw-nat-v1-"),
                Some("output") => {
                    comment.starts_with("manyfw-rule-v1-")
                        || comment == "manyfw-output-exception-v1-established-related"
                        || comment == "manyfw-output-exception-v1-loopback"
                }
                _ => false,
            };
            if rule["family"] != "inet"
                || rule["table"] != "manyfw"
                || !valid
                || !object_fields_are(
                    rule,
                    &["family", "table", "chain", "comment", "expr", "handle"],
                )
            {
                return Err("live ManyFW rule failed ownership verification".into());
            }
            rule_chains.insert(rule["chain"].as_str().unwrap_or_default().to_owned());
        } else if let Some(set) = object.get("set") {
            // An owned `docker:` source set (#65 stage 5): its declaration
            // as Apply adds it; its elements are docker-sync's.
            let name = set["name"].as_str().unwrap_or_default();
            let family = manyfw_core::backend::docker_source_set_family(name);
            let expected_type = match family {
                Some(manyfw_core::backend::AddressFamily::Ipv4) => "ipv4_addr",
                Some(manyfw_core::backend::AddressFamily::Ipv6) => "ipv6_addr",
                None => return Err("live ManyFW table contains a set that is not ManyFW's".into()),
            };
            if set["family"] != "inet"
                || set["table"] != "manyfw"
                || set["type"] != expected_type
                // The kernel-enforced element lifetime (chains-v10, kept by v11).
                || set["flags"] != serde_json::json!(["timeout"])
                || set["timeout"]
                    != serde_json::json!(manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS)
                || !object_fields_are(
                    set,
                    &[
                        "family", "table", "name", "type", "handle", "flags", "timeout", "elem",
                    ],
                )
            {
                return Err("live ManyFW set failed ownership verification".into());
            }
        } else if object.get("metainfo").is_none() {
            return Err("live ManyFW table contains an unverified object type".into());
        }
    }
    if table_count != 1
        || chain_counts.get("input") != Some(&1)
        || chain_counts.values().any(|count| *count > 1)
        || !rule_chains.is_subset(&chains)
    {
        return Err("live ManyFW table has an unexpected owned-object shape".into());
    }
    Ok(chains)
}

fn object_fields_are(value: &serde_json::Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.keys().all(|field| allowed.contains(&field.as_str())))
}

/// Runs `nft --check` on the FORWARD/conntrack probe, plus the schema v2
/// constructs (`v2`) and the OUTPUT constructs (`output`, #65 stage 3), then
/// verifies the probe table was never created.
pub fn verify_nft_capabilities(v2: bool, output: bool) -> Result<(), Box<dyn std::error::Error>> {
    verify_nft_capabilities_with(v2, output, false)
}

/// [`verify_nft_capabilities`], plus the NAT constructs (#65 stage 4) with
/// `nat`.
pub fn verify_nft_capabilities_with(
    v2: bool,
    output: bool,
    nat: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    verify_nft_capabilities_for(v2, output, nat, false)
}

/// [`verify_nft_capabilities_with`], plus the `docker:` source constructs
/// (#65 stage 5) with `docker_sources`.
pub fn verify_nft_capabilities_for(
    v2: bool,
    output: bool,
    nat: bool,
    docker_sources: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    verify_capabilities(ProbeScope {
        input: false,
        v2,
        output,
        nat,
        docker_sources,
        published: false,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{owned_table_objects, verify_owned_table};

    /// #65 stage-2 third audit: an object of `inet manyfw` other than its
    /// table, chains, and rules (a named set here) is passed to the owned
    /// table check and refused, before any ownership is projected.
    #[test]
    fn an_unexpected_owned_object_is_refused() {
        let listing = |extra: Vec<serde_json::Value>| {
            let mut entries = vec![
                serde_json::json!({"metainfo":{"version":"1.0.9"}}),
                serde_json::json!({"table":{"family":"inet","name":"manyfw","handle":7,"comment":"manyfw-owner-v1"}}),
                serde_json::json!({"chain":{"family":"inet","table":"manyfw","name":"input","handle":1,"type":"filter","hook":"input","prio":-300,"policy":"accept"}}),
                serde_json::json!({"rule":{"family":"inet","table":"manyfw","chain":"input","handle":2,"comment":"manyfw-default-v1-x","expr":[{"drop":null}]}}),
                // Another table's set of the same name is not ManyFW's.
                serde_json::json!({"set":{"family":"inet","table":"other","name":"allowed","type":"ipv4_addr","handle":3}}),
            ];
            entries.extend(extra);
            serde_json::json!({ "nftables": entries })
        };
        let owned = owned_table_objects(&listing(Vec::new()));
        assert_eq!(owned["nftables"].as_array().unwrap().len(), 3);
        assert!(verify_owned_table(&owned).is_ok());
        for (kind, object) in [
            (
                "set",
                serde_json::json!({"family":"inet","table":"manyfw","name":"allowed","type":"ipv4_addr","handle":9}),
            ),
            (
                "map",
                serde_json::json!({"family":"inet","table":"manyfw","name":"jumps","type":"ifname","map":"verdict","handle":9}),
            ),
            (
                "flowtable",
                serde_json::json!({"family":"inet","table":"manyfw","name":"ft","hook":"ingress","prio":0,"dev":["eth0"],"handle":9}),
            ),
            (
                "element",
                serde_json::json!({"family":"inet","table":"manyfw","name":"allowed","elem":["10.0.0.1"]}),
            ),
        ] {
            let owned = owned_table_objects(&listing(vec![serde_json::json!({ kind: object })]));
            assert_eq!(owned["nftables"].as_array().unwrap().len(), 4, "{kind}");
            let error = verify_owned_table(&owned).unwrap_err();
            // Only ManyFW's own `docker:` source sets (#65 stage 5) are a
            // set it owns; any other set is refused by name.
            let expected = if kind == "set" {
                "a set that is not ManyFW's"
            } else {
                "unverified object type"
            };
            assert!(error.to_string().contains(expected), "{kind}: {error}");
        }
        // An owned `docker:` source set (#65 stage 5), its elements
        // included, is verified as Apply declares it; any other shape of it
        // is refused.
        let source_set = |fields: serde_json::Value| {
            let mut set = serde_json::json!({"family":"inet","table":"manyfw",
                "name":"docker_src_0123456789abcdef_v4_a","type":"ipv4_addr","handle":9,
                "flags":["timeout"],"timeout":30,
                "elem":[{"elem":{"val":"172.30.65.10","timeout":30,"expires":12}}]});
            for (key, value) in fields.as_object().unwrap() {
                set[key] = value.clone();
            }
            owned_table_objects(&listing(vec![serde_json::json!({ "set": set })]))
        };
        assert!(verify_owned_table(&source_set(serde_json::json!({}))).is_ok());
        // Without the timeout flag or value (a chains-v9 declaration).
        for removed in ["flags", "timeout"] {
            let mut set = serde_json::json!({"family":"inet","table":"manyfw",
                "name":"docker_src_0123456789abcdef_v4_a","type":"ipv4_addr","handle":9,
                "flags":["timeout"],"timeout":30});
            set.as_object_mut().unwrap().remove(removed);
            assert!(
                verify_owned_table(&owned_table_objects(&listing(vec![
                    serde_json::json!({ "set": set })
                ])))
                .is_err(),
                "{removed}"
            );
        }
        for bad in [
            serde_json::json!({"type":"ipv6_addr"}),
            serde_json::json!({"flags":["interval"]}),
            serde_json::json!({"flags":["timeout","interval"]}),
            serde_json::json!({"timeout":86400}),
            serde_json::json!({"size":65535}),
            serde_json::json!({"name":"docker_src_0123456789abcdef_v5_a"}),
            // A bare pair base is no set that exists, and a third slot is not a slot.
            serde_json::json!({"name":"docker_src_0123456789abcdef_v4"}),
            serde_json::json!({"name":"docker_src_0123456789abcdef_v4_c"}),
        ] {
            assert!(
                verify_owned_table(&source_set(bad.clone())).is_err(),
                "{bad}"
            );
        }
    }

    /// #65 stage 3: the output chain is verified at -180 only, with its own
    /// rules, and is reported among the owned chains.
    #[test]
    fn the_output_chain_is_verified_at_its_own_priority() {
        let listing = |priority: i64, comment: &str| {
            serde_json::json!({"nftables": [
                {"table":{"family":"inet","name":"manyfw","handle":7,"comment":"manyfw-owner-v1"}},
                {"chain":{"family":"inet","table":"manyfw","name":"input","handle":1,"type":"filter","hook":"input","prio":-300,"policy":"accept"}},
                {"chain":{"family":"inet","table":"manyfw","name":"output","handle":2,"type":"filter","hook":"output","prio":priority,"policy":"accept"}},
                {"rule":{"family":"inet","table":"manyfw","chain":"output","handle":3,"comment":comment,"expr":[{"accept":null}]}}
            ]})
        };
        let chains =
            verify_owned_table(&listing(-180, "manyfw-output-exception-v1-loopback")).unwrap();
        assert!(chains.contains("output") && chains.contains("input"));
        assert!(verify_owned_table(&listing(-300, "manyfw-output-exception-v1-loopback")).is_err());
        assert!(verify_owned_table(&listing(-180, "manyfw-exemption-v2-x")).is_err());
    }

    /// #65 stage 4: the nat chains are verified at their own hooks and
    /// priorities, with their own rules only.
    #[test]
    fn the_nat_chains_are_verified_at_their_hooks_and_priorities() {
        let listing = |name: &str, hook: &str, priority: i64, comment: &str| {
            serde_json::json!({"nftables": [
                {"table":{"family":"inet","name":"manyfw","handle":7,"comment":"manyfw-owner-v1"}},
                {"chain":{"family":"inet","table":"manyfw","name":"input","handle":1,"type":"filter","hook":"input","prio":-300,"policy":"accept"}},
                {"chain":{"family":"inet","table":"manyfw","name":name,"handle":2,"type":"nat","hook":hook,"prio":priority,"policy":"accept"}},
                {"rule":{"family":"inet","table":"manyfw","chain":name,"handle":3,"comment":comment,"expr":[{"masquerade":null}]}}
            ]})
        };
        let chains =
            verify_owned_table(&listing("srcnat", "postrouting", 90, "manyfw-nat-v1-x")).unwrap();
        assert!(chains.contains("srcnat"));
        verify_owned_table(&listing("dstnat", "prerouting", -110, "manyfw-nat-v1-x")).unwrap();
        assert!(
            verify_owned_table(&listing("dstnat", "prerouting", -100, "manyfw-nat-v1-x")).is_err()
        );
        assert!(
            verify_owned_table(&listing("dstnat", "postrouting", -110, "manyfw-nat-v1-x")).is_err()
        );
        assert!(
            verify_owned_table(&listing("srcnat", "postrouting", 90, "manyfw-rule-v1-x")).is_err()
        );
    }
}

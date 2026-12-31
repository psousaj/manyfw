use std::process::Command;

#[test]
fn apply_requires_explicit_experimental_opt_in_before_reading_plan() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["apply", "--file", "/not-read-before-opt-in.json"])
        .output()
        .expect("run manyfw apply");
    assert!(!output.status.success());
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["status"], "error");
    assert!(
        diagnostic["diagnostic"]
            .as_str()
            .unwrap()
            .contains("--experimental")
    );
}

#[test]
fn check_reports_valid_policy_and_exits_zero() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["check", "--file", "../../examples/manyfw.toml"])
        .output()
        .expect("run manyfw check");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Valid schema v1 — 2 zones, 3 rules"));
}

#[test]
fn check_reports_invalid_policy_and_exits_nonzero() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "check",
            "--file",
            "../../examples/invalid/unknown-zone.toml",
        ])
        .output()
        .expect("run manyfw check");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("InvalidSelector"));
    assert!(stderr.contains("unknown zone"));
}

#[test]
fn check_reports_warnings_and_still_exits_zero() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "check",
            "--file",
            "../../examples/warnings/broad-ports.toml",
        ])
        .output()
        .expect("run manyfw check");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Warning BroadPortScope"));
    assert!(stdout.contains("rules[id=\"admin-vpn\"].port_scope"));
    assert!(stdout.contains("[rules: admin-vpn]"));
}

#[test]
fn plan_prints_normalized_rules_in_priority_order() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["plan", "--file", "../../examples/manyfw.toml"])
        .output()
        .expect("run manyfw plan");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lan = stdout.find("rule postgres-lan").expect("lan rule");
    let tailscale = stdout
        .find("rule postgres-tailscale")
        .expect("tailscale rule");
    assert!(lan < tailscale);
    assert!(stdout.contains("PREVIEW ONLY"));
    assert!(stdout.contains("priority=100"));
    assert!(stdout.contains("ports=5432"));
    assert!(stdout.contains("action=allow"));
    assert!(stdout.contains("managed INPUT default-deny exceptions:"));
    assert!(!stdout.contains("Zone("));
}

#[test]
fn check_reports_legacy_migration_requirements() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "check",
            "--file",
            "../../examples/invalid/migration-required.toml",
        ])
        .output()
        .expect("run manyfw check");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("LegacyMigrationRequired"));
    assert!(stderr.contains("suggested equivalent"));
}

#[test]
fn check_reports_missing_default_unknown_fields_and_conflicts() {
    for (file, code) in [
        (
            "../../examples/invalid/missing-default.toml",
            "MissingField",
        ),
        ("../../examples/invalid/unknown-field.toml", "InvalidToml"),
        ("../../examples/invalid/conflict.toml", "Conflict"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
            .args(["check", "--file", file])
            .output()
            .expect("run manyfw check");
        assert!(!output.status.success(), "{file} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(code), "{file}: {stderr}");
    }
}

#[test]
fn audit_emits_a_valid_report_and_exits_zero() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "audit",
            "--file",
            "../../examples/manyfw.toml",
            "--snapshot",
            "../../examples/empty-snapshot.json",
            "--format",
            "json",
        ])
        .output()
        .expect("run manyfw audit");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"version\": 1"));
    assert!(!stdout.contains("Safe"));
}

#[test]
fn audit_partial_report_is_successful_and_human_output_is_readable() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "audit",
            "--file",
            "../../examples/manyfw.toml",
            "--snapshot",
            "../../examples/partial-snapshot.json",
            "--format",
            "human",
        ])
        .output()
        .expect("run manyfw audit");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ManyFW audit report v1"));
    assert!(stdout.contains("READ-ONLY"));
    assert!(stdout.contains("IncompleteObservation"));
    assert!(stdout.contains("Unknown"));
    assert!(stdout.contains("unavailable"));
}

#[test]
fn audit_snapshot_failure_is_a_command_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "audit",
            "--file",
            "../../examples/manyfw.toml",
            "--snapshot",
            "../../examples/does-not-exist.json",
        ])
        .output()
        .expect("run manyfw audit");
    assert!(!output.status.success());
}

#[test]
fn explain_unresolved_service_is_explicit_and_versioned() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "explain",
            "missing",
            "--file",
            "../../examples/manyfw.toml",
            "--snapshot",
            "../../examples/empty-snapshot.json",
            "--format",
            "json",
        ])
        .output()
        .expect("run manyfw explain");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"version\": 4"));
    assert!(stdout.contains("\"outcome\": \"unresolved_identity\""));
    assert!(stdout.contains("external reachability"));
    assert!(!stdout.contains("SAFE"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("did not resolve"));
}

#[test]
fn explain_ambiguous_selector_emits_candidates_and_fails() {
    let mut snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../examples/empty-snapshot.json")).unwrap();
    snapshot["docker"]["containers"] = serde_json::json!([
        {"logical_identity":{"value":"docker:team-a/api","source":"ComposeLabels"},"instance":{"id":"instance-a","replica_key":"api-a"},"lifecycle":"Running","operational_status":"Running","network_mode":"Bridge","configured_publications":[],"observed_endpoints":[]},
        {"logical_identity":{"value":"docker:team-b/api","source":"ComposeLabels"},"instance":{"id":"instance-b","replica_key":"api-b"},"lifecycle":"Running","operational_status":"Running","network_mode":"Bridge","configured_publications":[],"observed_endpoints":[]}
    ]);
    let snapshot_path =
        std::env::temp_dir().join(format!("manyfw-ambiguous-{}.json", std::process::id()));
    std::fs::write(&snapshot_path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "explain",
            "api",
            "--file",
            "../../examples/manyfw.toml",
            "--snapshot",
        ])
        .arg(&snapshot_path)
        .args(["--format", "json"])
        .output()
        .expect("run manyfw explain");
    let _ = std::fs::remove_file(snapshot_path);
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ambiguous_identity"));
    assert!(stdout.contains("docker:team-a/api"));
    assert!(stdout.contains("docker:team-b/api"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("ambiguous service selector"));
}

#[test]
fn explain_rejects_unknown_format() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "explain",
            "missing",
            "--file",
            "../../examples/manyfw.toml",
            "--snapshot",
            "../../examples/empty-snapshot.json",
            "--format",
            "yaml",
        ])
        .output()
        .expect("run manyfw explain");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid value 'yaml'"), "{stderr}");
    assert!(stderr.contains("auto, human, json"), "{stderr}");
}

#[test]
fn policy_commands_require_an_explicit_file() {
    for args in [
        vec!["check"],
        vec!["plan"],
        vec!["audit", "--snapshot", "../../examples/empty-snapshot.json"],
        vec![
            "explain",
            "missing",
            "--snapshot",
            "../../examples/empty-snapshot.json",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
            .args(&args)
            .output()
            .expect("run manyfw");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--file"), "{args:?}: {stderr}");
    }
}

#[test]
fn plan_summary_supports_json_format() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "plan",
            "-f",
            "../../examples/manyfw.toml",
            "-F",
            "json",
            "--color",
            "always",
        ])
        .output()
        .expect("run manyfw plan");
    assert!(output.status.success());
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["kind"], "policy_summary");
    assert_eq!(summary["executable"], false);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("\u{1b}["));
}

#[test]
fn plan_input_emits_a_bundle_without_privilege_and_keeps_the_legacy_alias() {
    let policy = manyfw_core::parse_and_normalize(include_str!("../../../examples/manyfw.toml"))
        .unwrap()
        .policy;
    let input = manyfw_core::backend::PlannerInput {
        policy,
        observation: manyfw_core::fixtures::empty_snapshot(),
        backend: manyfw_core::backend::BackendCapabilityObservation {
            observation: manyfw_core::backend::BackendObservation {
                backend: manyfw_core::backend::BackendKind::Nftables,
                mode: manyfw_core::backend::BackendMode::NativeNftables,
                identity: "nft".into(),
                version: None,
                generation: 1,
                hooks: Vec::new(),
                resources: Vec::new(),
                rules: Vec::new(),
                ruleset: None,
                limitations: Vec::new(),
                owned_table: None,
                hooks_without_foreign_chains: Vec::new(),
            },
            capabilities: manyfw_core::fixtures::capabilities(
                manyfw_core::backend::CapabilityState::Supported,
            ),
            family_limitations: Default::default(),
            nft_runtime: Some(manyfw_core::fixtures::healthy_nft_runtime()),
        },
    };
    let path = std::env::temp_dir().join(format!("manyfw-plan-input-{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
    let mut outputs = Vec::new();
    for flag in ["--input", "--diagnostic-input"] {
        let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
            .args(["plan", flag])
            .arg(&path)
            .output()
            .expect("run manyfw plan");
        assert!(
            output.status.success(),
            "{flag}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        outputs.push(output.stdout);
    }
    let _ = std::fs::remove_file(&path);
    assert_eq!(outputs[0], outputs[1]);
    let bundle: serde_json::Value = serde_json::from_slice(&outputs[0]).unwrap();
    assert!(bundle.get("input").is_some() && bundle.get("plan").is_some());
    assert!(bundle.get("owned_state_binding").is_none());
}

#[test]
fn recover_requires_exactly_one_mode() {
    for args in [
        vec!["recover"],
        vec!["recover", "--watch", "--rollback", "x"],
        vec!["recover", "--watch", "--boot-restore"],
        vec!["recover", "--boot-restore", "--rollback", "x"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
            .args(&args)
            .output()
            .expect("run manyfw recover");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn recover_help_states_what_a_boot_restore_may_change() {
    let help = run_manyfw(&["recover", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("--boot-restore"), "{help}");
    assert!(help.contains("exclusive create"), "{help}");
}

/// The help of `enable` and `disable` needs no root and says what they change.
#[test]
fn enable_and_disable_help_state_what_they_change() {
    let help = |command: &str| {
        let output = run_manyfw(&[command, "--help"]);
        assert_eq!(output.status.code(), Some(0), "{command}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let enable = help("enable");
    assert!(enable.contains("manyfw-restore"), "{enable}");
    assert!(enable.contains("next boot"), "{enable}");
    assert!(enable.contains("does not change inet manyfw"), "{enable}");
    let disable = help("disable");
    assert!(
        disable.contains("only the verified inet manyfw"),
        "{disable}"
    );
    assert!(disable.contains("opens the host"), "{disable}");
}

#[test]
fn status_help_states_that_unknown_is_never_healthy() {
    let help = run_manyfw(&["status", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("--format"), "{help}");
    assert!(help.contains("never healthy"), "{help}");
    assert!(help.contains("changes nothing"), "{help}");
}

/// `docker-sync` (#65 stage 5) takes `--watch` (the service) and nothing
/// else (there is no `--flush`: nothing deletes its elements), and only as
/// root (any host: the owner decision of 2026-12-09 removed the guest
/// requirement): as an ordinary user it refuses before reading Docker or
/// nftables. This test runs the refusals only as an ordinary user.
#[test]
fn docker_sync_requires_watch_and_the_enforcement_environment_and_has_no_flush() {
    // `--watch` is required, and `--flush` (the deletion mode of earlier
    // builds) does not exist: nothing deletes these elements.
    for args in [
        vec!["docker-sync"],
        vec!["docker-sync", "--flush"],
        vec!["docker-sync", "--watch", "--flush"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
            .args(&args)
            .output()
            .expect("run manyfw docker-sync");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
    // The help states the contract: only creates, no flush.
    let help = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["docker-sync", "--help"])
        .output()
        .expect("run manyfw docker-sync --help");
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("only ever"), "{help}");
    assert!(help.contains("CREATES"), "{help}");
    assert!(!help.contains("ADDS"), "{help}");
    assert!(help.contains("deletes, updates, or flushes"), "{help}");
    assert!(!help.contains("--flush  "), "{help}");
    // SAFETY: geteuid reads the calling process' effective UID.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["docker-sync", "--watch"])
        .output()
        .expect("run manyfw docker-sync");
    assert_eq!(output.status.code(), Some(1));
    // The structured diagnostic is the last line; a refused start may log a
    // line or two before it.
    let stderr = String::from_utf8_lossy(&output.stderr);
    let last = stderr.lines().last().unwrap_or_default();
    let diagnostic: serde_json::Value =
        serde_json::from_str(last).unwrap_or_else(|error| panic!("{error}: {stderr}"));
    assert_eq!(diagnostic["status"], "error");
    assert_eq!(diagnostic["stage"], "docker_sync");
}

#[test]
fn apply_dry_run_refuses_without_opt_in_as_structured_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["apply", "--dry-run", "-f", "/not-read-before-opt-in.json"])
        .output()
        .expect("run manyfw apply --dry-run");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["status"], "error");
    assert_eq!(diagnostic["stage"], "apply_dry_run");
    let message = diagnostic["diagnostic"].as_str().unwrap();
    assert!(message.contains("experimental_opt_in"), "{message}");
    assert!(message.contains("--experimental"), "{message}");
}

#[test]
#[cfg(target_os = "linux")]
fn discover_writes_a_versioned_snapshot_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["discover", "--output", "-", "--color", "always"])
        .output()
        .expect("run manyfw discover");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let snapshot: manyfw_core::snapshot::ObservationSnapshot =
        serde_json::from_slice(&output.stdout).expect("valid observation snapshot JSON");
    assert_eq!(
        snapshot.version(),
        manyfw_core::snapshot::OBSERVATION_SNAPSHOT_VERSION
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Safe"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("\u{1b}["));
}

#[test]
#[cfg(target_os = "linux")]
fn discover_supports_a_human_report_for_terminal_use() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "discover", "--output", "-", "--format", "human", "--color", "never",
        ])
        .output()
        .expect("run manyfw discover");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ManyFW discovery snapshot v1"));
    assert!(stdout.contains("Docker"));
    assert!(stdout.contains("Host network"));
    assert!(!stdout.trim_start().starts_with('{'));
    assert!(!stdout.contains("\u{1b}["));
}

#[test]
#[cfg(target_os = "linux")]
fn discover_can_force_color_in_captured_terminal_output() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "discover", "--output", "-", "--format", "human", "--color", "always",
        ])
        .output()
        .expect("run manyfw discover");

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("\u{1b}["));
}

#[test]
#[cfg(target_os = "linux")]
fn discover_human_output_is_concise_by_default_and_verbose_on_request() {
    let summary = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "discover", "--output", "-", "--format", "human", "--color", "never",
        ])
        .output()
        .expect("run summary discovery");
    let summary = String::from_utf8_lossy(&summary.stdout);
    assert!(summary.contains("interfaces:"));
    assert!(!summary.contains("    route "));

    let details = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "discover",
            "--output",
            "-",
            "--format",
            "human",
            "--color",
            "never",
            "--verbose",
        ])
        .output()
        .expect("run detailed discovery");
    assert!(
        details.status.success(),
        "{}",
        String::from_utf8_lossy(&details.stderr)
    );
    let details = String::from_utf8_lossy(&details.stdout);
    assert!(details.contains("ManyFW discovery snapshot v1"));
}

#[test]
#[cfg(target_os = "linux")]
fn discover_keeps_json_as_the_non_terminal_default() {
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["discover", "--output", "-", "--color", "always"])
        .output()
        .expect("run manyfw discover");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let snapshot: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("discovery JSON for non-terminal output");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("\u{1b}["));
    assert_eq!(snapshot["version"], 1);
    assert!(snapshot.get("docker").is_some());
    assert!(snapshot.get("host").is_some());
}

#[test]
fn discover_rejects_human_format_for_snapshot_files() {
    let target = std::env::temp_dir().join(format!("manyfw-human-{}.json", std::process::id()));
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["discover", "--output"])
        .arg(&target)
        .args(["--format", "human"])
        .output()
        .expect("run manyfw discover");

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("only supported on stdout"));
    assert!(!target.exists());
}

#[test]
fn global_color_option_styles_check_and_plan_output() {
    for args in [
        vec![
            "check",
            "--file",
            "../../examples/manyfw.toml",
            "--color",
            "always",
        ],
        vec![
            "plan",
            "--file",
            "../../examples/manyfw.toml",
            "--color",
            "always",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
            .args(args)
            .output()
            .expect("run human-readable command");
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("\u{1b}["),
            "command output was not colorized"
        );
    }
}

#[test]
fn global_color_option_styles_audit_and_explain_human_output() {
    let audit = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "audit",
            "--file",
            "../../examples/manyfw.toml",
            "--snapshot",
            "../../examples/partial-snapshot.json",
            "--format",
            "human",
            "--color",
            "always",
        ])
        .output()
        .expect("run manyfw audit");
    assert!(audit.status.success());
    let audit_stdout = String::from_utf8_lossy(&audit.stdout);
    assert!(audit_stdout.contains("\u{1b}["));
    assert!(audit_stdout.contains("Summary:"));
    assert!(audit_stdout.contains("\u{1b}[33mUnknown\u{1b}[0m: 1"));
    assert!(!audit_stdout.contains("ObservedExposure"));
    assert!(!audit_stdout.contains("Critical"));

    let explain = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args([
            "explain",
            "missing",
            "--file",
            "../../examples/manyfw.toml",
            "--snapshot",
            "../../examples/empty-snapshot.json",
            "--format",
            "human",
            "--color",
            "always",
        ])
        .output()
        .expect("run manyfw explain");
    assert!(!explain.status.success());
    let explain_stdout = String::from_utf8_lossy(&explain.stdout);
    assert!(explain_stdout.contains("\u{1b}["));
    assert!(explain_stdout.contains("Summary:"));
    assert!(explain_stdout.contains("runtime unknown"));
}

fn run_manyfw(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(args)
        .output()
        .expect("run manyfw")
}

#[test]
fn check_accepts_the_v2_example_without_a_migration_notice() {
    let output = run_manyfw(&["check", "--file", "../../examples/manyfw-v2.toml"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Valid schema v2 — 3 zones, 5 rules, 2 NAT entries"),
        "{stdout}"
    );
    assert!(!stdout.contains("Migration"), "{stdout}");
}

#[test]
fn check_accepts_the_published_example_and_names_its_public_ports() {
    let output = run_manyfw(&["check", "--file", "../../examples/manyfw-published.toml"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(
            "rule public-web: tcp port(s) 80, 443 (source any) are reachable from the internet, whoever serves them now or later"
        ),
        "{stdout}"
    );
}

#[test]
fn check_points_v1_policies_to_v2_with_an_info_diagnostic() {
    let output = run_manyfw(&["check", "--file", "../../examples/manyfw.toml"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().unwrap();
    assert_eq!(first_line, "Valid schema v1 — 2 zones, 3 rules");
    let migration = stdout
        .lines()
        .find(|line| line.starts_with("Info Migration: "))
        .expect("migration diagnostic");
    assert!(migration.contains("version 2"), "{migration}");
    assert!(migration.ends_with("(version)"), "{migration}");
}

#[test]
fn check_rejects_the_invalid_v2_examples() {
    for (file, code) in [
        (
            "../../examples/invalid/v2-docker-source-deny.toml",
            "InvalidAction",
        ),
        (
            "../../examples/invalid/v2-any-destination.toml",
            "InvalidSelectorPosition",
        ),
        ("../../examples/invalid/v2-nat-ipv6.toml", "InvalidNat"),
        (
            "../../examples/invalid/v2-services.toml",
            "UnsupportedSchema",
        ),
    ] {
        let output = run_manyfw(&["check", "--file", file]);
        assert_eq!(output.status.code(), Some(1), "{file}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(code), "{file}: {stderr}");
    }
}

#[test]
fn plan_summary_shows_v2_rules_and_nat() {
    let output = run_manyfw(&["plan", "-f", "../../examples/manyfw-v2.toml", "-F", "human"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PREVIEW ONLY"));
    assert!(stdout.contains("plan --file <POLICY> --observe` (root) plans it against this host"));
    assert!(!stdout.contains("validated only"));
    assert!(stdout.contains("any -> host:local-address:203.0.113.10 TCP ports=443"));
    assert!(stdout.contains("host:self -> any TCP ports=25 action=deny"));
    assert!(stdout.contains(
        "nat  game                         priority=10    dstnat dnat any -> host:local-address:203.0.113.10 UDP ports=27015 to=10.8.0.2 to_port=27015"
    ), "{stdout}");
    assert!(stdout.contains("srcnat masquerade cidr:10.8.0.0/24 -> zone:wan any protocol"));

    let output = run_manyfw(&["plan", "-f", "../../examples/manyfw-v2.toml", "-F", "json"]);
    assert!(output.status.success());
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["executable"], false);
    assert_eq!(summary["policy"]["version"], 2);
    assert_eq!(summary["policy"]["nat"].as_array().unwrap().len(), 2);
    assert_eq!(summary["policy"]["nat"][0]["to_address"], "10.8.0.2");
}

#[test]
fn plan_summary_json_is_unchanged_for_v1() {
    let output = run_manyfw(&["plan", "-f", "../../examples/manyfw.toml", "-F", "json"]);
    assert!(output.status.success());
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let policy = summary["policy"].as_object().unwrap();
    assert_eq!(
        policy.keys().map(String::as_str).collect::<Vec<_>>(),
        ["default_action", "rules", "version", "zones"]
    );
    // The migration notice belongs to `check` only.
    assert!(
        summary["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .all(|diagnostic| diagnostic["code"] != "Migration")
    );
}

#[test]
fn plan_input_blocks_no_v2_shape_as_not_yet_supported() {
    let policy = manyfw_core::parse_and_normalize(include_str!("../../../examples/manyfw-v2.toml"))
        .unwrap()
        .policy;
    let input = manyfw_core::backend::PlannerInput {
        policy,
        observation: manyfw_core::fixtures::empty_snapshot(),
        backend: manyfw_core::backend::BackendCapabilityObservation {
            observation: manyfw_core::backend::BackendObservation {
                backend: manyfw_core::backend::BackendKind::Nftables,
                mode: manyfw_core::backend::BackendMode::NativeNftables,
                identity: "nft".into(),
                version: None,
                generation: 1,
                hooks: Vec::new(),
                resources: Vec::new(),
                rules: Vec::new(),
                ruleset: None,
                limitations: Vec::new(),
                owned_table: None,
                hooks_without_foreign_chains: Vec::new(),
            },
            capabilities: manyfw_core::fixtures::capabilities(
                manyfw_core::backend::CapabilityState::Supported,
            ),
            family_limitations: Default::default(),
            nft_runtime: Some(manyfw_core::fixtures::healthy_nft_runtime()),
        },
    };
    let path =
        std::env::temp_dir().join(format!("manyfw-plan-input-v2-{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
        .args(["plan", "--input"])
        .arg(&path)
        .output()
        .expect("run manyfw plan");
    let _ = std::fs::remove_file(&path);
    assert!(output.status.success());
    let bundle: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    // The empty snapshot blocks the plan (nothing observed), but since #65
    // stage 5 (`docker:` sources) no v2 shape is blocked as not yet
    // supported.
    let reasons = bundle["plan"]["applicability"]["Blocked"]["reasons"]
        .as_array()
        .expect("the plan of an empty snapshot is blocked");
    let stages = reasons
        .iter()
        .filter_map(|reason| reason["NotYetSupported"]["stage"].as_u64())
        .collect::<std::collections::BTreeSet<_>>();
    assert!(stages.is_empty(), "{stages:?}");
}

/// Owner decision of 2026-12-09: nothing in the product requires a marked
/// disposable KVM guest. What remains is the opt-in (`--experimental` where a
/// command has it) and root: run as an ordinary user, every privileged
/// command is refused for want of root (never for want of a guest or a
/// marker), and the opt-in is still required without it. (As root these
/// refusals cannot be observed, and the test returns.)
#[test]
fn no_guest_marker_is_needed_only_the_opt_in_and_root() {
    // SAFETY: geteuid reads the calling process' effective UID.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
            .args(args)
            .output()
            .expect("run manyfw");
        // `forward-check` reports on stdout (its details name the refusal).
        (
            output.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    };
    let policy = "../../examples/manyfw-v2.toml";
    // Root is refused first, with how to obtain it, and no guest is named.
    for args in [
        vec!["apply", "-f", "/nonexistent.json", "--experimental"],
        vec![
            "apply",
            "-f",
            "/nonexistent.json",
            "--experimental",
            "--dry-run",
        ],
        vec!["plan", "-f", policy, "--observe", "--experimental"],
        vec!["confirm", "mfw-none"],
        vec!["recover", "--rollback", "mfw-none"],
        vec!["recover", "--boot-restore"],
        vec!["enable"],
        vec!["disable"],
        vec!["status"],
        vec!["status", "--format", "json"],
        vec!["forward-check"],
        vec!["docker-sync", "--watch"],
    ] {
        let (code, stderr) = run(&args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("requires root"), "{args:?}: {stderr}");
        for forbidden in ["guest", "KVM", "marked", "disposable"] {
            assert!(!stderr.contains(forbidden), "{args:?}: {stderr}");
        }
    }
    // The opt-in is still required, ahead of anything else.
    let (code, stderr) = run(&["apply", "-f", "/nonexistent.json"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("--experimental"), "{stderr}");
    let (code, stderr) = run(&["plan", "-f", policy, "--observe"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("--experimental"), "{stderr}");
}

/// The stderr contract of Apply, confirm, recovery and docker-sync (KVM run
/// 48438977300: review lines before a refusal broke consumers that parsed the
/// whole of stderr as the diagnostic): human lines may precede, but a refused
/// command ends its stderr with exactly ONE structured JSON diagnostic as the
/// last non-empty line, its stdout stays empty (a report is pure JSON only on
/// success), and no review is printed for a refusal.
#[test]
fn a_refused_command_ends_stderr_with_one_json_diagnostic_and_prints_no_review() {
    // SAFETY: geteuid reads the calling process' effective UID.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for (args, stage) in [
        (
            vec!["apply", "-f", "/nonexistent.json", "--experimental"],
            "apply_or_recovery",
        ),
        (
            vec![
                "apply",
                "-f",
                "../../examples/manyfw-v2.toml",
                "--experimental",
            ],
            "apply_or_recovery",
        ),
        (
            vec![
                "apply",
                "-f",
                "/nonexistent.json",
                "--experimental",
                "--dry-run",
            ],
            "apply_dry_run",
        ),
        (vec!["confirm", "mfw-none"], "apply_or_recovery"),
        (
            vec!["recover", "--rollback", "mfw-none"],
            "apply_or_recovery",
        ),
        (vec!["recover", "--boot-restore"], "apply_or_recovery"),
        (vec!["enable"], "enable"),
        (vec!["disable"], "disable"),
        (vec!["status"], "status"),
        (vec!["docker-sync", "--watch"], "docker_sync"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_manyfw"))
            .args(&args)
            .output()
            .expect("run manyfw");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}: stdout is not empty");
        assert!(!stderr.contains("review:"), "{args:?}: {stderr}");
        let last = stderr
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .unwrap_or_default();
        let diagnostic: serde_json::Value = serde_json::from_str(last).unwrap_or_else(|error| {
            panic!("{args:?}: the last line is not JSON ({error}): {stderr}")
        });
        assert_eq!(diagnostic["status"], "error", "{args:?}");
        assert_eq!(diagnostic["stage"], stage, "{args:?}");
        assert!(diagnostic["diagnostic"].is_string(), "{args:?}");
        // Exactly one: no other line of stderr is a diagnostic.
        assert_eq!(
            stderr
                .lines()
                .filter(|line| {
                    serde_json::from_str::<serde_json::Value>(line)
                        .is_ok_and(|value| value.get("diagnostic").is_some())
                })
                .count(),
            1,
            "{args:?}: {stderr}"
        );
    }
}

/// The product and its packaging carry no trace of the guest marker or the
/// KVM check (the KVM harness keeps its own marker for its own bookkeeping).
#[test]
fn the_product_and_its_packaging_have_no_guest_gate() {
    let needles = [
        ["manyfw", "-disposable-", "vm"].concat(),
        ["kvm_guest", "_detected"].concat(),
        ["not a marked ManyFW ", "disposable guest"].concat(),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for directory in [
        "crates/manyfw-cli/src",
        "crates/manyfw-core/src",
        "crates/manyfw-linux/src",
        "packaging",
    ] {
        let mut pending = vec![root.join(directory)];
        while let Some(path) = pending.pop() {
            for entry in std::fs::read_dir(&path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if std::fs::read_to_string(&path).is_ok() {
                    files.push(path);
                }
            }
        }
    }
    assert!(files.len() > 50, "{}", files.len());
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for needle in &needles {
            assert!(!text.contains(needle), "{} names {needle}", file.display());
        }
    }
}

use clap::{Parser, Subcommand, ValueEnum};
use std::io::IsTerminal;
use std::path::PathBuf;

mod docker_engine;
mod nft_apply;

#[derive(Parser)]
#[command(
    name = "manyfw",
    version,
    about = "Policy-first firewall manager (preview: read-only)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Colorize human-readable terminal output.
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,
}

#[derive(Subcommand)]
enum Command {
    /// Validate a TOML policy without accessing the firewall.
    Check {
        #[arg(short, long, default_value = "examples/manyfw.toml")]
        file: PathBuf,
    },
    /// Show a deterministic policy summary; no kernel changes are made.
    Plan {
        #[arg(short, long, default_value = "examples/manyfw.toml")]
        file: PathBuf,
        /// Emit a versioned plan bundle from a normalized PlannerInput JSON artifact.
        #[arg(long)]
        diagnostic_input: Option<PathBuf>,
    },
    /// Evaluate a normalized policy against a read-only observation snapshot.
    Audit {
        #[arg(short, long, default_value = "examples/manyfw.toml")]
        file: PathBuf,
        /// JSON snapshot produced by discovery; no live collection is performed.
        #[arg(short, long)]
        snapshot: PathBuf,
        /// Output format: human or json.
        #[arg(long, default_value = "human")]
        format: String,
    },
    /// Explain one stable service identity from a read-only observation snapshot.
    Explain {
        #[arg(short, long, default_value = "examples/manyfw.toml")]
        file: PathBuf,
        /// JSON snapshot produced by discovery; no live collection is performed.
        #[arg(short, long)]
        snapshot: PathBuf,
        /// Stable identity or unique short Docker service selector.
        service: String,
        /// Output format: human or json.
        #[arg(long, default_value = "human")]
        format: String,
    },
    /// Collect a read-only Docker/host observation snapshot.
    Discover {
        /// Write JSON to this file, or `-` for stdout.
        #[arg(short, long, default_value = "-")]
        output: PathBuf,
        /// Output format on stdout. Auto uses a human report in a terminal and JSON in a pipe.
        #[arg(long, value_enum, default_value_t = DiscoveryFormat::Auto)]
        format: DiscoveryFormat,
        /// Include individual addresses, listeners, routes, and every Docker endpoint.
        #[arg(long)]
        verbose: bool,
    },
    /// Apply a previously reviewed planner bundle. Requires explicit experimental opt-in.
    Apply {
        #[arg(short, long)]
        file: PathBuf,
        /// Explicitly opt in to the isolated experimental Apply path.
        #[arg(long)]
        experimental: bool,
        /// Confirmation deadline in seconds (bounded to 300).
        #[arg(long, default_value_t = 60)]
        timeout: u64,
    },
    /// Confirm a transaction using its one-time token.
    Confirm { transaction_id: String },
    /// Run the independent recovery worker (normally via the supplied systemd unit).
    Recover {
        #[arg(long)]
        watch: bool,
        /// Retry a recorded ownership-scoped rollback after operator remediation.
        #[arg(long, value_name = "TRANSACTION_ID", conflicts_with = "watch")]
        rollback: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DiscoveryFormat {
    Auto,
    Human,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ColorChoice {
    Auto,
    Always,
    Never,
}

fn main() {
    let cli = Cli::parse();
    let color = color_enabled_for(cli.color, std::io::stderr().is_terminal());
    let structured_error = matches!(
        &cli.command,
        Command::Apply { .. } | Command::Confirm { .. } | Command::Recover { .. }
    );
    if let Err(e) = run(cli) {
        if structured_error {
            eprintln!(
                "{}",
                serde_json::json!({
                    "status": "error",
                    "stage": "apply_or_recovery",
                    "diagnostic": escape_terminal_text(&e.to_string())
                })
            );
        } else {
            eprintln!(
                "{}",
                paint(&escape_terminal_text(&format!("error: {e}")), "1;31", color)
            );
        }
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let use_color = color_enabled_for(cli.color, std::io::stdout().is_terminal());
    match &cli.command {
        Command::Apply {
            file,
            experimental,
            timeout,
        } => {
            return run_apply(file, *experimental, *timeout);
        }
        Command::Confirm { transaction_id } => {
            return run_confirm(transaction_id);
        }
        Command::Recover { watch, rollback } => {
            return run_recovery_worker(*watch, rollback.as_deref());
        }
        Command::Plan {
            diagnostic_input: Some(input),
            ..
        } => {
            return run_diagnostic_plan(input);
        }
        _ => {}
    }
    if let Command::Discover {
        output,
        format,
        verbose,
    } = &cli.command
    {
        return run_discover(output, *format, use_color, *verbose);
    }

    let file = match &cli.command {
        Command::Check { file }
        | Command::Plan { file, .. }
        | Command::Audit { file, .. }
        | Command::Explain { file, .. }
        | Command::Apply { file, .. } => file,
        Command::Confirm { .. } | Command::Recover { .. } => unreachable!(),
        Command::Discover { .. } => unreachable!("discovery is handled before policy loading"),
    };
    let input = std::fs::read_to_string(file)?;
    let report = manyfw_core::parse_and_normalize(&input)?;
    let policy = report.policy;
    let diagnostics = report.diagnostics;
    match cli.command {
        Command::Check { .. } => {
            println!(
                "{}",
                paint(
                    &format!(
                        "Valid schema v{} — {} zones, {} rules",
                        policy.version,
                        policy.zones.len(),
                        policy.rules.len()
                    ),
                    "1;32",
                    use_color
                )
            );
            print_diagnostics(&diagnostics, use_color);
        }
        Command::Plan { .. } => {
            println!(
                "{}",
                paint(
                    "POLICY PREVIEW ONLY — read-only; no kernel rules are applied",
                    "1;36",
                    use_color
                )
            );
            print_diagnostics(&diagnostics, use_color);
            if policy.default_action == manyfw_core::Action::Deny {
                println!(
                    "  {}",
                    manyfw_core::backend::MANAGED_DEFAULT_DENY_EXPLANATION
                );
            }
            for rule in policy.rules {
                println!(
                    "  rule {:<28} priority={:<5} {} -> {} {} ports={} action={}",
                    paint(&escape_terminal_text(&rule.id), "1", use_color),
                    rule.priority,
                    selector_label(&rule.source),
                    selector_label(&rule.destination),
                    protocol_label(rule.protocol),
                    port_scope_label(&rule.ports),
                    paint(
                        action_label(rule.action),
                        if rule.action == manyfw_core::Action::Allow {
                            "32"
                        } else if rule.action == manyfw_core::Action::Deny {
                            "31"
                        } else {
                            "33"
                        },
                        use_color
                    )
                );
            }
        }
        Command::Audit {
            snapshot, format, ..
        } => {
            let snapshot_input = std::fs::read_to_string(snapshot)?;
            let snapshot: manyfw_core::snapshot::ObservationSnapshot =
                serde_json::from_str(&snapshot_input)?;
            let report = manyfw_core::audit::evaluate(&policy, &snapshot)?;
            match format.as_str() {
                "human" => print!("{}", render_audit_human(&report, use_color)),
                "json" => print!("{}", report.json()?),
                other => {
                    return Err(
                        format!("unsupported audit format {other:?}; use human or json").into(),
                    );
                }
            }
        }
        Command::Explain {
            snapshot,
            service,
            format,
            ..
        } => {
            let snapshot_input = std::fs::read_to_string(snapshot)?;
            let snapshot: manyfw_core::snapshot::ObservationSnapshot =
                serde_json::from_str(&snapshot_input)?;
            let explanation = manyfw_core::explain::explain(&policy, &snapshot, &service)?;
            match format.as_str() {
                "human" => print!("{}", render_explanation_human(&explanation, use_color)),
                "json" => print!("{}", explanation.json()?),
                other => {
                    return Err(
                        format!("unsupported explain format {other:?}; use human or json").into(),
                    );
                }
            }
            match &explanation.identity {
                manyfw_core::explain::IdentityResolution::AmbiguousIdentity { candidates } => {
                    return Err(format!(
                        "ambiguous service selector {service:?}; candidates: {}",
                        candidates.join(", ")
                    )
                    .into());
                }
                manyfw_core::explain::IdentityResolution::UnresolvedIdentity { candidates } => {
                    let suggestions = if candidates.is_empty() {
                        "no observed identities".into()
                    } else {
                        format!("candidates: {}", candidates.join(", "))
                    };
                    return Err(format!(
                        "service selector {service:?} did not resolve; {suggestions}"
                    )
                    .into());
                }
                manyfw_core::explain::IdentityResolution::Resolved { .. } => {}
            }
        }
        Command::Discover { .. } => unreachable!("discovery is handled before policy loading"),
        Command::Apply { .. } | Command::Confirm { .. } | Command::Recover { .. } => unreachable!(),
    }
    Ok(())
}

fn run_discover(
    output: &std::path::Path,
    format: DiscoveryFormat,
    color: bool,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if output != std::path::Path::new("-") && matches!(format, DiscoveryFormat::Human) {
        return Err(
            "human discovery output is only supported on stdout; use --format json for files"
                .into(),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let docker = manyfw_core::docker::DockerDiscovery::new(
            docker_engine::local_docker_transport(),
            DiscoveryClock,
        )
        .collect();
        let host = manyfw_linux::collect();
        let snapshot = manyfw_core::snapshot::ObservationSnapshot::compose(docker, host);
        write_discovery_output(output, format, color, verbose, &snapshot)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = output;
        let _ = format;
        let _ = color;
        let _ = verbose;
        Err("live discovery is supported on Linux only".into())
    }
}

fn run_diagnostic_plan(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let input: manyfw_core::backend::PlannerInput = serde_json::from_slice(&std::fs::read(path)?)?;
    let plan = manyfw_core::backend::Planner::plan(&input);
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({"input":input,"plan":plan}))?
    );
    Ok(())
}

#[derive(serde::Deserialize)]
struct ApplyBundle {
    input: manyfw_core::backend::PlannerInput,
    plan: manyfw_core::backend::DiagnosticPlan,
}

fn run_apply(
    path: &std::path::Path,
    experimental: bool,
    timeout: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    use manyfw_core::transaction::{
        FileStore, LinuxClock, OsTokenSource, TokenSource, TransactionPlan, TransactionRunner,
    };
    if !experimental {
        return Err("Apply is disabled unless --experimental is explicitly supplied".into());
    }
    if !(1..=300).contains(&timeout) {
        return Err("--timeout must be between 1 and 300 seconds".into());
    }
    nft_apply::NftBackend::require_isolated_guest()?;
    let bundle: ApplyBundle = serde_json::from_slice(&std::fs::read(path)?)?;
    let current_plan = manyfw_core::backend::Planner::plan(&bundle.input);
    if current_plan != bundle.plan || !bundle.plan.matches_input(&bundle.input) {
        return Err("planner bundle is stale or does not match its normalized input".into());
    }
    if bundle.plan.operations.iter().any(|operation| {
        matches!(
            operation,
            manyfw_core::backend::PlanOperation::EnsureRule {
                path: manyfw_core::backend::PacketPath::Forward,
                ..
            }
        )
    }) {
        #[cfg(target_os = "linux")]
        {
            let observed = bundle.input.observation.docker();
            let current = manyfw_core::docker::DockerDiscovery::new(
                docker_engine::local_docker_transport(),
                DiscoveryClock,
            )
            .collect();
            if observed.completeness != manyfw_core::docker::Completeness::Complete
                || current.completeness != manyfw_core::docker::Completeness::Complete
                || observed.outcome != manyfw_core::docker::CollectionOutcome::Complete
                || current.outcome != manyfw_core::docker::CollectionOutcome::Complete
                || observed.firewall_mode != current.firewall_mode
                || !docker_observations_match_for_forward(&observed, &current)
            {
                return Err(
                    "Docker identity, publication, or target addresses changed since planning; rediscover and re-plan"
                        .into(),
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        return Err("FORWARD Apply requires live Linux Docker revalidation".into());
    }
    let backend = nft_apply::NftBackend;
    // Non-blocking: the live conflict analysis inside the transaction is the
    // safety gate. This only tells the operator the reviewed diagnostics may
    // be outdated because foreign rules changed after planning.
    let mut warnings = Vec::new();
    match backend.live_foreign_rules() {
        Ok(live)
            if nft_apply::foreign_rules_drift(&bundle.input.backend.observation.rules, &live) =>
        {
            warnings.push(
                "foreign firewall rules changed since planning; Apply re-checked conflicts against the live state, but the reviewed plan diagnostics may be outdated: rediscover and re-plan to review them"
                    .to_owned(),
            );
        }
        Ok(_) => {}
        Err(_) => warnings.push(
            "could not compare foreign firewall rules with the reviewed plan; Apply still re-checks conflicts against the live state"
                .to_owned(),
        ),
    }
    nft_apply::NftBackend::prepare_recovery_storage()?;
    let token_source = OsTokenSource;
    let transaction_id = token_source.token()?;
    let transaction_id = format!("mfw-{}", &transaction_id[..24]);
    let fingerprint = backend.transaction_fingerprint()?;
    let plan = TransactionPlan::from_diagnostic_plan(
        &bundle.plan,
        transaction_id.clone(),
        // Keep the established lock key: pending transactions created before
        // FORWARD support protect the same owned inet table.
        "nft:inet:input".into(),
        fingerprint,
        timeout,
    )?;
    let store = FileStore::new("/var/lib/manyfw/transactions");
    let runner = TransactionRunner::new(backend, store, LinuxClock, token_source);
    let confirmation = runner.start(plan)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "awaiting_confirmation",
            "transaction_id": transaction_id,
            "confirmation_token": confirmation.expose_secret(),
            "deadline_seconds": timeout,
            "warnings": warnings,
            "experimental": true,
            "environment": "disposable-kvm-guest",
            "composition": if bundle.plan.operations.iter().any(|operation| matches!(operation, manyfw_core::backend::PlanOperation::EnsureRule { path: manyfw_core::backend::PacketPath::Forward, .. })) {
                "INPUT and FORWARD: drops are terminal for packets reaching their hook; accepts do not override foreign drops or guarantee reachability"
            } else {
                "INPUT only: drop is terminal for packets reaching this hook; accept does not override foreign drops or guarantee reachability"
            }
        })
    );
    Ok(())
}

fn docker_observations_match_for_forward(
    observed: &manyfw_core::docker::DockerDiscoveryResult,
    current: &manyfw_core::docker::DockerDiscoveryResult,
) -> bool {
    let mut observed = observed.clone();
    let mut current = current.clone();
    if observed.containers.len() != current.containers.len() {
        return false;
    }
    // Collection timestamps are necessarily different between planning and
    // Apply; compare the observed Docker state, not when each snapshot ran.
    observed.collected_at = current.collected_at;
    for (observed_container, current_container) in
        observed.containers.iter_mut().zip(&mut current.containers)
    {
        if observed_container.observed_endpoints.len() != current_container.observed_endpoints.len()
        {
            return false;
        }
        for (observed_endpoint, current_endpoint) in observed_container
            .observed_endpoints
            .iter_mut()
            .zip(&mut current_container.observed_endpoints)
        {
            if observed_endpoint.mechanism != current_endpoint.mechanism
                && !matches!(
                    (&observed_endpoint.mechanism, &current_endpoint.mechanism),
                    (
                        manyfw_core::docker::PublicationMechanism::Nat,
                        manyfw_core::docker::PublicationMechanism::Unknown(_)
                    ) | (
                        manyfw_core::docker::PublicationMechanism::Unknown(_),
                        manyfw_core::docker::PublicationMechanism::Unknown(_)
                    )
                )
            {
                return false;
            }
            // Exact live DNAT evidence for this tuple is checked again by the
            // backend preflight; Docker Engine bindings alone stay unknown.
            observed_endpoint.mechanism = current_endpoint.mechanism.clone();
        }
    }
    observed == current
}

fn run_confirm(transaction_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    use manyfw_core::transaction::{
        ConfirmationToken, FileStore, LinuxClock, OsTokenSource, TransactionRunner,
    };
    let mut token = String::new();
    std::io::stdin().read_line(&mut token)?;
    let token = token.trim_end_matches(['\r', '\n']);
    if token.is_empty() {
        return Err("confirmation token must be provided on stdin".into());
    }
    nft_apply::NftBackend::require_isolated_guest()?;
    nft_apply::NftBackend::prepare_recovery_storage()?;
    let store = FileStore::new("/var/lib/manyfw/transactions");
    let runner = TransactionRunner::new(nft_apply::NftBackend, store, LinuxClock, OsTokenSource);
    runner.confirm(
        transaction_id,
        &ConfirmationToken::from_secret(token.to_owned()),
    )?;
    println!(
        "{}",
        serde_json::json!({"status":"confirmed", "transaction_id":transaction_id})
    );
    Ok(())
}

fn run_recovery_worker(
    watch: bool,
    rollback: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use manyfw_core::transaction::{
        Clock, FileStore, LinuxClock, OsTokenSource, TransactionRunner, TransactionState,
        TransactionStore,
    };
    if let Some(transaction_id) = rollback {
        nft_apply::NftBackend::require_guest()?;
        nft_apply::NftBackend::prepare_recovery_storage()?;
        let runner = TransactionRunner::new(
            nft_apply::NftBackend,
            FileStore::new("/var/lib/manyfw/transactions"),
            LinuxClock,
            OsTokenSource,
        );
        runner.rollback(transaction_id)?;
        println!(
            "{}",
            serde_json::json!({"status":"rollback_retried", "transaction_id":transaction_id})
        );
        return Ok(());
    }
    if !watch {
        return Err("the independent recovery service must run with --watch".into());
    }
    nft_apply::NftBackend::require_guest()?;
    let root = std::path::Path::new("/var/lib/manyfw");
    nft_apply::NftBackend::prepare_recovery_storage()?;
    let arm_dir = root.join("arm");
    let store = FileStore::new(root.join("transactions"));
    let runner = TransactionRunner::new(
        nft_apply::NftBackend,
        store.clone(),
        LinuxClock,
        OsTokenSource,
    );
    let mut reported_orphans = std::collections::BTreeSet::new();
    let mut rollback_retry_after = std::collections::BTreeMap::new();
    loop {
        let records = match store.list() {
            Ok(records) => records,
            Err(error) => {
                eprintln!(
                    "CRITICAL: recovery transaction store is unreadable; no firewall changes will be attempted: {error}"
                );
                return Err(error.into());
            }
        };
        for record in &records {
            // `Checkpoint` is persisted before the recovery request is written.
            // Treating a missing arm at that point as corruption races a normal
            // apply startup. Every state from Applying onward is reached only
            // after arm_recovery acknowledged the durable request.
            if !matches!(
                record.state,
                TransactionState::Applying
                    | TransactionState::Verifying
                    | TransactionState::Confirmation
                    | TransactionState::Rollback
                    | TransactionState::RollbackFailure
            ) {
                continue;
            }
            let transaction_id = record.plan.transaction_id.as_str();
            let request_path = nft_apply::recovery_arm_path(&arm_dir, transaction_id);
            if request_path.as_ref().is_none_or(|path| !path.exists())
                && fail_closed_recovery_arm(&runner, transaction_id, record)
            {
                if let Some(path) = request_path {
                    let _ = std::fs::remove_file(path.with_extension("armed"));
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        for entry in std::fs::read_dir(&arm_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            let Some(record) = records
                .iter()
                .find(|record| record.plan.transaction_id == id)
            else {
                if reported_orphans.insert(path.clone()) {
                    eprintln!(
                        "CRITICAL: orphaned recovery arm {id}; transaction state is missing and new firewall transactions are blocked"
                    );
                }
                continue;
            };
            let request: serde_json::Value = match serde_json::from_slice(&std::fs::read(&path)?) {
                Ok(request) => request,
                Err(error) => {
                    eprintln!("recovery arm for {id} is malformed: {error}");
                    let resolved = (record.state.is_terminal()
                        && record.state != TransactionState::RollbackFailure)
                        || fail_closed_recovery_arm(&runner, id, record);
                    if resolved {
                        let _ = std::fs::remove_file(path.with_extension("armed"));
                        let _ = std::fs::remove_file(&path);
                    }
                    continue;
                }
            };
            if record.state.is_terminal() {
                if record.state == TransactionState::RollbackFailure {
                    if !nft_apply::recovery_arm_matches_record(&request, record) {
                        eprintln!(
                            "CRITICAL: rollback-failure transaction {id} has a mismatched recovery arm; operator remediation is required"
                        );
                    } else {
                        let retry_due =
                            rollback_retry_after
                                .get(id)
                                .is_none_or(|last: &std::time::Instant| {
                                    last.elapsed() >= std::time::Duration::from_secs(5)
                                });
                        if retry_due {
                            rollback_retry_after.insert(id.to_owned(), std::time::Instant::now());
                            match runner.rollback(id) {
                                Ok(()) => {
                                    let _ = std::fs::remove_file(path.with_extension("armed"));
                                    let _ = std::fs::remove_file(&path);
                                    rollback_retry_after.remove(id);
                                    eprintln!(
                                        "INFO: independent recovery supervisor completed rollback retry for transaction {id}"
                                    );
                                }
                                Err(_) => {
                                    eprintln!(
                                        "CRITICAL: automatic rollback retry failed for transaction {id}; durable recovery record retained"
                                    );
                                }
                            }
                        }
                    }
                } else {
                    let _ = std::fs::remove_file(path.with_extension("armed"));
                    let _ = std::fs::remove_file(&path);
                }
                continue;
            }
            let checkpoint = record.checkpoint.as_ref();
            let clock_reading = LinuxClock.now();
            let request_expired = match (record.confirmed_deadline.as_ref(), clock_reading.as_ref())
            {
                (Some(deadline), Ok(reading)) => deadline.is_expired_at(reading),
                _ => {
                    eprintln!("recovery clock/deadline unavailable; expiring conservatively");
                    true
                }
            };
            let arm_matches_record = nft_apply::recovery_arm_matches_record(&request, record);
            if checkpoint.is_none_or(|checkpoint| !checkpoint.is_intact()) || !arm_matches_record {
                // A mismatched or corrupt arm is not permission to continue
                // mutation. Route the persisted transaction through its normal
                // guarded recovery path so it either restores safely or remains
                // a durable critical failure; never silently strand it.
                if fail_closed_recovery_arm(&runner, id, record) {
                    let _ = std::fs::remove_file(path.with_extension("armed"));
                    let _ = std::fs::remove_file(&path);
                }
                continue;
            }
            let checkpoint = checkpoint.expect("validated checkpoint exists");
            let deadline_wall = request["deadline_wall"].as_u64().unwrap_or_default();
            let ack_path = arm_dir.join(format!("{id}.armed"));
            if !ack_path.exists() {
                let ack = serde_json::json!({
                    "transaction_id": id,
                    "ownership_domain": record.plan.ownership_domain,
                    "checkpoint_digest": checkpoint.integrity,
                    "boot_id": request["boot_id"],
                    "deadline_wall": deadline_wall,
                    "armed": true,
                    "worker_pid": std::process::id()
                });
                write_worker_file(&ack_path, serde_json::to_vec(&ack)?)?;
            }
            if request_expired {
                let result = if record.state.may_have_mutated() {
                    runner.rollback(id)
                } else {
                    runner.abort(id)
                };
                if result.is_ok() {
                    let _ = std::fs::remove_file(&ack_path);
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

fn fail_closed_recovery_arm<B, S, C, T>(
    runner: &manyfw_core::transaction::TransactionRunner<B, S, C, T>,
    id: &str,
    record: &manyfw_core::transaction::TransactionRecord,
) -> bool
where
    B: manyfw_core::transaction::TransactionBackend,
    S: manyfw_core::transaction::TransactionStore,
    C: manyfw_core::transaction::Clock,
    T: manyfw_core::transaction::TokenSource,
{
    if record.state.is_terminal() {
        return false;
    }
    let result = if record.state.may_have_mutated() {
        runner.rollback(id)
    } else {
        runner.abort(id)
    };
    match result {
        Ok(()) => true,
        Err(manyfw_core::transaction::TransactionError::Busy)
        | Err(manyfw_core::transaction::TransactionError::InvalidState) => false,
        Err(error) => {
            eprintln!("invalid recovery arm; guarded recovery remains unresolved: {error}");
            false
        }
    }
}

fn write_worker_file(path: &std::path::Path, bytes: Vec<u8>) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::rename(&temp, path)?;
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn write_discovery_output(
    output: &std::path::Path,
    format: DiscoveryFormat,
    color: bool,
    verbose: bool,
    snapshot: &manyfw_core::snapshot::ObservationSnapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    if output == std::path::Path::new("-") {
        match resolve_discovery_format(format, std::io::stdout().is_terminal()) {
            DiscoveryFormat::Human => {
                print!("{}", render_discovery_human(snapshot, color, verbose))
            }
            DiscoveryFormat::Json => println!("{}", serde_json::to_string_pretty(snapshot)?),
            DiscoveryFormat::Auto => unreachable!("auto format is resolved before rendering"),
        }
    } else {
        std::fs::write(output, serde_json::to_vec_pretty(snapshot)?)?;
    }
    Ok(())
}

fn render_discovery_human(
    snapshot: &manyfw_core::snapshot::ObservationSnapshot,
    color: bool,
    verbose: bool,
) -> String {
    use manyfw_core::host;

    let docker = snapshot.docker();
    let host = snapshot.host();
    let mut out = String::new();
    let title = paint("ManyFW discovery snapshot v1", "1;36", color);
    out.push_str(&format!(
        "{title}\nREAD-ONLY — observations do not prove reachability or firewall enforcement.\n"
    ));
    let interval = snapshot.collected_at();
    out.push_str(&format!(
        "Collection duration: {} ms\n",
        interval.finished_at.saturating_sub(interval.started_at)
    ));
    out.push_str(&format!(
        "Docker: {} — firewall mode: {} — {} container(s), {} observed endpoint(s)\n",
        status_color(docker.outcome.into(), docker.completeness.into(), color,),
        docker_firewall_mode_label(docker.firewall_mode),
        docker.containers.len(),
        docker
            .containers
            .iter()
            .map(|container| container.observed_endpoints.len())
            .sum::<usize>()
    ));
    if verbose {
        for container in &docker.containers {
            let identity = container
                .logical_identity
                .as_ref()
                .map(|identity| escape_terminal_text(&identity.value))
                .unwrap_or_else(|| "identity unresolved".into());
            out.push_str(&format!(
                "  {identity} — {}, network={}\n",
                lifecycle_label(container.lifecycle),
                network_mode_label(&container.network_mode)
            ));
            for endpoint in &container.observed_endpoints {
                let address = match endpoint.host.address {
                    Some(std::net::IpAddr::V4(address)) => address.to_string(),
                    Some(std::net::IpAddr::V6(address)) => format!("[{address}]"),
                    None => "*".to_owned(),
                };
                out.push_str(&format!(
                    "    {}:{} -> container:{} / {} ({}, {})\n",
                    address,
                    endpoint.host.port,
                    endpoint.container_port,
                    transport_label(endpoint.protocol),
                    family_label(endpoint.family),
                    publication_mechanism_label(&endpoint.mechanism)
                ));
            }
        }
    }
    for diagnostic in &docker.diagnostics {
        out.push_str(&format!(
            "  Docker note ({}): {}\n",
            docker_diagnostic_label(diagnostic.code),
            escape_terminal_text(&diagnostic.message),
        ));
    }
    for limitation in &docker.limitations {
        out.push_str(&format!(
            "  Docker limitation: {}\n",
            docker_limitation_label(limitation)
        ));
    }

    out.push_str(&format!(
        "Host network ({}: {}):\n",
        namespace_label(host.namespace.kind),
        escape_terminal_text(&host.namespace.description),
    ));
    append_dimension::<host::NetworkInterface>(
        &mut out,
        "interfaces",
        &host.interfaces,
        host.interfaces.records.len(),
        color,
    );
    append_dimension::<host::InterfaceAddress>(
        &mut out,
        "addresses",
        &host.addresses,
        host.addresses.records.len(),
        color,
    );
    append_dimension::<host::SocketListener>(
        &mut out,
        "listeners",
        &host.listeners,
        host.listeners.records.len(),
        color,
    );
    append_dimension::<host::NetworkRoute>(
        &mut out,
        "routes",
        &host.routes,
        host.routes.records.len(),
        color,
    );
    append_dimension::<host::TailscaleObservation>(
        &mut out,
        "Tailscale",
        &host.tailscale,
        host.tailscale.records.len(),
        color,
    );
    if verbose {
        for interface in &host.interfaces.records {
            out.push_str(&format!(
                "    interface {} (index {}): admin {}, link {}\n",
                escape_terminal_text(&interface.name),
                interface.index,
                interface_state_label(interface.administrative_state),
                interface_state_label(interface.operational_state),
            ));
        }
        for address in &host.addresses.records {
            out.push_str(&format!(
                "    address {}{} on {} scope {}\n",
                address.address,
                address
                    .prefix_length
                    .map_or_else(String::new, |prefix| format!("/{prefix}")),
                address
                    .interface_name
                    .as_deref()
                    .map(escape_terminal_text)
                    .unwrap_or_else(|| "unknown interface".into()),
                address_scope_label(address.scope)
            ));
        }
        for listener in &host.listeners.records {
            let address = if listener.address.is_ipv6() {
                format!("[{}]", listener.address)
            } else {
                listener.address.to_string()
            };
            out.push_str(&format!(
                "    listener {}/{} {}:{} interface={} owner={}\n",
                host_transport_label(listener.protocol),
                host_family_label(listener.family),
                address,
                listener.port,
                listener
                    .interface_name
                    .as_deref()
                    .map(escape_terminal_text)
                    .unwrap_or_else(|| "unknown".into()),
                socket_owner_label(&listener.owner)
            ));
        }
        for route in &host.routes.records {
            out.push_str(&format!(
                "    route {}/{} via {} dev {} table={} metric={} type={}\n",
                route.destination,
                route.prefix_length,
                route
                    .gateway
                    .map_or_else(|| "direct".to_owned(), |gateway| gateway.to_string()),
                route
                    .interface_name
                    .as_deref()
                    .map(escape_terminal_text)
                    .unwrap_or_else(|| "unknown".into()),
                optional_number_label(route.table),
                optional_number_label(route.metric),
                route_type_label(route.route_type)
            ));
        }
        for tailscale in &host.tailscale.records {
            out.push_str(&format!(
                "    Tailscale {} on {} addresses={}\n",
                tailscale_state_label(&tailscale.state),
                tailscale
                    .interface_name
                    .as_deref()
                    .map(escape_terminal_text)
                    .unwrap_or_else(|| "unknown interface".into()),
                tailscale
                    .addresses
                    .iter()
                    .map(|address| address.address.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    for diagnostic in &host.diagnostics {
        out.push_str(&format!(
            "  Host note ({}): {}\n",
            host_diagnostic_label(diagnostic.code),
            escape_terminal_text(&diagnostic.message),
        ));
    }
    for limitation in snapshot.limitations() {
        out.push_str(&format!(
            "  Snapshot limitation: {}\n",
            snapshot_limitation_label(&limitation)
        ));
    }
    out
}

fn append_dimension<T>(
    out: &mut String,
    name: &str,
    dimension: &manyfw_core::host::DimensionObservation<T>,
    count: usize,
    color: bool,
) {
    out.push_str(&format!(
        "  {name}: {} — {count} record(s)\n",
        status_color(
            dimension.outcome.into(),
            dimension.completeness.into(),
            color,
        )
    ));
    if !dimension.limitations.is_empty() {
        out.push_str(&format!(
            "    limitations: {}\n",
            dimension
                .limitations
                .iter()
                .map(host_limitation_label)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}

#[derive(Debug, Clone, Copy)]
enum StatusCompleteness {
    Complete,
    Partial,
    Unknown,
}

impl std::fmt::Display for StatusCompleteness {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Complete => "complete coverage",
            Self::Partial => "partial coverage",
            Self::Unknown => "coverage unknown",
        })
    }
}

impl From<manyfw_core::host::Completeness> for StatusCompleteness {
    fn from(value: manyfw_core::host::Completeness) -> Self {
        match value {
            manyfw_core::host::Completeness::Complete => Self::Complete,
            manyfw_core::host::Completeness::Partial => Self::Partial,
            manyfw_core::host::Completeness::Unknown
            | manyfw_core::host::Completeness::Unavailable => Self::Unknown,
        }
    }
}

impl From<manyfw_core::docker::Completeness> for StatusCompleteness {
    fn from(value: manyfw_core::docker::Completeness) -> Self {
        match value {
            manyfw_core::docker::Completeness::Complete => Self::Complete,
            manyfw_core::docker::Completeness::Partial => Self::Partial,
            manyfw_core::docker::Completeness::Unknown
            | manyfw_core::docker::Completeness::Unavailable => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum DiscoveryOutcome {
    Complete,
    Partial,
    Unavailable,
    PermissionDenied,
    Malformed,
    Interrupted,
    TemporalInconsistency,
    InconsistentSnapshot,
}

impl std::fmt::Display for DiscoveryOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
            Self::PermissionDenied => "permission denied",
            Self::Malformed => "malformed response",
            Self::Interrupted => "interrupted",
            Self::TemporalInconsistency => "temporal inconsistency",
            Self::InconsistentSnapshot => "inconsistent snapshot",
        })
    }
}

impl From<manyfw_core::docker::CollectionOutcome> for DiscoveryOutcome {
    fn from(value: manyfw_core::docker::CollectionOutcome) -> Self {
        use manyfw_core::docker::CollectionOutcome;
        match value {
            CollectionOutcome::Complete => Self::Complete,
            CollectionOutcome::Partial => Self::Partial,
            CollectionOutcome::Unavailable => Self::Unavailable,
            CollectionOutcome::PermissionDenied => Self::PermissionDenied,
            CollectionOutcome::Malformed => Self::Malformed,
            CollectionOutcome::Interrupted => Self::Interrupted,
            CollectionOutcome::TemporalInconsistency => Self::TemporalInconsistency,
        }
    }
}

impl From<manyfw_core::host::CollectionOutcome> for DiscoveryOutcome {
    fn from(value: manyfw_core::host::CollectionOutcome) -> Self {
        use manyfw_core::host::CollectionOutcome;
        match value {
            CollectionOutcome::Complete => Self::Complete,
            CollectionOutcome::Partial => Self::Partial,
            CollectionOutcome::Unavailable => Self::Unavailable,
            CollectionOutcome::PermissionDenied => Self::PermissionDenied,
            CollectionOutcome::Malformed => Self::Malformed,
            CollectionOutcome::Interrupted => Self::Interrupted,
            CollectionOutcome::TemporalInconsistency => Self::TemporalInconsistency,
            CollectionOutcome::InconsistentSnapshot => Self::InconsistentSnapshot,
        }
    }
}

fn status_color(
    outcome: DiscoveryOutcome,
    completeness: StatusCompleteness,
    color: bool,
) -> String {
    let ansi = match completeness {
        StatusCompleteness::Complete => "32",
        StatusCompleteness::Partial => "33",
        StatusCompleteness::Unknown => "31",
    };
    paint(&format!("{outcome} · {completeness}"), ansi, color)
}

fn paint(text: &str, ansi: &str, enabled: bool) -> String {
    if enabled {
        format!("\u{1b}[{ansi}m{text}\u{1b}[0m")
    } else {
        text.to_owned()
    }
}

fn color_enabled_for(choice: ColorChoice, is_terminal: bool) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            is_terminal
                && std::env::var_os("NO_COLOR").is_none()
                && std::env::var("TERM").is_ok_and(|term| term != "dumb")
        }
    }
}

fn resolve_discovery_format(format: DiscoveryFormat, stdout_is_terminal: bool) -> DiscoveryFormat {
    match format {
        DiscoveryFormat::Auto if stdout_is_terminal => DiscoveryFormat::Human,
        DiscoveryFormat::Auto => DiscoveryFormat::Json,
        explicit => explicit,
    }
}

fn render_audit_human(report: &manyfw_core::audit::AuditReport, color: bool) -> String {
    use manyfw_core::audit::Assessment;

    let heading = format!("ManyFW audit report v{}", report.version);
    let source = report.human();
    let body = source
        .strip_prefix(&heading)
        .and_then(|remainder| remainder.strip_prefix('\n'))
        .unwrap_or(&source);
    let body = escape_terminal_text(body);
    let mut out = format!(
        "{}\nSummary: {} finding(s)\n",
        paint(&heading, "1;36", color),
        report.findings.len()
    );
    for (assessment, label, style) in [
        (Assessment::ObservedExposure, "Observed exposure", "31"),
        (Assessment::PotentialExposure, "Potential exposure", "33"),
        (Assessment::NoObservedExposure, "No observed exposure", "36"),
        (Assessment::Unknown, "Unknown", "33"),
    ] {
        let count = report
            .findings
            .iter()
            .filter(|finding| finding.assessment == assessment)
            .count();
        out.push_str(&format!("  {}: {count}\n", paint(label, style, color)));
    }
    out.push_str(&body);
    out
}

fn render_explanation_human(
    explanation: &manyfw_core::explain::Explanation,
    color: bool,
) -> String {
    use manyfw_core::explain::{IdentityResolution, RuntimeStatus};

    let heading = format!("ManyFW explanation v{}", explanation.version);
    let source = explanation.human();
    let body = source
        .strip_prefix(&heading)
        .and_then(|remainder| remainder.strip_prefix('\n'))
        .unwrap_or(&source);
    let body = escape_terminal_text(body);
    let identity = match &explanation.identity {
        IdentityResolution::Resolved { replicas, .. } => {
            format!("resolved ({} replica(s))", replicas.len())
        }
        IdentityResolution::AmbiguousIdentity { candidates } => {
            format!("ambiguous ({} candidate(s))", candidates.len())
        }
        IdentityResolution::UnresolvedIdentity { candidates } => {
            format!("unresolved ({} candidate(s))", candidates.len())
        }
    };
    let (runtime_label, runtime_color) = match explanation.runtime.status {
        RuntimeStatus::Observed => ("observed", "34"),
        RuntimeStatus::Potential => ("potential", "33"),
        RuntimeStatus::Unknown => ("unknown", "33"),
    };
    let mut out = format!("{}\n", paint(&heading, "1;36", color));
    out.push_str(&format!(
        "Summary: {} · identity {identity} · {} path(s)\n",
        paint(&format!("runtime {runtime_label}"), runtime_color, color),
        explanation.paths.len()
    ));
    out.push_str(&body);
    out
}

fn selector_label(selector: &manyfw_core::Selector) -> String {
    use manyfw_core::Selector;
    match selector {
        Selector::Zone(name) => format!("zone:{}", escape_terminal_text(name)),
        Selector::Cidr(network) => format!("cidr:{network}"),
        Selector::Identity(identity) => format!("identity:{}", escape_terminal_text(identity)),
        Selector::Docker(service) => format!("docker:{}", escape_terminal_text(service)),
        Selector::Host(resource) => format!("host:{}", escape_terminal_text(resource)),
    }
}

fn protocol_label(protocol: manyfw_core::Protocol) -> &'static str {
    match protocol {
        manyfw_core::Protocol::Tcp => "TCP",
        manyfw_core::Protocol::Udp => "UDP",
        manyfw_core::Protocol::Icmp => "ICMP",
        manyfw_core::Protocol::Icmpv6 => "ICMPv6",
    }
}

fn action_label(action: manyfw_core::Action) -> &'static str {
    match action {
        manyfw_core::Action::Allow => "allow",
        manyfw_core::Action::Deny => "deny",
        manyfw_core::Action::Reject => "reject",
    }
}

fn port_scope_label(scope: &manyfw_core::PortScope) -> String {
    match scope {
        manyfw_core::PortScope::NotApplicable => "not applicable".into(),
        manyfw_core::PortScope::Any => "any".into(),
        manyfw_core::PortScope::Specific(ranges) => ranges
            .iter()
            .map(|range| {
                if range.start == range.end {
                    range.start.to_string()
                } else {
                    format!("{}-{}", range.start, range.end)
                }
            })
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn lifecycle_label(state: manyfw_core::docker::LifecycleState) -> &'static str {
    use manyfw_core::docker::LifecycleState;
    match state {
        LifecycleState::Running => "running",
        LifecycleState::Restarting => "restarting",
        LifecycleState::Paused => "paused",
        LifecycleState::Exited => "exited",
        LifecycleState::Created => "created",
        LifecycleState::Dead => "dead",
        LifecycleState::Unknown => "unknown",
    }
}

fn network_mode_label(mode: &manyfw_core::docker::NetworkMode) -> String {
    use manyfw_core::docker::NetworkMode;
    match mode {
        NetworkMode::Bridge => "bridge".into(),
        NetworkMode::Host => "host".into(),
        NetworkMode::None => "none".into(),
        NetworkMode::Container(id) => format!("container:{}", escape_terminal_text(id)),
        NetworkMode::Custom(name) => format!("custom ({})", escape_terminal_text(name)),
        NetworkMode::Unknown(name) => format!("unknown ({})", escape_terminal_text(name)),
    }
}

fn docker_firewall_mode_label(mode: manyfw_core::docker::DockerFirewallMode) -> &'static str {
    match mode {
        manyfw_core::docker::DockerFirewallMode::Iptables => "iptables",
        manyfw_core::docker::DockerFirewallMode::NativeNftables => "native nftables",
        manyfw_core::docker::DockerFirewallMode::Unknown => "unknown",
    }
}

fn transport_label(protocol: manyfw_core::docker::TransportProtocol) -> &'static str {
    match protocol {
        manyfw_core::docker::TransportProtocol::Tcp => "TCP",
        manyfw_core::docker::TransportProtocol::Udp => "UDP",
    }
}

fn family_label(family: manyfw_core::docker::IpFamily) -> &'static str {
    match family {
        manyfw_core::docker::IpFamily::Ipv4 => "IPv4",
        manyfw_core::docker::IpFamily::Ipv6 => "IPv6",
        manyfw_core::docker::IpFamily::Unspecified => "unspecified family",
    }
}

fn publication_mechanism_label(mechanism: &manyfw_core::docker::PublicationMechanism) -> String {
    use manyfw_core::docker::PublicationMechanism;
    match mechanism {
        PublicationMechanism::Nat => "NAT".into(),
        PublicationMechanism::UserlandProxy => "userland proxy".into(),
        PublicationMechanism::Direct => "direct".into(),
        PublicationMechanism::Unknown(reason) => {
            format!("unknown ({})", escape_terminal_text(reason))
        }
    }
}

fn namespace_label(value: manyfw_core::host::NamespaceKind) -> &'static str {
    match value {
        manyfw_core::host::NamespaceKind::CurrentNetworkNamespace => "current network namespace",
        manyfw_core::host::NamespaceKind::Unknown => "namespace unknown",
    }
}

fn interface_state_label(value: manyfw_core::host::InterfaceState) -> &'static str {
    match value {
        manyfw_core::host::InterfaceState::Up => "up",
        manyfw_core::host::InterfaceState::Down => "down",
        manyfw_core::host::InterfaceState::Unknown => "unknown",
    }
}

fn address_scope_label(value: manyfw_core::host::AddressScope) -> &'static str {
    match value {
        manyfw_core::host::AddressScope::Host => "host",
        manyfw_core::host::AddressScope::Link => "link",
        manyfw_core::host::AddressScope::Global => "global",
        manyfw_core::host::AddressScope::Universe => "universe",
        manyfw_core::host::AddressScope::Unknown => "unknown",
    }
}

fn host_transport_label(value: manyfw_core::host::TransportProtocol) -> &'static str {
    match value {
        manyfw_core::host::TransportProtocol::Tcp => "TCP",
        manyfw_core::host::TransportProtocol::Udp => "UDP",
    }
}

fn host_family_label(value: manyfw_core::host::IpFamily) -> &'static str {
    match value {
        manyfw_core::host::IpFamily::Ipv4 => "IPv4",
        manyfw_core::host::IpFamily::Ipv6 => "IPv6",
    }
}

fn socket_owner_label(value: &manyfw_core::host::SocketOwner) -> String {
    match value {
        manyfw_core::host::SocketOwner::Process { pid, name } => {
            format!("{} (PID {pid})", escape_terminal_text(name))
        }
        manyfw_core::host::SocketOwner::Unknown => "unknown process".into(),
    }
}

fn route_type_label(value: manyfw_core::host::RouteType) -> &'static str {
    match value {
        manyfw_core::host::RouteType::Unicast => "unicast",
        manyfw_core::host::RouteType::Local => "local",
        manyfw_core::host::RouteType::Broadcast => "broadcast",
        manyfw_core::host::RouteType::Unreachable => "unreachable",
        manyfw_core::host::RouteType::Prohibit => "prohibit",
        manyfw_core::host::RouteType::Blackhole => "blackhole",
        manyfw_core::host::RouteType::Other => "other",
    }
}

fn optional_number_label(value: Option<u32>) -> String {
    value.map_or_else(|| "unknown".into(), |number| number.to_string())
}

fn tailscale_state_label(value: &manyfw_core::host::TailscaleState) -> &'static str {
    match value {
        manyfw_core::host::TailscaleState::Absent => "not detected",
        manyfw_core::host::TailscaleState::Present => "detected",
        manyfw_core::host::TailscaleState::PartiallyObservable => "partially observable",
    }
}

fn host_diagnostic_label(value: manyfw_core::host::DiagnosticCode) -> &'static str {
    match value {
        manyfw_core::host::DiagnosticCode::CollectionError => "collection error",
        manyfw_core::host::DiagnosticCode::MalformedRecord => "malformed record",
        manyfw_core::host::DiagnosticCode::TemporalInconsistency => {
            "inconsistent collection timing"
        }
        manyfw_core::host::DiagnosticCode::SourceDivergence => "sources disagree",
        manyfw_core::host::DiagnosticCode::InconsistentSnapshot => "inconsistent snapshot",
    }
}

fn docker_diagnostic_label(value: manyfw_core::docker::DiagnosticCode) -> &'static str {
    match value {
        manyfw_core::docker::DiagnosticCode::DuplicateLogicalIdentity => {
            "duplicate service identity"
        }
        manyfw_core::docker::DiagnosticCode::IdentityConflict => "conflicting service identity",
        manyfw_core::docker::DiagnosticCode::IdentityUnresolved => "service identity unresolved",
        manyfw_core::docker::DiagnosticCode::MalformedContainer => "invalid container data",
        manyfw_core::docker::DiagnosticCode::InspectionFailed => "container inspection failed",
        manyfw_core::docker::DiagnosticCode::TemporalInconsistency => {
            "inconsistent collection timing"
        }
        manyfw_core::docker::DiagnosticCode::CollectionError => "collection error",
    }
}

fn host_limitation_label(value: &manyfw_core::host::Limitation) -> &'static str {
    use manyfw_core::host::Limitation;
    match value {
        Limitation::NetlinkUnavailable => "netlink unavailable",
        Limitation::SocketDiagnosticsUnavailable => "socket diagnostics unavailable",
        Limitation::ProcfsUnavailable => "procfs unavailable",
        Limitation::PermissionDenied => "permission denied",
        Limitation::MalformedSource => "source data malformed",
        Limitation::CollectionInterrupted => "collection interrupted",
        Limitation::TemporalInconsistency => "collection timing inconsistent",
        Limitation::SourceDivergence => "observation sources disagree",
        Limitation::InconsistentSnapshot => "snapshot inconsistent",
        Limitation::CurrentNamespaceOnly => "current network namespace only",
        Limitation::InterfaceAssociationUnavailable => "interface association unavailable",
        Limitation::PolicyRoutingIncomplete => "policy routing not fully observed",
        Limitation::ProcessOwnershipUnknown => "process ownership unknown",
        Limitation::TailscaleDaemonNotQueried => "Tailscale daemon not queried",
        Limitation::NamespaceNotVerified => "network namespace not verified",
        Limitation::UnsupportedDimension => "observation type unsupported",
    }
}

fn docker_limitation_label(value: &manyfw_core::docker::Limitation) -> &'static str {
    use manyfw_core::docker::Limitation;
    match value {
        Limitation::SocketUnavailable => "Docker socket unavailable",
        Limitation::PermissionDenied => "Docker socket permission denied",
        Limitation::InspectionFailed => "container inspection failed",
        Limitation::MalformedContainer => "container data malformed",
        Limitation::CollectionInterrupted => "collection interrupted",
        Limitation::TemporalInconsistency => "collection timing inconsistent",
        Limitation::UnknownPublicationMechanism => "publication mechanism unknown",
        Limitation::HostNetworkRequiresHostDiscovery => "host networking requires host observation",
        Limitation::IdentityUnresolved => "service identity unresolved",
    }
}

fn snapshot_limitation_label(value: &manyfw_core::snapshot::SnapshotLimitation) -> String {
    use manyfw_core::snapshot::SnapshotLimitation;
    match value {
        SnapshotLimitation::Docker(limitation) => {
            format!("Docker: {}", docker_limitation_label(limitation))
        }
        SnapshotLimitation::Host {
            dimension,
            limitation,
        } => format!(
            "{}: {}",
            dimension_label(*dimension),
            host_limitation_label(limitation)
        ),
        SnapshotLimitation::TemporalInconsistency => "collection timing inconsistent".into(),
        SnapshotLimitation::SourceUnavailable => "an observation source was unavailable".into(),
        SnapshotLimitation::FamilyOrProtocolUnknown => "address family or protocol unknown".into(),
        SnapshotLimitation::NoReachabilityProbe => "no reachability test was performed".into(),
        SnapshotLimitation::LifecycleUncertain => "container lifecycle uncertain".into(),
    }
}

fn dimension_label(value: manyfw_core::host::Dimension) -> &'static str {
    match value {
        manyfw_core::host::Dimension::Interfaces => "interfaces",
        manyfw_core::host::Dimension::Addresses => "addresses",
        manyfw_core::host::Dimension::Listeners => "listeners",
        manyfw_core::host::Dimension::Routes => "routes",
        manyfw_core::host::Dimension::Tailscale => "Tailscale",
    }
}

fn escape_terminal_text(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                format!("\\u{{{:04x}}}", character as u32)
            } else {
                character.to_string()
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
struct DiscoveryClock;

#[cfg(target_os = "linux")]
impl manyfw_core::docker::Clock for DiscoveryClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis() as u64)
    }
}

fn print_diagnostics(diagnostics: &[manyfw_core::Diagnostic], color: bool) {
    for diagnostic in diagnostics {
        println!(
            "{} {}: {}{}{}",
            paint(
                &format!("{:?}", diagnostic.severity),
                if diagnostic.severity == manyfw_core::Severity::Warning {
                    "33"
                } else {
                    "36"
                },
                color
            ),
            paint(&format!("{:?}", diagnostic.code), "1", color),
            escape_terminal_text(&diagnostic.message),
            diagnostic
                .location
                .as_ref()
                .map(|location| format!(" ({})", escape_terminal_text(location)))
                .unwrap_or_default(),
            if diagnostic.rule_ids.is_empty() {
                String::new()
            } else {
                format!(
                    " [rules: {}]",
                    diagnostic
                        .rule_ids
                        .iter()
                        .map(|id| escape_terminal_text(id))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DiscoveryFormat, docker_observations_match_for_forward, escape_terminal_text,
        render_discovery_human, resolve_discovery_format,
    };
    use crate::nft_apply::recovery_arm_matches_record;
    use manyfw_core::snapshot::ObservationSnapshot;
    use manyfw_core::transaction::{
        Checkpoint, ConfirmationDeadline, TransactionPlan, TransactionRecord, TransactionState,
    };

    #[test]
    fn forward_revalidation_ignores_unknown_reason_text_but_not_target_changes() {
        let mut snapshot: serde_json::Value =
            serde_json::from_str(include_str!("../../../examples/empty-snapshot.json")).unwrap();
        snapshot["docker"]["outcome"] = serde_json::json!("Complete");
        snapshot["docker"]["completeness"] = serde_json::json!("Complete");
        snapshot["docker"]["firewall_mode"] = serde_json::json!("iptables");
        snapshot["docker"]["containers"] = serde_json::json!([{
            "logical_identity": {"value": "docker:web", "source": "ManyfwLabel"},
            "instance": {"id": "container-id", "replica_key": "container-id"},
            "lifecycle": "Running",
            "operational_status": "Running",
            "network_mode": {"Custom": "issue51-test"},
            "configured_publications": [],
            "observed_endpoints": [{
                "instance_id": "container-id",
                "host": {"address": "198.18.51.1", "port": 18080},
                "container_port": 8080,
                "container_addresses": [{
                    "network": "issue51-test", "address": "172.18.0.2",
                    "provenance": "DockerInspection"
                }],
                "protocol": "Tcp", "family": "Ipv4",
                "network_mode": {"Custom": "issue51-test"},
                "mechanism": {"Unknown": "different reason"},
                "provenance": "PortBinding"
            }]
        }]);
        let observed: manyfw_core::docker::DockerDiscoveryResult =
            serde_json::from_value(snapshot["docker"].clone()).unwrap();
        snapshot["docker"]["containers"][0]["observed_endpoints"][0]["mechanism"] =
            serde_json::json!({"Unknown": "another transient reason"});
        let current: manyfw_core::docker::DockerDiscoveryResult =
            serde_json::from_value(snapshot["docker"].clone()).unwrap();
        let mut current = current;
        current.collected_at.finished_at += 100;
        assert!(docker_observations_match_for_forward(&observed, &current));

        snapshot["docker"]["containers"][0]["observed_endpoints"][0]["mechanism"] =
            serde_json::json!("Nat");
        let planned: manyfw_core::docker::DockerDiscoveryResult =
            serde_json::from_value(snapshot["docker"].clone()).unwrap();
        assert!(docker_observations_match_for_forward(&planned, &current));

        snapshot["docker"]["containers"][0]["observed_endpoints"][0]["container_addresses"][0]["address"] =
            serde_json::json!("172.18.0.3");
        let changed: manyfw_core::docker::DockerDiscoveryResult =
            serde_json::from_value(snapshot["docker"].clone()).unwrap();
        assert!(!docker_observations_match_for_forward(&planned, &changed));
    }

    #[test]
    fn recovery_arm_is_bound_to_persisted_deadline_not_current_wall_clock() {
        let deadline = ConfirmationDeadline {
            wall_clock_deadline_seconds: 1_060,
            monotonic_deadline_seconds: 460,
            boot_id: "boot".into(),
        };
        let checkpoint = Checkpoint::new(
            std::collections::BTreeMap::new(),
            std::collections::BTreeSet::new(),
            "owner-fingerprint".into(),
        );
        let record = TransactionRecord {
            plan: TransactionPlan {
                transaction_id: "transaction-1".into(),
                ownership_domain: "nft:inet:input".into(),
                operations: Vec::new(),
                preconditions: Vec::new(),
                ownership_fingerprint: "owner-fingerprint".into(),
                deadline_seconds: 60,
            },
            state: TransactionState::Confirmation,
            checkpoint: Some(checkpoint.clone()),
            confirmation_token_hash: None,
            confirmed_deadline: Some(deadline),
            post_apply_fingerprint: None,
            progress: Vec::new(),
            diagnostics: Vec::new(),
        };
        let request = serde_json::json!({
            "transaction_id": "transaction-1",
            "ownership_domain": "nft:inet:input",
            "deadline_seconds": 60,
            "deadline_wall": 1_060,
            "checkpoint_digest": checkpoint.integrity,
            "boot_id": "boot",
        });
        assert!(recovery_arm_matches_record(&request, &record));

        for (field, bad_value) in [
            ("transaction_id", serde_json::json!("other")),
            ("ownership_domain", serde_json::json!("nft:other:input")),
            ("deadline_seconds", serde_json::json!(61)),
            ("deadline_wall", serde_json::json!(1_061)),
            ("checkpoint_digest", serde_json::json!("tampered")),
            ("boot_id", serde_json::json!("different-boot")),
        ] {
            let mut tampered = request.clone();
            tampered[field] = bad_value;
            assert!(!recovery_arm_matches_record(&tampered, &record), "{field}");
        }

        let mut missing_deadline = request;
        missing_deadline
            .as_object_mut()
            .unwrap()
            .remove("deadline_wall");
        assert!(!recovery_arm_matches_record(&missing_deadline, &record));
    }

    #[test]
    fn automatic_discovery_format_follows_stdout_destination() {
        assert!(matches!(
            resolve_discovery_format(DiscoveryFormat::Auto, true),
            DiscoveryFormat::Human
        ));
        assert!(matches!(
            resolve_discovery_format(DiscoveryFormat::Auto, false),
            DiscoveryFormat::Json
        ));
        assert!(matches!(
            resolve_discovery_format(DiscoveryFormat::Json, true),
            DiscoveryFormat::Json
        ));
    }

    #[test]
    fn discovery_report_hides_records_until_verbose_mode() {
        let mut snapshot: serde_json::Value =
            serde_json::from_str(include_str!("../../../examples/empty-snapshot.json"))
                .expect("valid snapshot fixture");
        snapshot["docker"]["containers"] = serde_json::json!([
            {
                "logical_identity": {"value": "docker:fixture/web", "source": "ComposeLabels"},
                "instance": {"id": "fixture-id", "replica_key": "web"},
                "lifecycle": "Running",
                "operational_status": "Running",
                "network_mode": "Bridge",
                "configured_publications": [],
                "observed_endpoints": [{
                    "instance_id": "fixture-id",
                    "host": {"address": "192.0.2.10", "port": 8080},
                    "container_port": 80,
                    "container_addresses": [],
                    "protocol": "Tcp",
                    "family": "Ipv4",
                    "network_mode": "Bridge",
                    "mechanism": "Nat",
                    "provenance": "DockerInspection"
                }]
            }
        ]);
        snapshot["host"]["interfaces"]["records"] = serde_json::json!([
            {"index": 7, "name": "fixture0", "administrative_state": "Up", "operational_state": "Up"}
        ]);
        snapshot["host"]["routes"]["records"] = serde_json::json!([
            {
                "family": "Ipv4",
                "destination": "192.0.2.0",
                "prefix_length": 24,
                "gateway": null,
                "interface_index": 7,
                "interface_name": "fixture0",
                "table": 254,
                "metric": 10,
                "route_type": "Unicast"
            }
        ]);
        let snapshot: ObservationSnapshot =
            serde_json::from_value(snapshot).expect("valid typed snapshot fixture");

        let summary = render_discovery_human(&snapshot, false, false);
        assert!(summary.contains("1 container(s), 1 observed endpoint(s)"));
        assert!(summary.contains("firewall mode: unknown"));
        assert!(!summary.contains("docker:fixture/web"));
        assert!(!summary.contains("fixture0"));
        assert!(!summary.contains("192.0.2.0/24"));

        let details = render_discovery_human(&snapshot, false, true);
        assert!(details.contains("docker:fixture/web"));
        assert!(details.contains("192.0.2.10:8080 -> container:80"));
        assert!(details.contains("interface fixture0"));
        assert!(details.contains("route 192.0.2.0/24"));
        assert!(details.contains("admin up, link up"));
        assert!(details.contains("IPv4"));
        assert!(!details.contains("Ipv4"));
        assert!(!details.contains("Running"));
        assert!(!details.contains("Unicast"));
        assert_eq!(
            escape_terminal_text("safe\n\u{1b}[31m"),
            "safe\\u{000a}\\u{001b}[31m"
        );
    }
}

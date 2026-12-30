use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use std::io::IsTerminal;
use std::path::PathBuf;

mod command_host;
mod docker_engine;
mod dry_run;
mod lockout;
mod nft_apply;
mod observe;
mod service;

#[derive(Parser)]
#[command(
    name = "manyfw",
    version,
    about = "Policy-first firewall manager. Read-only except the opt-in, experimental Apply (--experimental), which changes the host firewall under a confirmation deadline with automatic rollback."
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
        /// TOML policy file.
        #[arg(short, long, value_name = "POLICY")]
        file: PathBuf,
    },
    /// Summarize a TOML policy, or emit a planner bundle from --input or --observe (read-only).
    #[command(
        after_help = "With --file, print a deterministic policy summary; it is not an executable kernel ruleset.\n\
With --input, emit the versioned JSON planner bundle for a normalized PlannerInput artifact. \
Neither mode reads live firewall state.\n\n\
With --file and --observe (read-only, needs root; experimental: it needs --experimental, like Apply, because its capability probe runs `nft --check`), observe this host (Docker, the network, \
and the firewall: the nftables listing, an `nft --check` capability probe that never commits, \
and the verified DNAT of published Docker services), plan the policy against it, and emit the \
same JSON planner bundle as --input, so `apply -f <bundle>` accepts it. A blocked plan still \
emits its bundle (exit 0) and says why on stderr.\n\n\
--bind (with --input or --observe) binds the bundle to the live ManyFW-owned table at review time, \
exactly like `manyfw bind`: with --observe the owned state is read before the observation, so \
the binding dates it. It only reads firewall state and needs root to list `inet manyfw`. \
Apply refuses the bundle if that owned state later changes; re-plan and review again.",
        group(ArgGroup::new("bind_target").args(["input", "observe"]).multiple(true))
    )]
    Plan {
        /// TOML policy to summarize (or to plan with --observe).
        #[arg(
            short,
            long,
            value_name = "POLICY",
            required_unless_present = "input",
            conflicts_with = "input"
        )]
        file: Option<PathBuf>,
        /// Normalized PlannerInput JSON; emits a versioned planner bundle.
        #[arg(long, value_name = "PLANNER_INPUT", visible_alias = "diagnostic-input")]
        input: Option<PathBuf>,
        /// Observe this host (root, read-only) and plan --file against it; emits the planner bundle.
        #[arg(long, requires = "file", conflicts_with = "input")]
        observe: bool,
        /// Explicitly opt in to --observe, which runs `nft --check` on this host (experimental).
        #[arg(long, requires = "observe", conflicts_with = "input")]
        experimental: bool,
        /// Bind the emitted bundle to the live ManyFW-owned state now, at review time.
        #[arg(long, requires = "bind_target")]
        bind: bool,
        /// Policy-summary format; auto is human in a terminal and JSON otherwise.
        #[arg(short = 'F', long, value_enum, default_value_t = OutputFormat::Human, conflicts_with_all = ["input", "observe"])]
        format: OutputFormat,
    },
    /// Evaluate a normalized policy against a read-only observation snapshot.
    Audit {
        /// TOML policy file.
        #[arg(short, long, value_name = "POLICY")]
        file: PathBuf,
        /// JSON snapshot produced by discovery; no live collection is performed.
        #[arg(short, long)]
        snapshot: PathBuf,
        /// Output format; auto is human in a terminal and JSON otherwise.
        #[arg(short = 'F', long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
    },
    /// Explain one stable service identity from a read-only observation snapshot.
    Explain {
        /// TOML policy file.
        #[arg(short, long, value_name = "POLICY")]
        file: PathBuf,
        /// JSON snapshot produced by discovery; no live collection is performed.
        #[arg(short, long)]
        snapshot: PathBuf,
        /// Stable identity or unique short Docker service selector.
        service: String,
        /// Output format; auto is human in a terminal and JSON otherwise.
        #[arg(short = 'F', long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
    },
    /// Collect a read-only Docker/host observation snapshot.
    Discover {
        /// Write JSON to this file, or `-` for stdout.
        #[arg(short, long, default_value = "-")]
        output: PathBuf,
        /// Stdout format; auto is human in a terminal and JSON otherwise. Files are always JSON.
        #[arg(short = 'F', long, value_enum, default_value_t = OutputFormat::Auto)]
        format: OutputFormat,
        /// Include individual addresses, listeners, routes, and every Docker endpoint.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Apply a reviewed, bound planner bundle or a TOML policy (experimental; opt-in with --experimental).
    #[command(
        after_help = "Experimental. Requires --experimental, root, and an active recovery supervisor \
(systemd or OpenRC). It changes this host's firewall: review the plan first (`plan --observe --bind`, \
`--dry-run`). Prints a transaction ID and a one-time confirmation token; unconfirmed changes roll back \
at the deadline.\n\n\
Over a remote connection (an SSH session this command descends from), Apply first simulates a NEW \
connection with the same addresses against the planned rules and refuses, before changing anything, \
a plan that would drop or reject it or whose effect on it is unknown (--allow-management-change \
skips this check only).\n\n\
FILE is a bound planner bundle (JSON, from `plan --input <PLANNER_INPUT> --bind` or \
`plan -f <POLICY> --observe --bind`) when its first non-blank character is `{`, and a TOML \
policy otherwise. With a policy, one process reads the owned state, observes Docker, the host \
and the firewall, probes capabilities with `nft --check`, plans, binds, and runs the same \
transaction as for a bundle; the report says which source the plan came from.\n\n\
--dry-run runs every admission check read-only (the change is validated with `nft --check`) \
and records no transaction."
    )]
    Apply {
        /// Bound planner bundle (JSON) or TOML policy.
        #[arg(short, long, value_name = "FILE")]
        file: PathBuf,
        /// Explicitly opt in to the isolated experimental Apply path.
        #[arg(long)]
        experimental: bool,
        /// Confirmation deadline in seconds (1-300).
        #[arg(short, long, value_name = "SECONDS", default_value_t = 60)]
        timeout: u64,
        /// Run every admission check without changing firewall state or recording a transaction.
        #[arg(long)]
        dry_run: bool,
        /// Apply even if a new connection like the one this command runs over would be cut.
        #[arg(long)]
        allow_management_change: bool,
    },
    /// Bind a planner bundle to the live ManyFW-owned table (read-only).
    #[command(
        after_help = "Bind when the plan is produced and reviewed (`plan --input <PLANNER_INPUT> --bind` does both). \
Apply refuses the bundle once `inet manyfw` no longer matches the bound state, so a stale \
bundle cannot overwrite a newer transaction; re-plan and review again after a refusal. \
Needs root to list the owned table."
    )]
    Bind {
        /// Unbound planner bundle from `plan --input`.
        #[arg(short, long, value_name = "BUNDLE")]
        file: PathBuf,
        /// Write the bound bundle to this file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Confirm a pending Apply; the one-time token is read from stdin.
    #[command(
        after_help = "Confirm only from a NEW connection opened after Apply (for example `ssh -o \
ControlPath=none -o ControlMaster=no <host>`), never from the session that ran Apply, a tmux or \
screen inside it, or an SSH ControlMaster. ManyFW refuses a confirmation over a connection that \
was already open when the change was applied: a session the new rules would cut may survive on its \
established connection, so confirming from it would make a lockout permanent. If a new connection \
fails, do not confirm: the change rolls back at the deadline.\n\n\
On the physical or serial console, where no connection carries the command, use --console; it \
needs a controlling terminal that is /dev/ttyN, /dev/ttyS*, /dev/ttyAMA* or /dev/hvc*, never a \
pseudo-terminal (tmux, screen, or sudo's use_pty, the default of sudo-rs on Ubuntu 26.04: log \
in as root on the console).\n\n\
Tailscale SSH is not recognised as a new connection (no inbound SSH socket carries it): confirm \
from an OpenSSH connection, over the tailnet or not, or from the console."
    )]
    Confirm {
        /// Transaction ID printed by `apply` (`transaction_id`, for example mfw-…).
        transaction_id: String,
        /// Confirm from the physical or serial console.
        #[arg(long)]
        console: bool,
    },
    /// Report drift in confirmed Docker FORWARD drops (read-only).
    #[command(
        after_help = "Checks that each FORWARD drop of the latest confirmed transaction still covers its \
Docker identity: the identity still publishes the host port, and no other identity does. A \
recreated or readdressed container is not drift. Requires root and changes no \
rules. Exits non-zero for drift or unknown."
    )]
    ForwardCheck,
    /// Keep the owned docker: source sets covering the identities' running containers (--watch; a service).
    #[command(
        after_help = "--watch follows Docker's container and network events and keeps ManyFW's owned docker: \
source set pairs (docker_src_*_a and docker_src_*_b in inet manyfw) covering the addresses of \
the identities' running containers on the planned networks, inside their subnets. It only ever \
CREATES elements (nft `create element`: an add that fails if the element exists, so an existing \
element is never updated), each with a timeout of at most 30 seconds anchored to the Docker \
observation it came from, alternating between the two sets of a pair to renew one: it never \
deletes, updates, or flushes anything, on any path (a stop signal, Docker being unreachable, \
drift, repeated failures). What it stops justifying, or what stays when it stops, expires on its \
own within 30 seconds. \
Normally run by the packaged manyfw-docker-sync systemd or OpenRC service; requires root. \
There is no --flush: nothing deletes these elements."
    )]
    DockerSync {
        /// Run continuously, following Docker's events (a service).
        #[arg(long, required = true)]
        watch: bool,
    },
    /// Install and enable ManyFW's systemd or OpenRC services (root).
    #[command(
        after_help = "Installs the unit files built into this executable; enables, starts, and \
verifies manyfw-recovery and, only when the confirmed policy has docker: sources, \
manyfw-docker-sync; and enables manyfw-restore without starting it, so the latest confirmed \
policy is restored at the next boot. It does not change inet manyfw: the live policy is changed \
only by `manyfw apply`, with its confirmation deadline. Run it again after confirming a policy \
with docker: sources, and after upgrading ManyFW. Refuses while a transaction is pending, without \
a running systemd or OpenRC, when this executable is not /usr/bin/manyfw, and over a unit file \
that is not ManyFW's. Exits 0 only when every service is in that state; 1 otherwise, naming each \
one's."
    )]
    Enable,
    /// Stop and remove ManyFW's services and delete only ManyFW's own table (root).
    #[command(
        after_help = "Stops and disables ManyFW's services, deletes only the verified inet manyfw \
table by its kernel handle, and removes the unit files `enable` installed. Other managers' rules \
and services, hand-installed unit files, and /var/lib/manyfw are left alone. This opens the host \
to whatever the other firewall managers allow. Refuses while a transaction is pending or in \
rollback_failure."
    )]
    Disable,
    /// Report the confirmed policy and whether this host still matches it (read-only, root).
    #[command(
        after_help = "Reports the latest confirmed transaction, any pending one, whether inet manyfw \
still is that plan's table, the last boot restore, docker-sync health, the host addresses its NAT \
entries froze, Apply's admission of the confirmed plan against the live host (foreign conflicts \
included), and the forward-check report. It changes nothing. Anything that cannot be observed is \
unknown, never healthy. Exits 0 only when the overall state is healthy; 1 otherwise (degraded, \
unknown, or no confirmed plan), and 1 with a diagnostic on stderr without root."
    )]
    Status {
        /// Output format; auto is human in a terminal and JSON otherwise.
        #[arg(short = 'F', long, value_enum, default_value_t = OutputFormat::Auto)]
        format: OutputFormat,
    },
    /// Run the recovery supervisor (--watch), retry one rollback (--rollback), or restore the confirmed policy at boot (--boot-restore).
    #[command(
        after_help = "--watch runs continuously as the independent recovery worker, normally started by the \
packaged systemd or OpenRC service. --rollback retries a recorded ownership-scoped \
rollback after operator remediation. --boot-restore recreates inet manyfw from the latest \
CONFIRMED transaction, once, normally started by the packaged manyfw-restore service before the \
network is up; it needs root and the root-owned executable, submits only an exclusive create of \
ManyFW's own table, leaves a pending transaction to --watch, and exits 1 with the reason when it \
refuses. Exactly one is required.",
        group(ArgGroup::new("mode").required(true).args(["watch", "rollback", "boot_restore"]))
    )]
    Recover {
        /// Run continuously as the recovery supervisor (systemd or OpenRC service).
        #[arg(long)]
        watch: bool,
        /// Retry a recorded ownership-scoped rollback after operator remediation.
        #[arg(long, value_name = "TRANSACTION_ID")]
        rollback: Option<String>,
        /// Restore the latest confirmed policy once (the manyfw-restore boot service).
        #[arg(long)]
        boot_restore: bool,
    },
}

/// Output format shared by the read-only reporting commands.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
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
    if matches!(cli.command, Command::ForwardCheck) {
        nft_apply::warn_if_untrusted_executable();
        let report = nft_apply::forward_check();
        println!("{}", serde_json::json!(report));
        if !report.is_success() {
            std::process::exit(1);
        }
        return;
    }
    let color = color_enabled_for(cli.color, std::io::stderr().is_terminal());
    let structured_stage = match &cli.command {
        Command::Apply { dry_run: true, .. } => Some("apply_dry_run"),
        Command::Apply { .. } | Command::Confirm { .. } | Command::Recover { .. } => {
            Some("apply_or_recovery")
        }
        Command::DockerSync { .. } => Some("docker_sync"),
        Command::Enable => Some("enable"),
        Command::Disable => Some("disable"),
        Command::Status { .. } => Some("status"),
        _ => None,
    };
    if let Err(e) = run(cli) {
        if let Some(stage) = structured_stage {
            eprintln!(
                "{}",
                serde_json::json!({
                    "status": "error",
                    "stage": stage,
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
            dry_run: true,
            allow_management_change,
        } => {
            return run_apply_dry_run(file, *experimental, *timeout, *allow_management_change);
        }
        Command::Apply {
            file,
            experimental,
            timeout,
            dry_run: false,
            allow_management_change,
        } => {
            return run_apply(file, *experimental, *timeout, *allow_management_change);
        }
        Command::Bind { file, output } => {
            nft_apply::warn_if_untrusted_executable();
            return run_bind(file, output.as_deref());
        }
        Command::Confirm {
            transaction_id,
            console,
        } => {
            return run_confirm(transaction_id, *console);
        }
        Command::Status { format } => {
            nft_apply::warn_if_untrusted_executable();
            let report = nft_apply::run_status()?;
            match resolve_output_format(*format, std::io::stdout().is_terminal()) {
                OutputFormat::Human => {
                    for line in report.human().lines() {
                        println!("{}", escape_terminal_text(line));
                    }
                }
                _ => println!("{}", serde_json::to_string(&report)?),
            }
            if !report.is_healthy() {
                std::process::exit(1);
            }
            return Ok(());
        }
        Command::Enable => {
            service::finish_enable(&service::enable(&service::LiveSystem)?)?;
            return Ok(());
        }
        Command::Disable => {
            let report = service::disable(&service::LiveSystem)?;
            println!("{}", serde_json::to_string(&report)?);
            return Ok(());
        }
        Command::Recover {
            boot_restore: true, ..
        } => {
            let result = nft_apply::run_boot_restore()?;
            println!("{}", serde_json::to_string(&result)?);
            return Ok(());
        }
        Command::Recover {
            watch, rollback, ..
        } => {
            return run_recovery_worker(*watch, rollback.as_deref());
        }
        Command::DockerSync { .. } => {
            nft_apply::warn_if_untrusted_executable();
            nft_apply::run_docker_sync_watch()?;
            return Ok(());
        }
        Command::Plan {
            file: Some(file),
            observe: true,
            bind,
            experimental,
            ..
        } => {
            // The observation runs `nft --check` (which can load kernel
            // modules), so it has Apply's opt-in, --experimental, and needs
            // root; it is read-only and needs no recovery supervisor.
            check_observe_opt_in(*experimental)?;
            nft_apply::NftBackend::require_privileged()?;
            nft_apply::warn_if_untrusted_executable();
            return run_plan_observe(file, *bind);
        }
        Command::Plan {
            input: Some(input),
            bind,
            ..
        } => {
            if *bind {
                nft_apply::warn_if_untrusted_executable();
            }
            let bundle = planner_bundle_output(&std::fs::read(input)?, *bind, || {
                nft_apply::NftBackend.live_owned_state_binding()
            })?;
            println!("{}", serde_json::to_string_pretty(&bundle)?);
            return Ok(());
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
        | Command::Plan {
            file: Some(file), ..
        }
        | Command::Audit { file, .. }
        | Command::Explain { file, .. } => file,
        Command::Plan { file: None, .. } => {
            unreachable!("clap requires --file or --input for plan")
        }
        Command::Apply { .. }
        | Command::Bind { .. }
        | Command::Confirm { .. }
        | Command::ForwardCheck
        | Command::DockerSync { .. }
        | Command::Recover { .. }
        | Command::Enable
        | Command::Disable
        | Command::Status { .. } => unreachable!(),
        Command::Discover { .. } => unreachable!("discovery is handled before policy loading"),
    };
    let input = std::fs::read_to_string(file)?;
    let report = manyfw_core::parse_and_normalize(&input)?;
    let policy = report.policy;
    let diagnostics = report.diagnostics;
    let stdout_is_terminal = std::io::stdout().is_terminal();
    match cli.command {
        Command::Plan { format, .. }
            if matches!(
                resolve_output_format(format, stdout_is_terminal),
                OutputFormat::Json
            ) =>
        {
            println!(
                "{}",
                serde_json::to_string_pretty(&plan_summary_json(&policy, &diagnostics))?
            );
        }
        Command::Check { .. } => {
            let nat_summary = if policy.nat.is_empty() {
                String::new()
            } else {
                format!(", {} NAT entries", policy.nat.len())
            };
            println!(
                "{}",
                paint(
                    &format!(
                        "Valid schema v{} — {} zones, {} rules{nat_summary}",
                        policy.version,
                        policy.zones.len(),
                        policy.rules.len()
                    ),
                    "1;32",
                    use_color
                )
            );
            print_diagnostics(&diagnostics, use_color);
            // Only `check` points v1 policies to v2: the normalized report
            // and `plan` output stay unchanged for v1.
            if let Some(migration) = manyfw_core::migration_diagnostic(&policy) {
                print_diagnostics(&[migration], use_color);
            }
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
            if policy.version >= 2 {
                println!(
                    "  schema v2 policy: this summary lists its entries only; `plan --file <POLICY> --observe` (root) plans it against this host"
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
            for entry in &policy.nat {
                println!(
                    "  nat  {:<28} priority={:<5} {}",
                    paint(&escape_terminal_text(&entry.id), "1", use_color),
                    entry.priority,
                    nat_label(entry)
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
            match resolve_output_format(format, stdout_is_terminal) {
                OutputFormat::Json => print!("{}", report.json()?),
                _ => print!("{}", render_audit_human(&report, use_color)),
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
            match resolve_output_format(format, stdout_is_terminal) {
                OutputFormat::Json => print!("{}", explanation.json()?),
                _ => print!("{}", render_explanation_human(&explanation, use_color)),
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
        Command::Apply { .. }
        | Command::Bind { .. }
        | Command::Confirm { .. }
        | Command::ForwardCheck
        | Command::DockerSync { .. }
        | Command::Recover { .. }
        | Command::Enable
        | Command::Disable
        | Command::Status { .. } => unreachable!(),
    }
    Ok(())
}

fn run_discover(
    output: &std::path::Path,
    format: OutputFormat,
    color: bool,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if output != std::path::Path::new("-") && matches!(format, OutputFormat::Human) {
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

/// Versioned planner bundle for a normalized PlannerInput artifact. Pure: no
/// live state is read.
fn planner_bundle(input_bytes: &[u8]) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let input: manyfw_core::backend::PlannerInput = serde_json::from_slice(input_bytes)?;
    let plan = manyfw_core::backend::Planner::plan(&input);
    Ok(serde_json::json!({"input":input,"plan":plan}))
}

/// `plan --input` output. `read_live_binding` is called only for `--bind`, so
/// plain planning never reads live firewall state.
fn planner_bundle_output(
    input_bytes: &[u8],
    bind: bool,
    read_live_binding: impl FnOnce() -> manyfw_core::transaction::Result<String>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let bundle = planner_bundle(input_bytes)?;
    if !bind {
        return Ok(bundle);
    }
    bind_bundle_live(&serde_json::to_vec(&bundle)?, read_live_binding)
}

/// JSON form of the `plan --file` policy summary.
fn plan_summary_json(
    policy: &manyfw_core::NormalizedPolicy,
    diagnostics: &[manyfw_core::Diagnostic],
) -> serde_json::Value {
    let explanations = if policy.default_action == manyfw_core::Action::Deny {
        vec![manyfw_core::backend::MANAGED_DEFAULT_DENY_EXPLANATION]
    } else {
        Vec::new()
    };
    serde_json::json!({
        "version": 1,
        "kind": "policy_summary",
        "executable": false,
        "notice": "policy preview only; read-only and not an executable kernel ruleset",
        "diagnostics": diagnostics,
        "explanations": explanations,
        "policy": policy,
    })
}

#[derive(serde::Deserialize)]
struct ApplyBundle {
    input: manyfw_core::backend::PlannerInput,
    plan: manyfw_core::backend::DiagnosticPlan,
    /// Owned-state binding added by `manyfw bind`. Bundles without it are
    /// refused by Apply rather than bound implicitly to the live state.
    #[serde(default)]
    owned_state_binding: Option<OwnedStateBinding>,
}

const BUNDLE_BINDING_KEY: &str = "owned_state_binding";
const OWNED_TABLE_NAME: &str = "inet manyfw";
/// What a FORWARD drop matches, recorded in the binding of a bundle with
/// FORWARD operations so the reviewed semantics are the installed ones.
/// `publication-v1`: a forwarded connection whose original destination was
/// translated (DNAT) to the published host port and protocol (and host
/// address when the publication names one), not the container address.
const FORWARD_MATCH_SEMANTICS: &str = "publication-v1";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedStateBinding {
    version: u32,
    table: String,
    /// `absent`, or `sha256:<hex>` of the canonical owned table.
    state: String,
    /// FORWARD matching semantics the bundle was reviewed under; required
    /// when the plan has FORWARD operations, absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    forward_match: Option<String>,
}

impl OwnedStateBinding {
    fn new(state: String, has_forward_rules: bool) -> Self {
        Self {
            version: 1,
            table: OWNED_TABLE_NAME.to_owned(),
            state,
            forward_match: has_forward_rules.then(|| FORWARD_MATCH_SEMANTICS.to_owned()),
        }
    }

    /// Refuses a FORWARD bundle reviewed under other (or unrecorded)
    /// matching semantics, such as one bound when drops matched the
    /// container addresses: Apply would install a drop it was not reviewed
    /// as. INPUT-only bundles carry no FORWARD semantics.
    fn validate_forward_match(&self, has_forward_rules: bool) -> Result<(), String> {
        match (has_forward_rules, self.forward_match.as_deref()) {
            (_, Some(semantics)) if semantics != FORWARD_MATCH_SEMANTICS => Err(format!(
                "planner bundle was bound under unsupported FORWARD matching semantics {semantics:?}; re-plan, bind, and review it again (`manyfw plan --input <planner-input> --bind`)"
            )),
            (true, None) => Err(format!(
                "planner bundle has FORWARD drops but its binding does not record the FORWARD matching semantics it was reviewed under (bound by an older ManyFW, when drops matched container addresses); Apply now installs drops that match the publication ({FORWARD_MATCH_SEMANTICS}): re-plan, bind, and review it again (`manyfw plan --input <planner-input> --bind`)"
            )),
            _ => Ok(()),
        }
    }

    fn validated_state(&self) -> Result<&str, String> {
        let digest_valid = self.state.strip_prefix("sha256:").is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
        if self.version != 1
            || self.table != OWNED_TABLE_NAME
            || !(self.state == nft_apply::OWNED_STATE_ABSENT || digest_valid)
        {
            return Err("planner bundle has an unsupported or malformed owned-state binding; re-plan and bind it at review time with `manyfw plan --input <planner-input> --bind`, then review it again".into());
        }
        Ok(&self.state)
    }
}

/// Parses a bundle and verifies its plan is the deterministic result of its
/// input. The owned-state binding is returned separately when present.
fn parse_bundle(bytes: &[u8]) -> Result<ApplyBundle, String> {
    let bundle: ApplyBundle = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid planner bundle: {error}"))?;
    let current_plan = manyfw_core::backend::Planner::plan(&bundle.input);
    if current_plan != bundle.plan || !bundle.plan.matches_input(&bundle.input) {
        return Err("planner bundle is stale or does not match its normalized input".into());
    }
    Ok(bundle)
}

/// Apply-side bundle admission: the bundle must be current with its input and
/// carry a well-formed owned-state binding. A missing binding is a
/// backward-incompatible refusal, never an implicit bind to the live state.
fn parse_apply_bundle(bytes: &[u8]) -> Result<(ApplyBundle, String), String> {
    let bundle = parse_bundle(bytes)?;
    let binding = bundle.owned_state_binding.as_ref().ok_or_else(|| {
        "planner bundle lacks an owned-state binding (bundle format change); bind it when the plan is produced and reviewed (`manyfw plan --input <planner-input> --bind`, or `manyfw bind --file <bundle> --output <bound>` right after planning) so it cannot overwrite newer ManyFW-owned state".to_owned()
    })?;
    let state = binding.validated_state()?.to_owned();
    binding.validate_forward_match(bundle_has_forward_rules(&bundle))?;
    Ok((bundle, state))
}

/// What the FILE of `apply -f` is: a bound planner bundle (JSON), or a TOML
/// policy to observe the host for and plan (#65 stage 6, ADR-0007 3.1).
enum ApplyInput {
    Bundle(Vec<u8>),
    Policy(Box<manyfw_core::NormalizedPolicy>),
}

/// Tells a bundle from a policy: a leading UTF-8 byte-order mark is
/// ignored, and the file is a bundle when its first non-whitespace byte is
/// `{`, otherwise a TOML policy (`parse_and_normalize`). Anything else (an
/// empty file, a JSON array, text that is no valid policy) is refused with
/// both parse errors, so neither reading is hidden.
fn classify_apply_input(bytes: &[u8]) -> Result<ApplyInput, String> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{') {
        return Ok(ApplyInput::Bundle(bytes.to_vec()));
    }
    let bundle_error = match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(_) => "it is JSON, but a planner bundle is a JSON object".to_owned(),
        Err(error) => error.to_string(),
    };
    let policy_error = match std::str::from_utf8(bytes) {
        Ok(text) => match manyfw_core::parse_and_normalize(text) {
            Ok(report) => return Ok(ApplyInput::Policy(Box::new(report.policy))),
            Err(error) => error.to_string(),
        },
        Err(error) => format!("the file is not UTF-8: {error}"),
    };
    Err(format!(
        "the file is neither a planner bundle nor a TOML policy; as a bundle: {bundle_error}; as a policy: {policy_error}"
    ))
}

/// A policy planned against this host, as one in-memory bound bundle: the
/// owned-state binding is read before the observation, a plan the planner
/// refuses is never bound, and the bytes are what `plan --observe --bind`
/// would print, so the existing `parse_apply_bundle` and Apply path run on
/// them unchanged.
fn policy_bundle_bytes(
    sources: &dyn observe::ObserveSources,
    policy: manyfw_core::NormalizedPolicy,
) -> Result<Vec<u8>, String> {
    let observed = observe::plan_policy(sources, policy).map_err(|error| error.diagnostic())?;
    let reasons = observed.refusal_reasons();
    if !reasons.is_empty() {
        return Err(format!("planner refused: {}", reasons.join("; ")));
    }
    let bytes = serde_json::to_vec(&observed.bundle()).map_err(|error| error.to_string())?;
    let bound = bind_bundle(&bytes, observed.binding)?;
    serde_json::to_vec(&bound).map_err(|error| error.to_string())
}

/// The bundle Apply works from and where it came from: `bytes` is a bundle,
/// or a policy planned against `sources`.
fn read_apply_input(
    bytes: &[u8],
    sources: &dyn observe::ObserveSources,
) -> Result<(ApplyBundle, String, &'static str), String> {
    let (bundle_bytes, source) = match classify_apply_input(bytes)? {
        ApplyInput::Bundle(bundle) => (bundle, "bundle"),
        ApplyInput::Policy(policy) => (policy_bundle_bytes(sources, *policy)?, "policy"),
    };
    let (bundle, binding) = parse_apply_bundle(&bundle_bytes)?;
    Ok((bundle, binding, source))
}

/// ADR-0007 3.4: every operation of the plan, by the owned chain it is
/// written to (`input`, `forward`, `output`, `dstnat`, `srcnat`).
fn operations_by_chain(
    plan: &manyfw_core::backend::DiagnosticPlan,
) -> std::collections::BTreeMap<&'static str, Vec<String>> {
    use manyfw_core::backend::{PacketPath, PlanOperation};
    let chain = |path: &PacketPath| match path {
        PacketPath::Input => "input",
        PacketPath::Forward => "forward",
        PacketPath::Output => "output",
    };
    let mut chains = std::collections::BTreeMap::<&'static str, Vec<String>>::new();
    for operation in &plan.operations {
        let (name, text) = match operation {
            PlanOperation::EnsureRule {
                rule_id,
                path,
                family,
                action,
                ..
            } => (
                chain(path),
                format!("rule {rule_id}: {} ({family:?})", action_label(*action)),
            ),
            PlanOperation::SetManagedDefault {
                action,
                path,
                family,
                ..
            } => (
                chain(path),
                format!("default {} ({family:?})", action_label(*action)),
            ),
            PlanOperation::ConnectionState { path, family, .. } => {
                (chain(path), format!("connection state ({family:?})"))
            }
            PlanOperation::ForwardIngressExemption { family, .. } => {
                ("forward", format!("ingress exemption ({family:?})"))
            }
            PlanOperation::EnsureTranslation {
                nat_id,
                chain: nat_chain,
                ..
            } => (
                match nat_chain {
                    manyfw_core::NatChain::Dstnat => "dstnat",
                    manyfw_core::NatChain::Srcnat => "srcnat",
                },
                format!("translation {nat_id}"),
            ),
            PlanOperation::EnsureTranslationAccept { nat_id, path, .. } => {
                (chain(path), format!("derived accept {nat_id}"))
            }
            PlanOperation::Diagnostic { .. } => continue,
        };
        chains.entry(name).or_default().push(text);
    }
    chains
}

/// `plan --file <POLICY> --observe [--bind]`: the planner bundle of the
/// policy against this host, and the reasons it is blocked, if it is.
fn plan_observe_output(
    sources: &dyn observe::ObserveSources,
    policy: manyfw_core::NormalizedPolicy,
    bind: bool,
) -> Result<(serde_json::Value, Vec<String>), String> {
    let observed = observe::plan_policy(sources, policy).map_err(|error| error.diagnostic())?;
    let mut bundle = observed.bundle();
    if bind {
        // The binding was read before the observation (the owned state,
        // not a second read), so it dates what the plan observed.
        bundle = bind_bundle(
            &serde_json::to_vec(&bundle).map_err(|error| error.to_string())?,
            observed.binding.clone(),
        )?;
    }
    Ok((bundle, observed.refusal_reasons()))
}

fn run_plan_observe(file: &std::path::Path, bind: bool) -> Result<(), Box<dyn std::error::Error>> {
    let report = manyfw_core::parse_and_normalize(&std::fs::read_to_string(file)?)?;
    let (bundle, reasons) = plan_observe_output(&observe::LiveSources::new(), report.policy, bind)?;
    println!("{}", serde_json::to_string_pretty(&bundle)?);
    for warning in bundle["plan"]["input_warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|warning| warning.as_str())
    {
        eprintln!("warning: {}", escape_terminal_text(warning));
    }
    for reason in reasons {
        eprintln!("plan is blocked: {}", escape_terminal_text(&reason));
    }
    if !nft_apply::recovery_supervisor_ready() {
        eprintln!(
            "note: Apply and --dry-run would refuse: {}",
            nft_apply::RECOVERY_SUPERVISOR_REQUIRED
        );
    }
    Ok(())
}

/// Adds the owned-state binding to an unbound bundle, preserving every other
/// field. Already-bound bundles are refused so a reviewed binding is never
/// silently replaced; bind the original unbound plan again instead.
fn bind_bundle(bytes: &[u8], state: String) -> Result<serde_json::Value, String> {
    let has_forward_rules = bundle_has_forward_rules(&parse_bundle(bytes)?);
    let mut value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid planner bundle: {error}"))?;
    let object = value
        .as_object_mut()
        .ok_or("planner bundle must be a JSON object")?;
    if object.contains_key(BUNDLE_BINDING_KEY) {
        return Err(
            "planner bundle is already bound; bind the unbound plan output instead of rebinding"
                .into(),
        );
    }
    let binding = OwnedStateBinding::new(state, has_forward_rules);
    binding.validated_state()?;
    binding.validate_forward_match(has_forward_rules)?;
    object.insert(
        BUNDLE_BINDING_KEY.to_owned(),
        serde_json::to_value(binding).map_err(|error| error.to_string())?,
    );
    Ok(value)
}

/// Binds an unbound bundle to the live owned state. The bundle is validated
/// before `read_live_binding` touches live state. Shared by `bind` and
/// `plan --input --bind` so both capture the reviewed state identically.
fn bind_bundle_live(
    bytes: &[u8],
    read_live_binding: impl FnOnce() -> manyfw_core::transaction::Result<String>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    bind_bundle(bytes, nft_apply::OWNED_STATE_ABSENT.to_owned())?;
    // Read-only: lists and verifies `inet manyfw`; nothing is written to the
    // firewall. An unmarked or unverifiable table fails closed.
    let state = read_live_binding()?;
    Ok(bind_bundle(bytes, state)?)
}

fn run_bind(
    path: &std::path::Path,
    output: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    let bound = serde_json::to_string_pretty(&bind_bundle_live(&bytes, || {
        nft_apply::NftBackend.live_owned_state_binding()
    })?)?;
    match output {
        Some(output) => std::fs::write(output, format!("{bound}\n"))?,
        None => println!("{bound}"),
    }
    Ok(())
}

fn run_apply(
    path: &std::path::Path,
    experimental: bool,
    timeout: u64,
    allow_management_change: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = run_apply_on(
        &command_host::Live,
        path,
        experimental,
        timeout,
        allow_management_change,
    )?;
    println!("{report}");
    Ok(())
}

/// Apply against `host`, up to the report of a change awaiting confirmation.
fn run_apply_on<H: command_host::CommandHost>(
    host: &H,
    path: &std::path::Path,
    experimental: bool,
    timeout: u64,
    allow_management_change: bool,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use manyfw_core::transaction::{
        LinuxClock, OsTokenSource, TokenSource, TransactionError, TransactionRunner,
    };
    check_apply_opt_in(experimental, timeout)?;
    host.require_apply_ready()?;
    let (bundle, owned_state_binding, plan_source) =
        read_apply_input(&std::fs::read(path)?, host.observe_sources().as_ref())?;
    let has_forward_rules = bundle_has_forward_rules(&bundle);
    if bundle_needs_docker_revalidation(&bundle) {
        #[cfg(target_os = "linux")]
        revalidate_forward_docker(&bundle, &nft_apply::discover_live_docker())?;
        #[cfg(not(target_os = "linux"))]
        return Err("Apply of this plan requires live Linux Docker revalidation".into());
    }
    let mut warnings = apply_warnings(&bundle, host.live_foreign_rules(), has_forward_rules);
    // ADR-0007 4.8: judged against the live /etc/resolv.conf (read-only),
    // read only for a plan with an OUTPUT deny or reject, like the dry run.
    let output_warnings = bundle_output_warnings(&bundle, manyfw_linux::resolvers);
    let mut output_lines = output_warning_lines(&bundle, &output_warnings);
    warnings.extend(output_lines.iter().cloned());
    // ADR-0007 2.3: before anything changes.
    let surroundings = host.surroundings();
    let management = lockout::check_management_path(
        &bundle.plan.operations,
        surroundings.as_ref(),
        allow_management_change,
    )?;
    warnings.extend(management.warnings.iter().cloned());
    // A bundle's review shows them too.
    output_lines.extend(management.warnings);
    host.prepare_recovery_storage()?;
    let token_source = OsTokenSource;
    let transaction_id = token_source.token()?;
    let transaction_id = format!("mfw-{}", &transaction_id[..24]);
    let fingerprint = host.transaction_fingerprint()?;
    let plan = bound_transaction_plan(
        &bundle,
        &owned_state_binding,
        transaction_id.clone(),
        fingerprint,
        timeout,
    )
    .map_err(|error| explain_transaction_refusal(&bundle, error))?;
    let detected = management.report.connections.clone();
    let runner = TransactionRunner::new(host.backend(), host.store(), LinuxClock, token_source)
        // ADR-0007 2.2: what `confirm` judges its origin against.
        .with_committed_snapshot(Box::new(move || {
            lockout::connection_snapshot(surroundings.as_ref(), &detected)
                .map_err(TransactionError::Backend)
        }));
    // The operator sees the OUTPUT warnings before the batch is submitted,
    // even when Apply then fails or is interrupted (#65 stage-3 audit,
    // item 7); the success report repeats them.
    // A plan the product made from a policy is reviewed in full before it
    // is started (M3 of the cross-family audit): nobody reviewed a bundle
    // file made from it. A bundle was reviewed when it was planned, so its
    // review (the OUTPUT warnings, the plan's IPv6 INPUT warning, where to
    // confirm from) is printed only once every pre-mutation admission check
    // has passed, immediately before the batch is submitted: a refused bundle
    // Apply prints no review, only the one JSON diagnostic as the last line of
    // stderr (the contract `docs/SPECIFICATION.md` states: human review lines,
    // then the structured diagnostic last; consumers read the last line).
    let structured = (!output_lines.is_empty() && !output_warnings.is_empty())
        .then(|| serde_json::json!({ "output_warnings": &output_warnings }));
    let (runner, review) = if plan_source == "policy" {
        (runner, policy_review_lines(&bundle, &warnings))
    } else {
        let lines = bundle_review_lines(&bundle, &output_lines);
        let structured = structured.clone();
        let runner = runner.with_before_submit(Box::new(move || {
            write_review(&mut std::io::stderr().lock(), &lines, structured.clone()).map_err(
                |error| {
                    manyfw_core::transaction::TransactionError::Backend(format!(
                        "cannot write Apply's review: {error}"
                    ))
                },
            )
        }));
        (runner, Vec::new())
    };
    let confirmation =
        start_after_review(&mut std::io::stderr().lock(), &review, structured, || {
            // A step of docker-sync (a short, exclusive hold of the
            // transaction lock) may be running: `start` fails `Busy` before
            // it changes anything, so wait for it briefly and start again
            // rather than failing an Apply on a collision with the watcher's
            // periodic write (#65 stage-5 KVM run 48328154151). The lock is
            // never waited for beyond the bound, and never held by Apply
            // while it waits.
            retry_while_busy(
                || runner.start(plan.clone()),
                || false,
                std::thread::sleep,
                CONFIRM_BUSY_LIMIT,
                CONFIRM_BUSY_INTERVAL,
            )
            .map_err(|error| with_readmission_reason(error, &host.store(), &transaction_id))
        })?;
    let mut report = awaiting_confirmation_report(
        &bundle,
        &transaction_id,
        confirmation.expose_secret(),
        timeout,
        &warnings,
        &output_warnings,
        plan_source,
    )?;
    report["management"] = serde_json::to_value(&management.report)?;
    Ok(report)
}

/// Apply's report once the transaction awaits its confirmation. A planner
/// bundle's report gained exactly two additive fields in #65 stage 6,
/// `plan_source` and `operations_by_chain`; every other field, and every
/// planner artifact and emitted rule, is as before (the golden
/// `tests/golden/apply-report-bundle.json` shows the difference).
fn awaiting_confirmation_report(
    bundle: &ApplyBundle,
    transaction_id: &str,
    confirmation_token: &str,
    timeout: u64,
    warnings: &[String],
    output_warnings: &[manyfw_core::backend::OutputCutWarning],
    plan_source: &str,
) -> Result<serde_json::Value, serde_json::Error> {
    let has_forward_rules = bundle_has_forward_rules(bundle);
    let mut report = serde_json::json!({
        "status": "awaiting_confirmation",
        "transaction_id": transaction_id,
        "confirmation_token": confirmation_token,
        "confirm_instructions": CONFIRM_FROM_NEW_CONNECTION,
        "deadline_seconds": timeout,
        "warnings": warnings,
        "forward_default_closures": bundle.plan.forward_default_closures,
        "plan_source": plan_source,
        "operations_by_chain": operations_by_chain(&bundle.plan),
        "experimental": true,
        "environment": "host",
        "composition": apply_composition(has_forward_rules, bundle_has_output_rules(bundle)),
    });
    // Only plans with an OUTPUT deny that may cut a service carry the list,
    // so every other Apply output is unchanged.
    if !output_warnings.is_empty() {
        report["output_warnings"] = serde_json::to_value(output_warnings)?;
    }
    // ADR-0007 4.7: the translations and the accepts they derive, listed
    // only for a plan with a `[[nat]]` entry.
    let translations = bundle_translations(bundle);
    if !translations.is_empty() {
        report["translations"] = serde_json::to_value(&translations)?;
    }
    // ADR-0007 4.6: the owned docker: source sets and their identities,
    // listed only for a plan with a docker: source.
    let source_sets = bundle_docker_source_sets(bundle);
    if !source_sets.is_empty() {
        report["docker_source_sets"] = serde_json::to_value(&source_sets)?;
    }
    Ok(report)
}

/// Apply's `composition` note: which owned chains the plan writes.
fn apply_composition(forward: bool, output: bool) -> &'static str {
    match (forward, output) {
        (true, false) => {
            "INPUT and FORWARD: drops are terminal for packets reaching their hook; accepts do not override foreign drops or guarantee reachability"
        }
        (false, false) => {
            "INPUT only: drop is terminal for packets reaching this hook; accept does not override foreign drops or guarantee reachability"
        }
        (true, true) => {
            "INPUT, FORWARD and OUTPUT: drops are terminal for packets reaching their hook; accepts do not override foreign drops or guarantee reachability; output is accepted unless a rule says otherwise"
        }
        (false, true) => {
            "INPUT and OUTPUT: drops are terminal for packets reaching their hook; accepts do not override foreign drops or guarantee reachability; output is accepted unless a rule says otherwise"
        }
    }
}

/// The bundle's NAT translations and derived accepts, one line each, in
/// plan order (#65 stage 4); empty without a `[[nat]]` entry.
fn bundle_translations(bundle: &ApplyBundle) -> Vec<String> {
    bundle
        .plan
        .operations
        .iter()
        .filter_map(manyfw_core::backend::translation_summary)
        .collect()
}

/// The bundle's owned `docker:` source sets, with their identities and
/// planned networks (#65 stage 5); empty without a `docker:` source.
fn bundle_docker_source_sets(bundle: &ApplyBundle) -> Vec<manyfw_core::backend::DockerSourceSet> {
    manyfw_core::backend::docker_source_sets(&bundle.plan.operations)
}

/// Whether the bundle writes ManyFW's output chain (#65 stage 3).
fn bundle_has_output_rules(bundle: &ApplyBundle) -> bool {
    bundle.plan.operations.iter().any(|operation| {
        matches!(
            operation,
            manyfw_core::backend::PlanOperation::EnsureRule {
                path: manyfw_core::backend::PacketPath::Output,
                ..
            }
        )
    })
}

/// Whether the bundle has an OUTPUT deny or reject (ADR-0007 4.8 warnings).
fn bundle_has_output_denies(bundle: &ApplyBundle) -> bool {
    bundle.plan.operations.iter().any(|operation| {
        matches!(
            operation,
            manyfw_core::backend::PlanOperation::EnsureRule {
                path: manyfw_core::backend::PacketPath::Output,
                action: manyfw_core::Action::Deny | manyfw_core::Action::Reject,
                ..
            }
        )
    })
}

/// The ADR-0007 4.8 warnings of the bundle's OUTPUT denies, judged against
/// `resolvers` (Apply and the dry run read `/etc/resolv.conf` live) and the
/// planned host's addresses. Empty for a plan without an OUTPUT deny.
fn live_output_warnings(
    bundle: &ApplyBundle,
    resolvers: &manyfw_core::host::ResolverObservation,
) -> Vec<manyfw_core::backend::OutputCutWarning> {
    let local = bundle
        .input
        .observation
        .host()
        .addresses
        .records
        .iter()
        .map(|record| record.address)
        .collect::<Vec<_>>();
    manyfw_core::backend::output_cut_warnings(&bundle.plan.operations, resolvers, &local)
}

/// [`live_output_warnings`] for a bundle with an OUTPUT deny or reject;
/// `read` (the live `/etc/resolv.conf`) is never called for any other plan.
fn bundle_output_warnings(
    bundle: &ApplyBundle,
    read: impl FnOnce() -> manyfw_core::host::ResolverObservation,
) -> Vec<manyfw_core::backend::OutputCutWarning> {
    if bundle_has_output_denies(bundle) {
        live_output_warnings(bundle, &read())
    } else {
        Vec::new()
    }
}

/// Writes the OUTPUT warning `lines` and, when there are any, the
/// structured `warnings` (one JSON line) to `stderr` and flushes it, then
/// runs `start` (which submits the batch). Nothing is written for a plan
/// without OUTPUT warnings; a write failure refuses Apply before it starts.
#[cfg(test)]
fn start_after_output_warnings<T>(
    stderr: &mut dyn std::io::Write,
    lines: &[String],
    warnings: &[manyfw_core::backend::OutputCutWarning],
    start: impl FnOnce() -> Result<T, Box<dyn std::error::Error>>,
) -> Result<T, Box<dyn std::error::Error>> {
    let prefixed = lines
        .iter()
        .map(|line| format!("warning: {line}"))
        .collect::<Vec<_>>();
    let structured = (!lines.is_empty() && !warnings.is_empty())
        .then(|| serde_json::json!({ "output_warnings": warnings }));
    start_after_review(stderr, &prefixed, structured, start)
}

/// Writes the review `lines` (and one structured JSON line, if any) to
/// `stderr` and flushes it, then runs `start` (which submits the batch). A
/// write failure refuses Apply before it starts. Nothing is written for no
/// lines.
fn start_after_review<T>(
    stderr: &mut dyn std::io::Write,
    lines: &[String],
    structured: Option<serde_json::Value>,
    start: impl FnOnce() -> Result<T, Box<dyn std::error::Error>>,
) -> Result<T, Box<dyn std::error::Error>> {
    write_review(stderr, lines, structured)?;
    start()
}

/// Writes the review `lines` (and one structured JSON line, if any) and
/// flushes. Nothing is written for no lines.
fn write_review(
    stderr: &mut dyn std::io::Write,
    lines: &[String],
    structured: Option<serde_json::Value>,
) -> std::io::Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    for line in lines {
        writeln!(stderr, "{line}")?;
    }
    if let Some(structured) = structured {
        writeln!(stderr, "{structured}")?;
    }
    stderr.flush()
}

/// What an operator must see before Apply submits a plan the product made
/// from a policy it observed itself (nobody reviewed a bundle file): every
/// operation by owned chain, the publications the FORWARD default closes, and
/// the warnings. Printed and flushed BEFORE the batch is submitted, so that an
/// Apply that fails or is interrupted has still shown what it was about to do.
/// The confirmation token is never part of it: it exists only after the start.
fn policy_review_lines(bundle: &ApplyBundle, warnings: &[String]) -> Vec<String> {
    let mut lines = vec![
        "review: Apply observed this host and planned the policy; nothing has changed yet"
            .to_owned(),
    ];
    for (chain, operations) in operations_by_chain(&bundle.plan) {
        for operation in operations {
            lines.push(format!("review: {chain}: {operation}"));
        }
    }
    for closure in &bundle.plan.forward_default_closures {
        lines.push(format!("review: closure: {}", closure.rendered()));
    }
    lines.push(format!("review: confirm: {CONFIRM_FROM_NEW_CONNECTION}"));
    for warning in warnings {
        lines.push(format!("warning: {warning}"));
    }
    lines
}

/// What a bundle Apply shows before it starts: the OUTPUT warnings, the
/// plan's IPv6 INPUT warning (L1 of the stage-6 final audit: the bundle was
/// reviewed when it was planned, but this one is the last line of defence
/// before the batch commits), and where to confirm from.
fn bundle_review_lines(bundle: &ApplyBundle, output_lines: &[String]) -> Vec<String> {
    let mut lines = output_lines
        .iter()
        .chain(&bundle.plan.input_warnings)
        .map(|line| format!("warning: {line}"))
        .collect::<Vec<_>>();
    lines.push(format!("review: confirm: {CONFIRM_FROM_NEW_CONNECTION}"));
    lines
}

/// Where to confirm from (H1 of the stage-6 final audit). `confirm` enforces
/// it (ADR-0007 2.2).
/// A session the new rules would cut may survive through its established
/// connection, so a confirmation from it makes a lockout permanent.
const CONFIRM_FROM_NEW_CONNECTION: &str = "confirm only from a NEW connection opened after Apply (for example `ssh -o ControlPath=none -o ControlMaster=no <host>`), never from the session that ran Apply, a tmux or screen inside it, or an SSH ControlMaster; `manyfw confirm` refuses a connection that was already open when the change was applied, and does not recognise Tailscale SSH (use OpenSSH); on the physical or serial console use `manyfw confirm <transaction> --console` (not through sudo with use_pty, the default of sudo-rs); if the new connection fails, do not confirm: the change rolls back at the deadline";

/// One warning line per OUTPUT cut, then, for a plan with an OUTPUT deny,
/// what a deny does to existing connections and to recovery.
fn output_warning_lines(
    bundle: &ApplyBundle,
    warnings: &[manyfw_core::backend::OutputCutWarning],
) -> Vec<String> {
    let mut lines = warnings
        .iter()
        .map(manyfw_core::backend::OutputCutWarning::rendered)
        .collect::<Vec<_>>();
    if bundle_has_output_denies(bundle) {
        lines.push(
            "OUTPUT denies apply to new connections from this host: established connections survive until they close, and ManyFW never flushes conntrack. They match the destination the process addressed; traffic this host delivers to itself (through lo) is never denied. The recovery path needs no network: the confirmation deadline rolls back locally."
                .to_owned(),
        );
    }
    lines
}

/// Lock key for the owned inet table (see `nft_apply::OWNERSHIP_DOMAIN`).
const APPLY_OWNERSHIP_DOMAIN: &str = nft_apply::OWNERSHIP_DOMAIN;

/// `plan --file --observe` runs `nft --check`, which can load kernel
/// modules: it needs the explicit opt-in Apply needs.
fn check_observe_opt_in(experimental: bool) -> Result<(), String> {
    if !experimental {
        return Err(
            "plan --observe is disabled unless --experimental is explicitly supplied (it runs `nft --check` on this host, which can load kernel modules)"
                .into(),
        );
    }
    Ok(())
}

fn check_apply_opt_in(experimental: bool, timeout: u64) -> Result<(), String> {
    if !experimental {
        return Err("Apply is disabled unless --experimental is explicitly supplied".into());
    }
    if !(1..=300).contains(&timeout) {
        return Err("--timeout must be between 1 and 300 seconds".into());
    }
    Ok(())
}

/// Whether the bundle writes ManyFW's forward chain: a FORWARD rule, or a
/// schema v2 FORWARD default, exemption, or connection state.
fn bundle_has_forward_rules(bundle: &ApplyBundle) -> bool {
    use manyfw_core::backend::{PacketPath, PlanOperation};
    bundle.plan.operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                ..
            } | PlanOperation::SetManagedDefault {
                path: PacketPath::Forward,
                ..
            } | PlanOperation::ConnectionState {
                path: PacketPath::Forward,
                ..
            } | PlanOperation::ForwardIngressExemption { .. }
        )
    })
}

/// Whether Apply compares the bundle's Docker observation with live Docker:
/// a FORWARD chain, or a rule to a `docker:` destination on any path.
fn bundle_needs_docker_revalidation(bundle: &ApplyBundle) -> bool {
    bundle_has_forward_rules(bundle) || bundle_has_docker_destinations(bundle)
}

fn bundle_has_docker_destinations(bundle: &ApplyBundle) -> bool {
    bundle.plan.operations.iter().any(|operation| {
        matches!(
            operation,
            manyfw_core::backend::PlanOperation::EnsureRule {
                destination: manyfw_core::Selector::Docker(_),
                ..
            }
        )
    })
}

/// FORWARD rules bound to a Docker publication with `action` (drops or
/// schema v2 allows).
fn bundle_has_docker_forward_rules(
    bundle: &ApplyBundle,
    action: Option<manyfw_core::Action>,
) -> bool {
    bundle.plan.operations.iter().any(|operation| {
        matches!(
            operation,
            manyfw_core::backend::PlanOperation::EnsureRule {
                path: manyfw_core::backend::PacketPath::Forward,
                destination: manyfw_core::Selector::Docker(_),
                action: planned,
                ..
            } if action.is_none_or(|action| action == *planned)
        )
    })
}

/// Whether the bundle has a schema v2 FORWARD default.
fn bundle_has_forward_default(bundle: &ApplyBundle) -> bool {
    bundle.plan.operations.iter().any(|operation| {
        matches!(
            operation,
            manyfw_core::backend::PlanOperation::SetManagedDefault {
                path: manyfw_core::backend::PacketPath::Forward,
                ..
            }
        )
    })
}

/// Refuses FORWARD Apply when live Docker state differs from the planned
/// observation.
fn revalidate_forward_docker(
    bundle: &ApplyBundle,
    current: &manyfw_core::docker::DockerDiscoveryResult,
) -> Result<(), String> {
    // The publications a v2 deny default closes are part of the reviewed
    // plan (#65 stage-2 re-audit): one published after planning, even on an
    // unchanged bridge, would be closed without being listed. Recompute
    // the list on live Docker; any difference is a stale plan.
    if bundle_has_forward_default(bundle) {
        if current.outcome != manyfw_core::docker::CollectionOutcome::Unavailable
            && !nft_apply::docker_observed_completely(
                current,
                plan_consumes_docker_sources(&bundle.plan),
            )
        {
            return Err(
                "live Docker cannot be observed completely, so the publications the FORWARD default closes cannot be revalidated; rediscover and re-plan"
                    .into(),
            );
        }
        let live = manyfw_core::backend::publication_closures(&bundle.plan.operations, current);
        if live != bundle.plan.forward_default_closures {
            let render = |closures: &[manyfw_core::backend::PublicationClosure]| {
                if closures.is_empty() {
                    "none".to_owned()
                } else {
                    closures
                        .iter()
                        .map(manyfw_core::backend::PublicationClosure::rendered)
                        .collect::<Vec<_>>()
                        .join("; ")
                }
            };
            return Err(format!(
                "the Docker publications the FORWARD default closes changed since planning (planned: {}; live: {}); rediscover and re-plan",
                render(&bundle.plan.forward_default_closures),
                render(&live)
            ));
        }
    }
    // A FORWARD default and its exemption alone are revalidated by the
    // backend (`validate_live_forward_targets`), which also covers a host
    // without Docker; the container comparison below needs Docker.
    if !bundle_has_docker_destinations(bundle) {
        return Ok(());
    }
    let observed = bundle.input.observation.docker();
    let strict = plan_consumes_docker_sources(&bundle.plan);
    if !nft_apply::docker_observed_completely(&observed, strict)
        || !nft_apply::docker_observed_completely(current, strict)
        || observed.firewall_mode != current.firewall_mode
        || !docker_observations_match_for_forward(
            &observed,
            current,
            plan_consumes_docker_networks(&bundle.plan),
            plan_consumes_docker_sources(&bundle.plan),
        )
    {
        return Err(format!(
            "Docker identity, publication, or target addresses changed since planning; rediscover and re-plan{}",
            nft_apply::unverified_publications(current)
        ));
    }
    Ok(())
}

/// Non-blocking Apply warnings. The live conflict analysis inside the
/// transaction is the safety gate; foreign drift only tells the operator the
/// reviewed diagnostics may be outdated.
fn apply_warnings(
    bundle: &ApplyBundle,
    live_foreign_rules: manyfw_core::transaction::Result<
        Vec<manyfw_core::backend::ObservedFirewallRule>,
    >,
    has_forward_rules: bool,
) -> Vec<String> {
    let mut warnings = Vec::new();
    // Only a plan that observed this host's foreign rules can say they
    // changed: a planner input built without a firewall observation (no
    // structured ruleset and no rule, as the synthetic test bundles) never
    // saw them, and "changed since planning" would be false on an unchanged
    // host. Apply analyses the live rules either way.
    let observation = &bundle.input.backend.observation;
    let observed_foreign_rules = observation.ruleset.is_some() || !observation.rules.is_empty();
    match live_foreign_rules {
        _ if !observed_foreign_rules => {}
        Ok(live) if nft_apply::foreign_rules_drift(&observation.rules, &live) => {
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
    // A srcnat entry covering this host's own connections (#65 stage-4
    // audit, L4); and what a rollback leaves of NAT.
    warnings.extend(bundle.plan.nat_warnings.iter().cloned());
    // An IPv6 INPUT default no IPv6 allow opens (owner decision, 2026-12-09).
    warnings.extend(bundle.plan.input_warnings.iter().cloned());
    if !bundle_translations(bundle).is_empty() {
        warnings.push(
            "NAT: a rollback (or a later Apply) removes ManyFW's translations for new connections only; connections already translated keep their conntrack mapping until they end, and ManyFW never flushes conntrack"
                .to_owned(),
        );
    }
    // ADR-0007 4.6: the docker: source sets start empty.
    let source_sets = bundle_docker_source_sets(bundle);
    if !source_sets.is_empty() {
        warnings.push(format!(
            "docker: sources: Apply declares their owned set pairs empty, so the allowed containers are admitted only once `manyfw docker-sync --watch` (the manyfw-docker-sync service) has filled them, and no new admission is made while it is not running or cannot follow Docker. docker-sync never deletes or flushes an element: each is created with a timeout of at most 30 seconds counted from the Docker observation that justified it, renewed by creating it in the other set of the pair, and removed by the kernel when it runs out. An admission therefore lasts up to 30 seconds after the last observation that justified it, including after the container died, Docker became unreachable, or docker-sync stopped or failed; a container started with an address freed within that window is admitted. Sets: {}",
            source_sets
                .iter()
                .map(manyfw_core::backend::docker_source_summary)
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if has_forward_rules && bundle_has_forward_default(bundle) {
        // Each publication it closes, by name (ADR-0007 4.5).
        let closures = &bundle.plan.forward_default_closures;
        let listed = if closures.is_empty() {
            "it closes no observed Docker publication".to_owned()
        } else {
            format!(
                "it closes these Docker publications: {}",
                closures
                    .iter()
                    .map(manyfw_core::backend::PublicationClosure::rendered)
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        };
        warnings.push(format!(
            "the schema v2 deny default also drops inbound forwarded traffic no allow names; {listed}. Every routed destination no allow names is closed too, while established connections and traffic arriving from the exempted container bridges and lo are kept: a closed publication stays reachable from containers on those bridges (other Docker networks, and hairpin connections from a target's own network only when Docker translates them, as with `userland-proxy: false`; otherwise they arrive at INPUT, where the INPUT rules and default decide) and from this host itself, whose traffic never crosses FORWARD. Established connections survive until they close; ManyFW never flushes conntrack."
        ));
    }
    if has_forward_rules && bundle_has_docker_forward_rules(bundle, Some(manyfw_core::Action::Deny))
    {
        warnings.push(
            "FORWARD drops match forwarded connections whose original destination was translated (DNAT) to the published host port and protocol (and host address, when the publication names one), whichever manager translated them, not container addresses, so they keep covering a recreated or readdressed container. Apply refused the other translations for that port and protocol it could read, except those to the publication's own container address and port (Docker's mapping, or the same translation made by another manager), which the drops match too. A translation added later is matched as well, and the drops stop covering the service if it moves to another host port or address: run `manyfw forward-check` to report either, then re-plan, bind, and Apply."
                .to_owned(),
        );
    }
    warnings
}

/// Transaction plan carrying the bundle's owned-state binding and this
/// build's recovery semantics. The backend compares the binding with the
/// live owned table under the transaction lock (preflight and checkpoint)
/// and refuses on mismatch; recovery refuses to act automatically on a
/// record without the same semantics.
/// The transaction is converted from the plan the planner computes for the
/// bundle's input (already verified to equal the bundle's plan), so only the
/// planner's own local-source advisories can be set aside, never ones read
/// from the bundle.
fn bound_transaction_plan(
    bundle: &ApplyBundle,
    owned_state_binding: &str,
    transaction_id: String,
    fingerprint: String,
    timeout: u64,
) -> manyfw_core::transaction::Result<manyfw_core::transaction::TransactionPlan> {
    let (mut plan, planned) = manyfw_core::transaction::TransactionPlan::from_planner_input(
        &bundle.input,
        transaction_id,
        APPLY_OWNERSHIP_DOMAIN.into(),
        fingerprint,
        timeout,
    )?;
    if planned != bundle.plan {
        return Err(manyfw_core::transaction::TransactionError::InvalidState);
    }
    plan.preconditions.push(format!(
        "{}{owned_state_binding}",
        nft_apply::OWNED_STATE_PRECONDITION_PREFIX
    ));
    plan.preconditions.push(format!(
        "{}{}",
        nft_apply::RECOVERY_SEMANTICS_PRECONDITION_PREFIX,
        nft_apply::RECOVERY_SEMANTICS
    ));
    // The reviewed publications a FORWARD default closes, which the backend
    // compares with its final Docker observation inside the transaction.
    if bundle_has_forward_default(bundle) {
        plan.preconditions.push(format!(
            "{}{}",
            nft_apply::FORWARD_CLOSURES_PRECONDITION_PREFIX,
            serde_json::to_string(&bundle.plan.forward_default_closures)
                .map_err(|_| manyfw_core::transaction::TransactionError::InvalidState)?
        ));
    }
    Ok(plan)
}

/// Says why the bundle's plan cannot become a transaction, not only that.
fn explain_transaction_refusal(
    bundle: &ApplyBundle,
    error: manyfw_core::transaction::TransactionError,
) -> String {
    let reasons = match error {
        manyfw_core::transaction::TransactionError::InvalidState => {
            manyfw_core::transaction::TransactionPlan::planner_refusal_reasons(&bundle.input)
        }
        _ => Vec::new(),
    };
    if reasons.is_empty() {
        error.to_string()
    } else {
        format!("{error}: {}", reasons.join("; "))
    }
}

/// `apply --dry-run`: every Apply admission check, read-only. See `dry_run`.
fn run_apply_dry_run(
    path: &std::path::Path,
    experimental: bool,
    timeout: u64,
    allow_management_change: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = dry_run::dry_run(
        &nft_apply::NftBackend,
        experimental,
        timeout,
        allow_management_change,
        || std::fs::read(path),
    )?;
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

/// Whether the plan's operations depend on Docker's networks: a schema v2
/// FORWARD exemption (its container bridges) or a v2 allow naming a
/// container bridge. A v1 publication drop matches the publication only.
fn plan_consumes_docker_networks(plan: &manyfw_core::backend::DiagnosticPlan) -> bool {
    use manyfw_core::backend::PlanOperation;
    plan.operations.iter().any(|operation| match operation {
        PlanOperation::ForwardIngressExemption { .. } => true,
        PlanOperation::EnsureRule {
            destination: manyfw_core::Selector::Docker(_),
            destination_interfaces,
            ..
        } => !destination_interfaces.is_empty(),
        _ => false,
    })
}

/// Whether the plan matches a `docker:` source through an owned set (#65
/// stage 5): only then do the containers' network attachments and the
/// networks' IDs matter.
fn plan_consumes_docker_sources(plan: &manyfw_core::backend::DiagnosticPlan) -> bool {
    use manyfw_core::backend::PlanOperation;
    plan.operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::EnsureRule {
                source_set: Some(_),
                ..
            }
        )
    })
}

fn docker_observations_match_for_forward(
    observed: &manyfw_core::docker::DockerDiscoveryResult,
    current: &manyfw_core::docker::DockerDiscoveryResult,
    compare_networks: bool,
    compare_source_fields: bool,
) -> bool {
    let mut observed = observed.clone();
    let mut current = current.clone();
    // The stage-5 fields (every container's network attachments, each
    // network's ID) are compared only when the plan consumes them (a `docker:`
    // source): a snapshot recorded before they existed lacks them, and a v1
    // operation consumes neither, so live discovery populating them must not
    // make that plan stale.
    if !compare_source_fields {
        for container in observed
            .containers
            .iter_mut()
            .chain(&mut current.containers)
        {
            container.addresses.clear();
        }
        for network in observed
            .networks
            .iter_mut()
            .chain(&mut current.networks)
            .flat_map(|discovery| discovery.networks.iter_mut())
        {
            network.id = None;
        }
    }
    // Networks are compared only when the plan's operations consume them
    // (a schema v2 exemption or allow): an unrelated network created between
    // planning and Apply never refuses a plan that does not depend on it,
    // whether or not the snapshot happened to record networks.
    if !compare_networks {
        observed.networks = None;
        current.networks = None;
    } else if observed.networks.is_none() || current.networks.is_none() {
        return false;
    }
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

/// How long `manyfw confirm` waits for a transaction lock another process
/// (docker-sync's step) holds, at most, and how often it looks again.
const CONFIRM_BUSY_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);
const CONFIRM_BUSY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// Runs `attempt`, repeating it while it fails `Busy`, `interval` apart, for
/// at most `limit` in all and never once `deadline_passed` says the
/// confirmation deadline is over (or cannot be read); any other outcome, and
/// the last `Busy`, is returned as it is.
fn retry_while_busy<T>(
    mut attempt: impl FnMut() -> Result<T, manyfw_core::transaction::TransactionError>,
    mut deadline_passed: impl FnMut() -> bool,
    mut sleep: impl FnMut(std::time::Duration),
    limit: std::time::Duration,
    interval: std::time::Duration,
) -> Result<T, manyfw_core::transaction::TransactionError> {
    let mut waited = std::time::Duration::ZERO;
    loop {
        match attempt() {
            Err(manyfw_core::transaction::TransactionError::Busy)
                if waited < limit && !deadline_passed() =>
            {
                sleep(interval);
                waited += interval;
            }
            other => return other,
        }
    }
}

fn run_confirm(transaction_id: &str, console: bool) -> Result<(), Box<dyn std::error::Error>> {
    let confirmed = run_confirm_on(&command_host::Live, transaction_id, console, || {
        let mut token = String::new();
        std::io::stdin().read_line(&mut token)?;
        Ok(token)
    })?;
    let uncertain = confirmed.uncertain.as_deref();
    if let Some(warning) = uncertain {
        eprintln!("WARNING: {}", escape_terminal_text(warning));
    }
    if confirmed.foreign_readmitted {
        eprintln!("{FOREIGN_READMITTED_NOTE}");
    }
    println!(
        "{}",
        confirmation_report(transaction_id, uncertain, confirmed.foreign_readmitted)
    );
    Ok(())
}

/// A confirmation that is in place but could not be synced to disk is still a
/// confirmation: it is returned as the warning to print, never as a failure
/// that would suggest the change will be rolled back.
fn confirmation_outcome(
    result: Result<(), manyfw_core::transaction::TransactionError>,
) -> Result<Option<String>, manyfw_core::transaction::TransactionError> {
    use manyfw_core::transaction::TransactionError;
    match result {
        Ok(()) => Ok(None),
        Err(error @ TransactionError::ConfirmationNotDurable(_)) => Ok(Some(format!(
            "{error}; fix the recovery storage and check `sudo manyfw status`, also after the next boot"
        ))),
        Err(error) => Err(error),
    }
}

fn confirmation_report(
    transaction_id: &str,
    uncertain: Option<&str>,
    foreign_readmitted: bool,
) -> serde_json::Value {
    let mut report = match uncertain {
        None => serde_json::json!({"status":"confirmed", "transaction_id":transaction_id}),
        Some(detail) => serde_json::json!({
            "status":"confirmed_durability_uncertain",
            "transaction_id":transaction_id,
            "detail":detail
        }),
    };
    if foreign_readmitted {
        report["foreign_rules"] = "changed_and_readmitted".into();
    }
    report
}

/// Printed by `confirm` when another manager's rules moved while the change
/// was pending and it was admitted again.
const FOREIGN_READMITTED_NOTE: &str = "NOTE: another manager's rules changed while this change was pending and were judged again; run `sudo manyfw status`";

/// A confirmation that is in place.
struct Confirmation {
    /// The warning that it may not survive a crash.
    uncertain: Option<String>,
    foreign_readmitted: bool,
}

/// Confirm against `host`, with the token `read_token` reads.
fn run_confirm_on<H: command_host::CommandHost>(
    host: &H,
    transaction_id: &str,
    console: bool,
    read_token: impl FnOnce() -> std::io::Result<String>,
) -> Result<Confirmation, Box<dyn std::error::Error>> {
    use manyfw_core::transaction::{
        ConfirmationToken, FOREIGN_READMITTED, LinuxClock, OsTokenSource, TransactionError,
        TransactionRunner, TransactionStore,
    };
    // Privilege and environment refusals come first, before any input is read.
    host.require_apply_ready()?;
    let token = read_token()?;
    let token = token.trim_end_matches(['\r', '\n']);
    if token.is_empty() {
        return Err("confirmation token must be provided on stdin".into());
    }
    host.prepare_recovery_storage()?;
    let store = host.store();
    let surroundings = host.surroundings();
    let runner = TransactionRunner::new(host.backend(), store.clone(), LinuxClock, OsTokenSource)
        // ADR-0007 2.2, under the transaction lock.
        .with_confirmation_guard(Box::new(move |snapshot| {
            lockout::check_confirmation_origin(surroundings.as_ref(), console, snapshot)
                .map_err(TransactionError::ConfirmationRefused)
        }));
    let token = ConfirmationToken::from_secret(token.to_owned());
    // A step of docker-sync (a short, exclusive hold of the transaction
    // lock) may be running: wait for it briefly instead of failing a
    // confirmation the operator has little time for.
    let confirmed = retry_while_busy(
        || runner.confirm(transaction_id, &token),
        || {
            // Never past the confirmation deadline (nor with one that
            // cannot be read): the recovery worker owns an expired record.
            store
                .load(transaction_id)
                .ok()
                .flatten()
                .and_then(|record| record.confirmed_deadline)
                .is_none_or(|deadline| {
                    manyfw_core::transaction::Clock::now(&LinuxClock)
                        .is_ok_and(|reading| deadline.is_expired_at(&reading))
                })
        },
        std::thread::sleep,
        CONFIRM_BUSY_LIMIT,
        CONFIRM_BUSY_INTERVAL,
    );
    let uncertain = confirmation_outcome(confirmed)
        .map_err(|error| with_readmission_reason(error, &store, transaction_id))?;
    // Confirmed either way: a record that cannot be read back only loses the
    // note.
    let foreign_readmitted = store.load(transaction_id).is_ok_and(|record| {
        record.is_some_and(|record| {
            record
                .progress
                .iter()
                .any(|step| step == FOREIGN_READMITTED)
        })
    });
    Ok(Confirmation {
        uncertain,
        foreign_readmitted,
    })
}

/// `error`, followed by why the changed ruleset was not admitted again when
/// the transaction's record says so.
fn with_readmission_reason(
    error: manyfw_core::transaction::TransactionError,
    store: &impl manyfw_core::transaction::TransactionStore,
    transaction_id: &str,
) -> Box<dyn std::error::Error> {
    use manyfw_core::transaction::{NOT_READMITTED, TransactionError};
    if error == TransactionError::OwnershipChanged {
        let record = store.load(transaction_id).ok().flatten();
        let reason = record.iter().flat_map(|record| &record.diagnostics).rev();
        let mut reason = reason.filter(|diagnostic| diagnostic.starts_with(NOT_READMITTED));
        if let Some(reason) = reason.next() {
            return format!("{error}; {reason}").into();
        }
    }
    error.into()
}

fn run_recovery_worker(
    watch: bool,
    rollback: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use manyfw_core::transaction::{
        Clock, FileStore, LinuxClock, OsTokenSource, TransactionRunner, TransactionState,
    };
    nft_apply::warn_if_untrusted_executable();
    if let Some(transaction_id) = rollback {
        nft_apply::NftBackend::require_ready()?;
        nft_apply::NftBackend::prepare_recovery_storage()?;
        let runner = TransactionRunner::new(
            nft_apply::NftBackend,
            FileStore::new("/var/lib/manyfw/transactions"),
            LinuxClock,
            OsTokenSource,
        );
        // The operator's explicit retry: it may also resolve a record that
        // automatic recovery leaves blocked (see the diagnostic it records).
        runner.rollback_by_operator(transaction_id)?;
        println!(
            "{}",
            serde_json::json!({"status":"rollback_retried", "transaction_id":transaction_id})
        );
        return Ok(());
    }
    if !watch {
        return Err("the independent recovery service must run with --watch".into());
    }
    // Only the privilege gate at startup: a worker whose nft does
    // not run yet must still expire (abort) waiters that never mutated.
    // Acknowledging a new transaction is what requires a working nft.
    nft_apply::NftBackend::require_privileged()?;
    let identity = nft_apply::RecoveryIdentity::this_build();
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
    let mut reported_mismatches = std::collections::BTreeSet::new();
    let mut unacknowledged = std::collections::BTreeSet::new();
    let mut bad_arms = BadArms::default();
    let mut rollback_retry_after = std::collections::BTreeMap::new();
    let mut busy_alarms = BusyAlarms::default();
    // Arms of finished transactions kept because the records did not sync;
    // each is retried every pass and reported once.
    let mut kept_arms = std::collections::BTreeSet::new();
    let mut retire_arm = |path: &std::path::Path| match nft_apply::remove_recovery_arm(&store, path)
    {
        Ok(()) => {
            kept_arms.remove(path);
        }
        Err(error) => {
            if kept_arms.insert(path.to_path_buf()) {
                eprintln!(
                    "CRITICAL: cannot sync the transaction records ({error}); keeping the recovery arm {}",
                    path.display()
                );
            }
        }
    };
    loop {
        let records = match end_unstarted_then_list(&store) {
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
            let missing = arm_is_missing(request_path.as_deref(), || {
                unreadable_arm_expired(
                    record.confirmed_deadline.as_ref(),
                    LinuxClock.now(),
                    unix_seconds(),
                    std::time::Duration::ZERO,
                    record.plan.deadline_seconds,
                )
            });
            if missing && fail_closed_recovery_arm(&runner, transaction_id, record) {
                if let Some(path) = request_path {
                    retire_arm(&path);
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
            let request = read_recovery_arm(
                &runner,
                &LinuxClock,
                &path,
                id,
                record,
                &mut bad_arms,
                &mut retire_arm,
            );
            for line in bad_arms.lines.drain(..) {
                eprintln!("{line}");
            }
            let Some(request) = request else {
                continue;
            };
            if record.state.is_terminal() {
                if record.state == TransactionState::RollbackFailure {
                    if !nft_apply::recovery_arm_matches_record(&request, record) {
                        if reported_mismatches.insert(path.clone()) {
                            eprintln!(
                                "CRITICAL: rollback-failure transaction {id} has a mismatched recovery arm and is not retried automatically: remediate, then run `manyfw recover --rollback {id}`"
                            );
                        }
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
                                    retire_arm(&path);
                                    rollback_retry_after.remove(id);
                                    eprintln!(
                                        "INFO: independent recovery supervisor completed rollback retry for transaction {id}"
                                    );
                                }
                                Err(error) => {
                                    eprintln!(
                                        "CRITICAL: automatic rollback retry failed for transaction {id}; durable recovery record retained: {error}"
                                    );
                                }
                            }
                        }
                    }
                } else {
                    retire_arm(&path);
                }
                continue;
            }
            let checkpoint = record.checkpoint.as_ref();
            // Sampled up to twice per pass; the conservative-expiry notice
            // is printed once per pass.
            let clock_notice_printed = std::cell::Cell::new(false);
            let request_expired = || match (
                record.confirmed_deadline.as_ref(),
                LinuxClock.now().as_ref(),
            ) {
                (Some(deadline), Ok(reading)) => deadline.is_expired_at(reading),
                _ => {
                    if !clock_notice_printed.replace(true) {
                        eprintln!(
                            "recovery clock/deadline unavailable for transaction {id}; expiring conservatively"
                        );
                    }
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
                    retire_arm(&path);
                }
                continue;
            }
            let checkpoint = checkpoint.expect("validated checkpoint exists");
            let deadline_wall = request["deadline_wall"].as_u64().unwrap_or_default();
            let ack_path = arm_dir.join(format!("{id}.armed"));
            let serviced = service_recovery_arm(
                &runner,
                id,
                record,
                request_expired,
                ack_path.exists(),
                || {
                    nft_apply::nft_runtime_ready()?;
                    identity.as_ref().map(|_| ()).map_err(ToString::to_string)
                },
                || {
                    let mut ack = serde_json::json!({
                        "transaction_id": id,
                        "ownership_domain": record.plan.ownership_domain,
                        "checkpoint_digest": checkpoint.integrity,
                        "boot_id": request["boot_id"],
                        "deadline_wall": deadline_wall,
                        "armed": true,
                        "worker_pid": std::process::id()
                    });
                    if let (Ok(identity), Some(fields)) = (identity.as_ref(), ack.as_object_mut()) {
                        if let Some(extra) = identity.acknowledgement_fields().as_object() {
                            fields.extend(extra.clone());
                        }
                    }
                    write_worker_file(&ack_path, serde_json::to_vec(&ack)?)
                },
            );
            let (outcome, failure) = contain_arm_failure(serviced, id, &mut unacknowledged);
            if let Some(failure) = failure {
                eprintln!("{failure}");
            }
            if outcome == ArmOutcome::Resolved {
                retire_arm(&path);
            }
            if let Some(alarm) = busy_alarms.observe(id, outcome, std::time::Instant::now()) {
                eprintln!("{alarm}");
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// What each pass of the recovery worker starts from. An Apply that stopped
/// before it armed anything mutated nothing, and nothing else would ever end
/// its transaction; a live one holds its lock and is left alone.
fn end_unstarted_then_list<S: manyfw_core::transaction::TransactionStore>(
    store: &S,
) -> manyfw_core::transaction::Result<Vec<manyfw_core::transaction::TransactionRecord>> {
    match manyfw_core::transaction::fail_unstarted(store) {
        Ok(failed) => {
            for id in failed {
                eprintln!(
                    "INFO: transaction {id} stopped before it changed anything; recorded as failed"
                );
            }
        }
        Err(error) => eprintln!("cannot end transactions that never mutated: {error}"),
    }
    store.list()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArmOutcome {
    /// The transaction reached a final state; its arm can be removed.
    Resolved,
    /// Still pending; look again on the next pass.
    Pending,
    /// Expired, but its transaction lock is held by someone else (an nft
    /// submitter that is still running, or another ManyFW process).
    Busy,
}

/// How long an expired transaction may stay `Busy` before the worker
/// raises a critical diagnostic about whoever holds its lock.
const BUSY_ALARM_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// Tracks expired transactions whose lock stays held, so the worker says so
/// once instead of waiting silently.
#[derive(Debug, Default)]
struct BusyAlarms {
    since: std::collections::BTreeMap<String, (std::time::Instant, bool)>,
}

impl BusyAlarms {
    /// Records this pass' outcome; returns the critical diagnostic once the
    /// lock has stayed held for [`BUSY_ALARM_AFTER`].
    fn observe(
        &mut self,
        id: &str,
        outcome: ArmOutcome,
        now: std::time::Instant,
    ) -> Option<String> {
        if outcome != ArmOutcome::Busy {
            self.since.remove(id);
            return None;
        }
        let (first, reported) = self.since.entry(id.to_owned()).or_insert((now, false));
        if *reported || now.duration_since(*first) < BUSY_ALARM_AFTER {
            return None;
        }
        *reported = true;
        Some(format!(
            "CRITICAL: transaction {id} expired more than {} s ago but its transaction lock is still held, so it cannot be rolled back: an nft process submitting its batch is still running, or another ManyFW process holds the lock. Recovery keeps waiting; find the holder (for example `fuser -v /var/lib/manyfw/transactions/*.lock`) and let it finish or stop it",
            BUSY_ALARM_AFTER.as_secs()
        ))
    }
}

/// One watcher pass over a valid recovery arm that matches its record.
///
/// An expired request is resolved first, through the runner's locked
/// rollback (state that may have changed) or abort (state that cannot
/// have), whether or not it was ever acknowledged and whatever the worker's
/// readiness: a waiter that died, or a worker that cannot run nft, must not
/// strand it. Only a new acknowledgement is gated on readiness (the worker's
/// nft runs and its recovery identity is known), and the deadline is
/// sampled again after that check, right before the acknowledgement is
/// written, so a request that expired meanwhile is never acknowledged.
fn service_recovery_arm<B, S, C, T>(
    runner: &manyfw_core::transaction::TransactionRunner<B, S, C, T>,
    id: &str,
    record: &manyfw_core::transaction::TransactionRecord,
    request_expired: impl Fn() -> bool,
    acknowledged: bool,
    ready: impl FnOnce() -> Result<(), String>,
    acknowledge: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<ArmOutcome>
where
    B: manyfw_core::transaction::TransactionBackend,
    S: manyfw_core::transaction::TransactionStore,
    C: manyfw_core::transaction::Clock,
    T: manyfw_core::transaction::TokenSource,
{
    if request_expired() {
        let result = if record.state.may_have_mutated() {
            runner.rollback(id)
        } else {
            runner.abort(id)
        };
        return Ok(match result {
            Ok(()) => ArmOutcome::Resolved,
            Err(manyfw_core::transaction::TransactionError::Busy) => ArmOutcome::Busy,
            Err(error) => {
                eprintln!("CRITICAL: expired transaction {id} is not resolved: {error}");
                ArmOutcome::Pending
            }
        });
    }
    if !acknowledged {
        if let Err(reason) = ready() {
            eprintln!(
                "CRITICAL: not acknowledging transaction {id}: the recovery worker cannot run nft or identify its build: {reason}"
            );
            return Ok(ArmOutcome::Pending);
        }
        if request_expired() {
            // Expired during the readiness check: never acknowledge it; the
            // next pass resolves it.
            return Ok(ArmOutcome::Pending);
        }
        acknowledge()?;
    }
    Ok(ArmOutcome::Pending)
}

/// An arm step that failed (its acknowledgement could not be written) fails
/// that transaction's step only, never the pass: the others still need their
/// deadline rollback. Said once until a step of that transaction succeeds.
fn contain_arm_failure(
    result: std::io::Result<ArmOutcome>,
    id: &str,
    failed: &mut std::collections::BTreeSet<String>,
) -> (ArmOutcome, Option<String>) {
    match result {
        Ok(outcome) => {
            failed.remove(id);
            (outcome, None)
        }
        Err(error) => (
            ArmOutcome::Pending,
            failed.insert(id.to_owned()).then(|| {
                format!(
                    "CRITICAL: cannot acknowledge transaction {id}; trying again every pass: {error}"
                )
            }),
        ),
    }
}

/// The arms that could not be read or parsed: since when, and what was last
/// said of each, so each is said once.
#[derive(Debug, Default)]
struct BadArms {
    seen: std::collections::BTreeMap<std::path::PathBuf, (std::time::Instant, String)>,
    /// To be printed.
    lines: Vec<String>,
}

impl BadArms {
    /// Since when the arm at `path` has been unusable; `line` is queued unless
    /// it was the last thing said of it.
    fn report(&mut self, path: &std::path::Path, line: String) -> std::time::Instant {
        let (since, said) = self
            .seen
            .entry(path.to_path_buf())
            .or_insert_with(|| (std::time::Instant::now(), String::new()));
        if *said != line {
            said.clone_from(&line);
            self.lines.push(line);
        }
        *since
    }
}

/// Whether a transaction whose arm cannot be read is to be treated as past its
/// confirmation deadline. Without a deadline it is. Without a clock (what
/// fails a read may fail it too) the wall-clock deadline, or an error that has
/// lasted the whole confirmation window, ends the wait.
fn unreadable_arm_expired(
    deadline: Option<&manyfw_core::transaction::ConfirmationDeadline>,
    reading: manyfw_core::transaction::Result<manyfw_core::transaction::ClockReading>,
    wall_now: u64,
    persisted: std::time::Duration,
    window_seconds: u64,
) -> bool {
    let Some(deadline) = deadline else {
        return true;
    };
    match reading {
        Ok(reading) => deadline.is_expired_at(&reading),
        Err(_) => {
            wall_now >= deadline.wall_clock_deadline_seconds
                || persisted >= std::time::Duration::from_secs(window_seconds)
        }
    }
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |since| since.as_secs())
}

/// Whether a transaction's arm is not there. A lookup that fails tells nothing,
/// so it counts as missing only once `expired`.
fn arm_is_missing(path: Option<&std::path::Path>, expired: impl FnOnce() -> bool) -> bool {
    path.is_none_or(|path| match path.try_exists() {
        Ok(exists) => !exists,
        Err(_) => expired(),
    })
}

/// The request of one listed recovery arm; `None` when this pass has nothing
/// more to do with it. An arm that was removed since it was listed is
/// skipped. One that cannot be read or parsed is handled for its own
/// transaction only, never ending the worker: every other pending transaction
/// still needs its deadline rollback. Wrong content is acted on at once; a
/// read error may pass, so the arm is read again until the confirmation
/// deadline.
fn read_recovery_arm<B, S, C, T>(
    runner: &manyfw_core::transaction::TransactionRunner<B, S, C, T>,
    clock: &impl manyfw_core::transaction::Clock,
    path: &std::path::Path,
    id: &str,
    record: &manyfw_core::transaction::TransactionRecord,
    bad_arms: &mut BadArms,
    retire_arm: &mut impl FnMut(&std::path::Path),
) -> Option<serde_json::Value>
where
    B: manyfw_core::transaction::TransactionBackend,
    S: manyfw_core::transaction::TransactionStore,
    C: manyfw_core::transaction::Clock,
    T: manyfw_core::transaction::TokenSource,
{
    let (problem, may_pass) = match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(request) => {
                bad_arms.seen.remove(path);
                return Some(request);
            }
            Err(error) => (format!("malformed: {error}"), false),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bad_arms.seen.remove(path);
            return None;
        }
        Err(error) => (format!("unreadable: {error}"), true),
    };
    let rollback_failed =
        record.state == manyfw_core::transaction::TransactionState::RollbackFailure;
    let finished = record.state.is_terminal() && !rollback_failed;
    let since = bad_arms.report(
        path,
        if rollback_failed {
            format!(
                "CRITICAL: recovery arm for {id} is {problem}; the transaction is in rollback failure and is not retried automatically while its arm is like this: remediate, then run `manyfw recover --rollback {id}`"
            )
        } else if may_pass && !finished {
            format!(
                "recovery arm for {id} is {problem}; reading it again until the confirmation deadline, then resolving the transaction without it"
            )
        } else {
            format!("recovery arm for {id} is {problem}")
        },
    );
    let wait = may_pass
        && !finished
        && !unreadable_arm_expired(
            record.confirmed_deadline.as_ref(),
            clock.now(),
            unix_seconds(),
            since.elapsed(),
            record.plan.deadline_seconds,
        );
    if !wait && (finished || fail_closed_recovery_arm(runner, id, record)) {
        retire_arm(path);
    }
    None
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
    // One of an earlier try of this process, or of an earlier process that had
    // its ID.
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let written = file
        .write_all(&bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temp, path));
    if written.is_err() {
        // Left behind, it would fail `create_new` on every later try.
        let _ = std::fs::remove_file(&temp);
    }
    written?;
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn write_discovery_output(
    output: &std::path::Path,
    format: OutputFormat,
    color: bool,
    verbose: bool,
    snapshot: &manyfw_core::snapshot::ObservationSnapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    if output == std::path::Path::new("-") {
        match resolve_output_format(format, std::io::stdout().is_terminal()) {
            OutputFormat::Human => {
                print!("{}", render_discovery_human(snapshot, color, verbose))
            }
            OutputFormat::Json => println!("{}", serde_json::to_string_pretty(snapshot)?),
            OutputFormat::Auto => unreachable!("auto format is resolved before rendering"),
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

fn resolve_output_format(format: OutputFormat, stdout_is_terminal: bool) -> OutputFormat {
    match format {
        OutputFormat::Auto if stdout_is_terminal => OutputFormat::Human,
        OutputFormat::Auto => OutputFormat::Json,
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
        Selector::Any => "any".into(),
    }
}

fn nat_label(entry: &manyfw_core::NatRule) -> String {
    let chain = match entry.chain {
        manyfw_core::NatChain::Dstnat => "dstnat",
        manyfw_core::NatChain::Srcnat => "srcnat",
    };
    let action = match entry.action {
        manyfw_core::NatAction::Dnat => "dnat",
        manyfw_core::NatAction::Redirect => "redirect",
        manyfw_core::NatAction::Snat => "snat",
        manyfw_core::NatAction::Masquerade => "masquerade",
    };
    let protocol = entry.protocol.map_or("any protocol", protocol_label);
    let mut target = String::new();
    if let Some(address) = entry.to_address {
        target.push_str(&format!(" to={address}"));
    }
    if let Some(port) = entry.to_port {
        target.push_str(&format!(
            " to_port={}",
            port_scope_label(&manyfw_core::PortScope::Specific(vec![port]))
        ));
    }
    format!(
        "{chain} {action} {} -> {} {protocol} ports={}{target}",
        selector_label(&entry.source),
        selector_label(&entry.destination),
        port_scope_label(&entry.ports),
    )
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
        manyfw_core::host::RouteType::Anycast => "anycast",
        manyfw_core::host::RouteType::Multicast => "multicast",
        manyfw_core::host::RouteType::Throw => "throw",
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
        Limitation::NetworksNotObserved => "Docker networks not observed",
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
mod tests;

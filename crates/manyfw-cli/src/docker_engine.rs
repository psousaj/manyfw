//! Read-only Docker Engine adapter. This module is deliberately outside
//! `manyfw-core`; only allowlisted records cross the core transport boundary.

use bollard::{
    API_DEFAULT_VERSION, Docker,
    container::ListContainersOptions,
    errors::Error as BollardError,
    models::{ContainerInspectResponse, ContainerSummary, Network},
    network::ListNetworksOptions,
};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyperlocal::{UnixClientExt, UnixConnector, Uri as UnixUri};
use manyfw_core::docker::{
    self, BindingRecord, ConfiguredHostBindingRecord, ConfiguredPortRecord, ContainerAddressRecord,
    ContainerList, ContainerRecord, DockerFirewallMode, DockerTransport, IdentityLabels,
    InspectionFailure, NetnsIdentity, NetworkRecord, TransportError,
};
use std::{
    io,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::runtime::{Builder, Runtime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DockerApiError {
    Unavailable,
    PermissionDenied,
    Interrupted,
    Timeout,
    Malformed,
    Other,
}

/// Injectable boundary around the read-only Docker Engine operations used
/// by discovery. Raw Bollard responses remain inside this adapter; only
/// allowlisted records are projected into `manyfw-core`.
trait DockerEngineApi: Send + Sync {
    fn list_containers(&self) -> Result<Vec<ContainerSummary>, DockerApiError>;
    fn inspect_container(&self, id: &str) -> Result<ContainerInspectResponse, DockerApiError>;
    fn firewall_mode(&self) -> Result<DockerFirewallMode, DockerApiError> {
        Ok(DockerFirewallMode::Unknown)
    }
    /// Docker's networks as the Engine's network listing reports them (the
    /// same `Network` objects `docker network inspect` returns, with their
    /// driver options). Required, with no default: an API that forgot the
    /// listing once left every live discovery without networks. `None` is for
    /// an API that deliberately observes none, which discovery reports as a
    /// partial result.
    fn list_networks(&self) -> Option<Result<Vec<Network>, DockerApiError>>;

    /// docker-sync's container listing: only the containers that can hold an
    /// address (running, paused, restarting), within `limits.budget`. The
    /// default is the full listing; the live engine filters at Docker and
    /// bounds the call.
    fn list_active_containers(
        &self,
        _limits: &SyncLimits,
    ) -> Result<Vec<ContainerSummary>, DockerApiError> {
        self.list_containers()
    }

    /// docker-sync's network listing, bounded by `limits.budget` on the live
    /// engine.
    fn list_networks_bounded(
        &self,
        _limits: &SyncLimits,
    ) -> Option<Result<Vec<Network>, DockerApiError>> {
        self.list_networks()
    }

    /// Inspects `ids` concurrently (at most `limits.concurrency` at a time),
    /// each call within `limits.per_call` and the whole within `deadline`:
    /// the result of each, in the order of `ids`. A call that was not started
    /// before the deadline, or did not finish in its time, is a `Timeout`
    /// (never an absence). The default runs the worker threads over
    /// [`DockerEngineApi::inspect_container`] and judges its time afterwards;
    /// the live engine gives every worker its own connection and cuts a slow
    /// call off.
    fn inspect_containers(
        &self,
        ids: &[String],
        limits: &SyncLimits,
        deadline: Instant,
    ) -> Vec<Result<ContainerInspectResponse, DockerApiError>> {
        run_bounded(
            ids,
            limits,
            deadline,
            || (),
            |(), id, _remaining| self.inspect_container(id),
        )
    }
}

/// The bounds of docker-sync's own Docker collection (#65 stage 5): its
/// whole container collection must fit well inside the 5-second age bound
/// of an observation, so a slow Docker yields an evidence gap (nothing is
/// admitted or renewed from it) rather than a stale observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SyncLimits {
    /// Inspections in flight at once.
    pub(crate) concurrency: usize,
    /// The longest any one Docker call may take.
    pub(crate) per_call: Duration,
    /// The whole container collection (listing and inspections).
    pub(crate) budget: Duration,
}

/// What docker-sync collects within: 8 inspections at once, each within 2 s,
/// the whole listing and inspection within 3 s (60% of the 5 s age bound).
pub(crate) const SYNC_LIMITS: SyncLimits = SyncLimits {
    concurrency: 8,
    per_call: Duration::from_secs(2),
    budget: Duration::from_secs(3),
};

/// Runs `inspect` for every id on at most `limits.concurrency` scoped worker
/// threads; results in the order of `ids`. Each worker builds its own state
/// with `make_worker` (the live engine: its own connection and runtime), uses
/// it for its calls, and drops it explicitly when its work is done. `inspect`
/// gets the time left for the call (the lesser of the per-call bound and what
/// is left of the deadline); a call that was not started in time, or did not
/// finish in its time, is a `Timeout`.
fn run_bounded<T: Send, W>(
    ids: &[String],
    limits: &SyncLimits,
    deadline: Instant,
    make_worker: impl Fn() -> W + Sync,
    inspect: impl Fn(&W, &str, Duration) -> Result<T, DockerApiError> + Sync,
) -> Vec<Result<T, DockerApiError>> {
    let results: Mutex<Vec<Option<Result<T, DockerApiError>>>> =
        Mutex::new((0..ids.len()).map(|_| None).collect());
    let next = AtomicUsize::new(0);
    let workers = limits.concurrency.max(1).min(ids.len());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let worker = make_worker();
                loop {
                    let index = next.fetch_add(1, Ordering::SeqCst);
                    let Some(id) = ids.get(index) else { break };
                    let started = Instant::now();
                    let left = deadline.saturating_duration_since(started);
                    let allowed = left.min(limits.per_call);
                    let result = if allowed.is_zero() {
                        Err(DockerApiError::Timeout)
                    } else {
                        let result = inspect(&worker, id, allowed);
                        if started.elapsed() > allowed {
                            Err(DockerApiError::Timeout)
                        } else {
                            result
                        }
                    };
                    results.lock().expect("results lock")[index] = Some(result);
                }
                // The worker's connection and runtime end with its work.
                drop(worker);
            });
        }
    });
    results
        .into_inner()
        .expect("results lock")
        .into_iter()
        .map(|result| result.unwrap_or(Err(DockerApiError::Timeout)))
        .collect()
}

/// What the transport collects: the full discovery (the planner and Apply
/// need every container and the firewall mode) or docker-sync's own, narrower
/// and bounded one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Collection {
    Discovery,
    Sync(SyncLimits),
}

struct DockerEngineTransport<A> {
    api: A,
    collection: Collection,
    /// Where a container's network namespace is read from.
    namespaces: Box<dyn NamespaceSource>,
    /// docker-sync's deadline for the current collection: its budget covers
    /// the container listing, the inspections and the network listing (the link
    /// dumps, local netlink reads, are outside it).
    deadline: Mutex<Option<Instant>>,
}

impl<A> DockerEngineTransport<A> {
    fn new(api: A) -> Self {
        Self::with_namespaces(api, Collection::Discovery, Box::new(ProcNamespaces::live()))
    }

    fn for_sync(api: A, limits: SyncLimits) -> Self {
        Self::with_namespaces(
            api,
            Collection::Sync(limits),
            Box::new(ProcNamespaces::live()),
        )
    }

    fn with_namespaces(
        api: A,
        collection: Collection,
        namespaces: Box<dyn NamespaceSource>,
    ) -> Self {
        Self {
            api,
            collection,
            namespaces,
            deadline: Mutex::new(None),
        }
    }
}

/// Identifies the network namespace of a container's init process (#65
/// stage-5 round-6 audit). Docker joins a `container:` target through the
/// target's process, so only the namespace itself (the device and inode of
/// `/proc/<pid>/ns/net`) says exactly which containers share one.
pub(crate) trait NamespaceSource: Send + Sync {
    /// The namespace identity of container `container_id`'s process `pid`
    /// (Docker's `State.Pid`), or why it cannot be established.
    fn identify(&self, pid: i64, container_id: &str) -> Result<NetnsIdentity, String>;
}

/// A view of `/proc`: what the namespace reading needs of it, so a fake can
/// drive the tests (including a process that changes between two reads).
pub(crate) trait ProcFs: Send + Sync {
    /// The contents of `/proc/<pid>/<name>` (`cgroup`, `stat`).
    fn read(&self, pid: i64, name: &str) -> io::Result<String>;
    /// The device and inode of `/proc/<pid>/ns/net`, following its link.
    fn netns(&self, pid: i64) -> io::Result<(u64, u64)>;
}

/// The live `/proc` of this (initial) pid namespace.
pub(crate) struct LiveProc {
    root: PathBuf,
}

impl ProcFs for LiveProc {
    fn read(&self, pid: i64, name: &str) -> io::Result<String> {
        std::fs::read_to_string(self.root.join(pid.to_string()).join(name))
    }
    fn netns(&self, pid: i64) -> io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::metadata(self.root.join(pid.to_string()).join("ns").join("net"))?;
        Ok((metadata.dev(), metadata.ino()))
    }
}

/// [`NamespaceSource`] over `/proc`, read as root in the initial pid
/// namespace. The pid Docker reports can be reused between its inspection
/// and the read, so the process is checked to still be the container's: its
/// cgroup names the container's full ID, and its start time (field 22 of
/// `stat`) is the same before and after the namespace is read. Anything else
/// (no pid, `/proc` unreadable, a process that is not the container's, a
/// changed start time) is a reason, never an identity.
pub(crate) struct ProcNamespaces<P> {
    proc: P,
}

impl ProcNamespaces<LiveProc> {
    fn live() -> Self {
        Self {
            proc: LiveProc {
                root: PathBuf::from("/proc"),
            },
        }
    }
}

impl<P> ProcNamespaces<P> {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn over(proc: P) -> Self {
        Self { proc }
    }
}

/// Whether a `/proc/<pid>/cgroup` names the container: one of the cgroup
/// paths has a WHOLE component that is the container's full ID (cgroupfs
/// driver: `/docker/<id>`) or `docker-<id>.scope` (systemd driver). A substring
/// is not a match (an ID inside a longer name, or a shorter ID's prefix).
fn cgroup_names_container(cgroup: &str, container_id: &str) -> bool {
    if container_id.is_empty() {
        return false;
    }
    let scope = format!("docker-{container_id}.scope");
    cgroup.lines().any(|line| {
        // `hierarchy-ID:controllers:path`; the path may itself hold colons.
        let mut fields = line.splitn(3, ':');
        let (_, _, Some(path)) = (fields.next(), fields.next(), fields.next()) else {
            return false;
        };
        path.split('/')
            .any(|component| component == container_id || component == scope)
    })
}

/// Field 22 of `/proc/<pid>/stat` (clock ticks since boot at which the process
/// started), read after the last `)` since the command name may hold any
/// character.
fn process_start_time(stat: &str) -> Option<u64> {
    let tail = stat.get(stat.rfind(')')? + 1..)?;
    tail.split_whitespace().nth(19)?.parse().ok()
}

impl<P: ProcFs> NamespaceSource for ProcNamespaces<P> {
    fn identify(&self, pid: i64, container_id: &str) -> Result<NetnsIdentity, String> {
        if pid <= 0 {
            return Err(format!(
                "Docker reports no process for the container (pid {pid})"
            ));
        }
        let unreadable =
            |what: &str, error: io::Error| format!("/proc/{pid}/{what} is unreadable ({error})");
        let cgroup = |this: &Self| -> Result<(), String> {
            let cgroup = this
                .proc
                .read(pid, "cgroup")
                .map_err(|error| unreadable("cgroup", error))?;
            if !cgroup_names_container(&cgroup, container_id) {
                return Err(format!(
                    "process {pid} is not in the container's cgroup (the pid was reused, or the container's cgroup does not name its ID)"
                ));
            }
            Ok(())
        };
        let start = |this: &Self| -> Result<u64, String> {
            let stat = this
                .proc
                .read(pid, "stat")
                .map_err(|error| unreadable("stat", error))?;
            process_start_time(&stat).ok_or_else(|| format!("/proc/{pid}/stat has no start time"))
        };
        cgroup(self)?;
        let started = start(self)?;
        let (dev, ino) = self
            .proc
            .netns(pid)
            .map_err(|error| unreadable("ns/net", error))?;
        // The same process before and after: a pid reused during the read
        // changes the start time (and leaves the container's cgroup).
        if start(self)? != started {
            return Err(format!(
                "process {pid} changed while its namespace was read (the pid was reused)"
            ));
        }
        cgroup(self)?;
        Ok(NetnsIdentity { dev, ino })
    }
}

impl<A> DockerEngineTransport<A> {
    /// The namespace reading of an inspected container: its identity if it is
    /// running or paused with a namespace of its own, nothing if it holds none
    /// (restarting between runs, stopped, or host-networked: the host
    /// namespace says nothing), otherwise why it could not be identified.
    fn namespace_of(
        &self,
        id: &str,
        inspection: &ContainerInspectResponse,
    ) -> (Option<NetnsIdentity>, Option<String>) {
        use bollard::models::ContainerStateStatusEnum as Status;
        let Some(state) = inspection.state.as_ref() else {
            return (None, None);
        };
        if !matches!(state.status, Some(Status::RUNNING | Status::PAUSED)) {
            return (None, None);
        }
        let host_network = inspection
            .host_config
            .as_ref()
            .and_then(|config| config.network_mode.as_deref())
            == Some("host");
        if host_network {
            return (None, None);
        }
        match self.namespaces.identify(state.pid.unwrap_or(0), id) {
            Ok(identity) => (Some(identity), None),
            Err(reason) => (None, Some(reason)),
        }
    }
}

/// Connect only to a local Unix Docker socket. Non-Unix `DOCKER_HOST`
/// endpoints are intentionally not followed because they expand the trust
/// boundary beyond the documented local daemon.
pub(super) fn local_docker_transport() -> impl DockerTransport {
    DockerEngineTransport::new(LocalDockerEngine::connect())
}

/// docker-sync's own collection (#65 stage 5): no firewall-mode probe (the
/// set logic does not use it), only the containers that can hold an address
/// are listed and inspected, the inspections run concurrently, and every
/// call and the whole are bounded ([`SYNC_LIMITS`]). A call that fails or
/// times out is an inspection failure: an evidence gap, never an absence.
pub(super) fn local_sync_docker_transport() -> impl DockerTransport {
    DockerEngineTransport::for_sync(LocalDockerEngine::connect(), SYNC_LIMITS)
}

impl<A: DockerEngineApi> DockerTransport for DockerEngineTransport<A> {
    fn list_containers(&self) -> Result<ContainerList, TransportError> {
        if let Collection::Sync(limits) = self.collection {
            return self.list_active_containers(limits);
        }
        let started_at = now_millis();
        let summaries = self.api.list_containers().map_err(to_transport_error)?;
        let mut containers = Vec::new();
        let mut inspection_failures = Vec::new();

        for summary in summaries {
            let Some(id) = summary.id.as_ref().filter(|id| !id.is_empty()).cloned() else {
                inspection_failures.push(InspectionFailure {
                    instance_id: "unknown".into(),
                    kind: docker::InspectionFailureKind::Malformed,
                });
                continue;
            };

            match self.api.inspect_container(&id) {
                Ok(response) => {
                    let namespace = self.namespace_of(&id, &response);
                    match project_container(&id, &summary, response, now_millis(), namespace) {
                        Ok(record) => containers.push(record),
                        Err(error) => inspection_failures.push(inspection_failure(id, error)),
                    }
                }
                Err(error) => inspection_failures.push(inspection_failure(id, error)),
            }
        }

        let inspected_at = now_millis();
        Ok(ContainerList {
            collected_at: started_at,
            containers,
            inspection_failures,
            inspected_at: Some(inspected_at),
        })
    }

    fn firewall_mode(&self) -> DockerFirewallMode {
        // docker-sync's set logic never reads it: no `version`, no `/info`.
        if matches!(self.collection, Collection::Sync(_)) {
            return DockerFirewallMode::Unknown;
        }
        self.api
            .firewall_mode()
            .unwrap_or(DockerFirewallMode::Unknown)
    }

    fn list_networks(&self) -> Option<Result<Vec<NetworkRecord>, TransportError>> {
        let listed = match self.collection {
            Collection::Discovery => self.api.list_networks(),
            Collection::Sync(limits) => {
                // The same deadline as the container collection: what is left
                // of it, at most the per-call bound.
                let left = self
                    .deadline
                    .lock()
                    .expect("deadline lock")
                    .map_or(limits.per_call, |deadline| {
                        deadline.saturating_duration_since(Instant::now())
                    });
                if left.is_zero() {
                    return Some(Err(TransportError::Timeout));
                }
                self.api.list_networks_bounded(&SyncLimits {
                    per_call: left.min(limits.per_call),
                    ..limits
                })
            }
        };
        listed.map(|listed| {
            listed
                .map_err(to_transport_error)
                .and_then(|networks| networks.iter().map(project_network).collect())
        })
    }
}

/// The states of a container that can hold an address: its network namespace
/// exists (running), or may come back at once (restarting), or is frozen
/// (paused). `created`, `exited`, `dead`, and `removing` hold none.
fn holds_namespace(state: Option<&str>) -> bool {
    // A summary that names no state is inspected: unknown is not skipped.
    state.is_none_or(|state| matches!(state, "running" | "paused" | "restarting"))
}

impl<A: DockerEngineApi> DockerEngineTransport<A> {
    /// docker-sync's container collection: the listing narrowed to the
    /// containers that can hold an address, inspected concurrently within the
    /// limits. Any inspection that fails or times out is reported as a
    /// failure (an evidence gap); a container that was listed as exited is
    /// not inspected and not observed, so a container that restarts within
    /// the step is admitted by the next one, never from stale data, and one
    /// listed as running that stopped before its inspection is projected from
    /// that (current) inspection.
    fn list_active_containers(&self, limits: SyncLimits) -> Result<ContainerList, TransportError> {
        let started_at = now_millis();
        let deadline = Instant::now() + limits.budget;
        *self.deadline.lock().expect("deadline lock") = Some(deadline);
        let summaries = self
            .api
            .list_active_containers(&limits)
            .map_err(to_transport_error)?;
        let mut containers = Vec::new();
        let mut inspection_failures = Vec::new();
        let mut inspected = Vec::new();
        for summary in summaries {
            let Some(id) = summary.id.as_ref().filter(|id| !id.is_empty()).cloned() else {
                inspection_failures.push(InspectionFailure {
                    instance_id: "unknown".into(),
                    kind: docker::InspectionFailureKind::Malformed,
                });
                continue;
            };
            if holds_namespace(summary.state.as_deref()) {
                inspected.push((id, summary));
            }
        }
        let ids = inspected
            .iter()
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        let responses = self.api.inspect_containers(&ids, &limits, deadline);
        for ((id, summary), response) in inspected.into_iter().zip(responses) {
            match response {
                Ok(response) => {
                    let namespace = self.namespace_of(&id, &response);
                    match project_container(&id, &summary, response, now_millis(), namespace) {
                        Ok(record) => containers.push(record),
                        Err(error) => inspection_failures.push(inspection_failure(id, error)),
                    }
                }
                Err(error) => inspection_failures.push(inspection_failure(id, error)),
            }
        }
        Ok(ContainerList {
            collected_at: started_at,
            containers,
            inspection_failures,
            inspected_at: Some(now_millis()),
        })
    }
}

/// Only the fields bridge resolution needs cross into the core. A network
/// without a name, id, or driver is malformed: its bridge could not be
/// resolved, so the whole listing is refused rather than partly trusted.
fn project_network(network: &Network) -> Result<NetworkRecord, TransportError> {
    let field = |value: &Option<String>| {
        value
            .as_ref()
            .filter(|value| !value.is_empty())
            .cloned()
            .ok_or_else(|| TransportError::Malformed("Docker returned a malformed network".into()))
    };
    Ok(NetworkRecord {
        name: field(&network.name)?,
        id: field(&network.id)?,
        driver: field(&network.driver)?,
        bridge_name_option: network
            .options
            .as_ref()
            .and_then(|options| options.get("com.docker.network.bridge.name"))
            .cloned(),
        ipam: network
            .ipam
            .as_ref()
            .and_then(|ipam| ipam.config.as_ref())
            .map(|config| {
                config
                    .iter()
                    .map(|entry| (entry.subnet.clone(), entry.gateway.clone()))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

struct LocalDockerEngine {
    client: Result<(Docker, Runtime), DockerApiError>,
    socket_path: Option<PathBuf>,
}

impl LocalDockerEngine {
    /// An engine on the Unix socket at `path` (what `connect` makes of a
    /// `unix://` `DOCKER_HOST`; tests point it at a fake daemon's socket).
    fn connect_at(path: PathBuf) -> Self {
        let docker = path
            .to_str()
            .ok_or(BollardError::UnsupportedURISchemeError {
                uri: "non-UTF-8 socket path".into(),
            })
            .and_then(|path| {
                Docker::connect_with_unix(&format!("unix://{path}"), 120, API_DEFAULT_VERSION)
            });
        Self::with_client(docker, Some(path))
    }

    fn connect() -> Self {
        let (docker, socket_path) = match std::env::var_os("DOCKER_HOST") {
            None => (
                Docker::connect_with_unix_defaults(),
                Some(PathBuf::from("/var/run/docker.sock")),
            ),
            Some(host) => {
                let host = host.to_string_lossy();
                if let Some(path) = host.strip_prefix("unix://") {
                    (
                        Docker::connect_with_unix(&host, 120, API_DEFAULT_VERSION),
                        Some(PathBuf::from(path)),
                    )
                } else {
                    (
                        Err(BollardError::UnsupportedURISchemeError {
                            uri: "non-local Docker endpoint".into(),
                        }),
                        None,
                    )
                }
            }
        };
        Self::with_client(docker, socket_path)
    }

    fn with_client(docker: Result<Docker, BollardError>, socket_path: Option<PathBuf>) -> Self {
        let client = docker.map_err(classify_bollard_error).and_then(|docker| {
            Builder::new_current_thread()
                .enable_all()
                .build()
                .map(|runtime| (docker, runtime))
                .map_err(|error| match error.kind() {
                    io::ErrorKind::PermissionDenied => DockerApiError::PermissionDenied,
                    io::ErrorKind::Interrupted => DockerApiError::Interrupted,
                    _ => DockerApiError::Unavailable,
                })
        });
        Self {
            client,
            socket_path,
        }
    }

    fn read_firewall_info(&self) -> Result<Vec<u8>, DockerApiError> {
        let socket_path = self
            .socket_path
            .as_ref()
            .and_then(|path| path.to_str())
            .ok_or(DockerApiError::Unavailable)?;
        let (docker, runtime) = self.client.as_ref().map_err(|error| *error)?;
        let daemon_api_version = runtime
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(5), docker.version()).await
            })
            .map_err(|_| DockerApiError::Timeout)?
            .map_err(classify_bollard_error)?
            .api_version
            .ok_or(DockerApiError::Malformed)?;
        let endpoint =
            versioned_info_endpoint(&daemon_api_version).ok_or(DockerApiError::Malformed)?;
        runtime
            .block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    request_firewall_info(socket_path, &endpoint),
                )
                .await
            })
            .map_err(|_| DockerApiError::Timeout)?
    }
}

impl DockerEngineApi for LocalDockerEngine {
    fn list_containers(&self) -> Result<Vec<ContainerSummary>, DockerApiError> {
        let (docker, runtime) = self.client.as_ref().map_err(|error| *error)?;
        runtime
            .block_on(
                docker.list_containers(Some(ListContainersOptions::<String> {
                    all: true,
                    ..Default::default()
                })),
            )
            .map_err(classify_bollard_error)
    }

    fn inspect_container(&self, id: &str) -> Result<ContainerInspectResponse, DockerApiError> {
        let (docker, runtime) = self.client.as_ref().map_err(|error| *error)?;
        runtime
            .block_on(docker.inspect_container(id, None))
            .map_err(classify_bollard_error)
    }

    fn firewall_mode(&self) -> Result<DockerFirewallMode, DockerApiError> {
        let bytes = self.read_firewall_info()?;
        Ok(parse_firewall_mode(&bytes))
    }

    fn list_active_containers(
        &self,
        limits: &SyncLimits,
    ) -> Result<Vec<ContainerSummary>, DockerApiError> {
        let (docker, runtime) = self.client.as_ref().map_err(|error| *error)?;
        let filters = std::collections::HashMap::from([(
            "status".to_owned(),
            vec![
                "running".to_owned(),
                "paused".to_owned(),
                "restarting".to_owned(),
            ],
        )]);
        runtime
            .block_on(async {
                tokio::time::timeout(
                    limits.budget,
                    docker.list_containers(Some(ListContainersOptions::<String> {
                        all: true,
                        filters,
                        ..Default::default()
                    })),
                )
                .await
            })
            .map_err(|_| DockerApiError::Timeout)?
            .map_err(classify_bollard_error)
    }

    fn list_networks_bounded(
        &self,
        limits: &SyncLimits,
    ) -> Option<Result<Vec<Network>, DockerApiError>> {
        Some(
            self.client
                .as_ref()
                .map_err(|error| *error)
                .and_then(|(docker, runtime)| {
                    runtime
                        .block_on(async {
                            tokio::time::timeout(
                                limits.per_call,
                                docker.list_networks(None::<ListNetworksOptions<String>>),
                            )
                            .await
                        })
                        .map_err(|_| DockerApiError::Timeout)?
                        .map_err(classify_bollard_error)
                }),
        )
    }

    fn list_networks(&self) -> Option<Result<Vec<Network>, DockerApiError>> {
        Some(
            self.client
                .as_ref()
                .map_err(|error| *error)
                .and_then(|(docker, runtime)| {
                    runtime
                        .block_on(docker.list_networks(None::<ListNetworksOptions<String>>))
                        .map_err(classify_bollard_error)
                }),
        )
    }

    /// Every worker thread has its own connection and runtime (a
    /// current-thread runtime is not meant to be driven by several threads),
    /// and a slow call is cut off at its time.
    fn inspect_containers(
        &self,
        ids: &[String],
        limits: &SyncLimits,
        deadline: Instant,
    ) -> Vec<Result<ContainerInspectResponse, DockerApiError>> {
        let socket = self.socket_path.clone();
        run_bounded(
            ids,
            limits,
            deadline,
            move || match &socket {
                Some(path) => LocalDockerEngine::connect_at(path.clone()),
                None => LocalDockerEngine::connect(),
            },
            |engine, id, allowed| {
                let (docker, runtime) = engine.client.as_ref().map_err(|error| *error)?;
                runtime
                    .block_on(async {
                        tokio::time::timeout(allowed, docker.inspect_container(id, None)).await
                    })
                    .map_err(|_| DockerApiError::Timeout)?
                    .map_err(classify_bollard_error)
            },
        )
    }
}

/// The local Docker Unix socket, as `LocalDockerEngine::connect` resolves
/// it; `None` for a non-local `DOCKER_HOST`.
fn local_docker_socket() -> Option<PathBuf> {
    match std::env::var_os("DOCKER_HOST") {
        None => Some(PathBuf::from("/var/run/docker.sock")),
        Some(host) => host
            .to_string_lossy()
            .strip_prefix("unix://")
            .map(PathBuf::from),
    }
}

/// Docker's event stream (`GET /events`) for container and network events,
/// read-only (#65 stage 5: `manyfw docker-sync`). Only the arrival of data
/// is reported; every event leads to a full resynchronisation, so no event
/// content crosses this boundary.
pub(crate) struct DockerEvents {
    runtime: Runtime,
    body: hyper::body::Incoming,
}

/// One reading of the event stream.
pub(crate) enum DockerActivity {
    /// Docker sent event data.
    Data,
    /// Nothing within the timeout.
    Idle,
    /// The stream ended or failed (the daemon stopped, the socket closed).
    Ended(String),
}

/// Subscribes to Docker's container and network events on the local socket.
pub(crate) fn subscribe_docker_events() -> Result<DockerEvents, String> {
    let socket = local_docker_socket()
        .ok_or_else(|| "DOCKER_HOST names a non-local Docker endpoint".to_owned())?;
    let socket = socket
        .to_str()
        .ok_or_else(|| "the Docker socket path is not valid UTF-8".to_owned())?
        .to_owned();
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start the Docker client runtime: {error}"))?;
    // filters={"type":["container","network"]}
    let endpoint = "/events?filters=%7B%22type%22%3A%5B%22container%22%2C%22network%22%5D%7D";
    let response = runtime
        .block_on(async {
            let client: Client<UnixConnector, Empty<Bytes>> = Client::unix();
            let uri = UnixUri::new(&socket, endpoint).into();
            tokio::time::timeout(std::time::Duration::from_secs(5), client.get(uri)).await
        })
        .map_err(|_| "subscribing to Docker's events timed out".to_owned())?
        .map_err(|error| format!("cannot reach Docker at {socket}: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "Docker refused the event subscription ({})",
            response.status()
        ));
    }
    Ok(DockerEvents {
        runtime,
        body: response.into_body(),
    })
}

impl DockerEvents {
    /// Waits up to `timeout` for event data.
    pub(crate) fn next(&mut self, timeout: std::time::Duration) -> DockerActivity {
        let body = &mut self.body;
        match self
            .runtime
            .block_on(async { tokio::time::timeout(timeout, body.frame()).await })
        {
            Err(_) => DockerActivity::Idle,
            Ok(None) => DockerActivity::Ended("Docker closed its event stream".into()),
            Ok(Some(Err(error))) => {
                DockerActivity::Ended(format!("reading Docker's event stream failed: {error}"))
            }
            Ok(Some(Ok(frame))) => {
                if frame.data_ref().is_some_and(|data| !data.is_empty()) {
                    DockerActivity::Data
                } else {
                    DockerActivity::Idle
                }
            }
        }
    }
}

async fn request_firewall_info(
    socket_path: &str,
    endpoint: &str,
) -> Result<Vec<u8>, DockerApiError> {
    let client: Client<UnixConnector, Empty<Bytes>> = Client::unix();
    let uri = UnixUri::new(socket_path, endpoint).into();
    let response = client
        .get(uri)
        .await
        .map_err(|_| DockerApiError::Unavailable)?;
    if !response.status().is_success() {
        return Err(DockerApiError::Unavailable);
    }
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|_| DockerApiError::Malformed)?
        .to_bytes();
    Ok(body.to_vec())
}

fn versioned_info_endpoint(api_version: &str) -> Option<String> {
    let mut parts = api_version.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if parts.next().is_some()
        || major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|byte| byte.is_ascii_digit())
        || !minor.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some(format!("/v{major}.{minor}/info"))
}

fn parse_firewall_mode(bytes: &[u8]) -> DockerFirewallMode {
    let Ok(info) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return DockerFirewallMode::Unknown;
    };
    match info
        .get("FirewallBackend")
        .and_then(|value| value.get("Driver"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("iptables") => DockerFirewallMode::Iptables,
        Some("nftables") => DockerFirewallMode::NativeNftables,
        _ => DockerFirewallMode::Unknown,
    }
}

fn project_container(
    id: &str,
    summary: &ContainerSummary,
    inspection: ContainerInspectResponse,
    observed_at: u64,
    namespace: (Option<NetnsIdentity>, Option<String>),
) -> Result<ContainerRecord, DockerApiError> {
    if inspection.id.as_deref() != Some(id)
        || inspection.config.is_none()
        || inspection.network_settings.is_none()
    {
        return Err(DockerApiError::Malformed);
    }

    let labels = inspection
        .config
        .as_ref()
        .and_then(|config| config.labels.as_ref())
        .or(summary.labels.as_ref());
    let labels = IdentityLabels {
        manyfw_service_id: label(labels, "com.manyfw.service-id"),
        compose_project: label(labels, "com.docker.compose.project"),
        compose_service: label(labels, "com.docker.compose.service"),
    };

    // The state decides whether the container holds an address and a
    // namespace, so an inspection that does not say is malformed (an evidence
    // gap), never completed from the listing or read as "unknown".
    let state = match inspection.state.as_ref().and_then(|state| state.status) {
        Some(status) if status != bollard::models::ContainerStateStatusEnum::EMPTY => {
            container_state(status)
        }
        _ => return Err(DockerApiError::Malformed),
    };
    let network_mode = inspection
        .host_config
        .as_ref()
        .and_then(|config| config.network_mode.as_deref())
        .or_else(|| {
            summary
                .host_config
                .as_ref()
                .and_then(|config| config.network_mode.as_deref())
        })
        .unwrap_or("unknown")
        .to_owned();

    let mut configured_ports = std::collections::BTreeMap::new();
    if let Some(ports) = inspection
        .config
        .as_ref()
        .and_then(|config| config.exposed_ports.as_ref())
    {
        for key in ports.keys() {
            let (container_port, protocol) = parse_port_key(key);
            configured_ports.insert(
                key.clone(),
                ConfiguredPortRecord {
                    container_port,
                    protocol,
                    host_bindings: Vec::new(),
                },
            );
        }
    }
    if let Some(port_map) = inspection
        .host_config
        .as_ref()
        .and_then(|config| config.port_bindings.as_ref())
    {
        for (key, values) in port_map {
            let (container_port, protocol) = parse_port_key(key);
            let configured =
                configured_ports
                    .entry(key.clone())
                    .or_insert_with(|| ConfiguredPortRecord {
                        container_port,
                        protocol,
                        host_bindings: Vec::new(),
                    });
            if let Some(values) = values {
                configured
                    .host_bindings
                    .extend(values.iter().map(|binding| ConfiguredHostBindingRecord {
                        host_address: binding.host_ip.clone(),
                        host_port: binding.host_port.clone(),
                    }));
            }
        }
    }
    let mut configured_ports = configured_ports.into_values().collect::<Vec<_>>();

    let mut container_addresses = Vec::new();
    if let Some(networks) = inspection
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.as_ref())
    {
        for (network, endpoint) in networks {
            for address in [
                endpoint.ip_address.as_deref(),
                endpoint.global_ipv6_address.as_deref(),
            ]
            .into_iter()
            .flatten()
            .filter(|value| !value.is_empty())
            {
                container_addresses.push(ContainerAddressRecord {
                    network: network.clone(),
                    address: address.into(),
                });
            }
        }
    }
    if container_addresses.is_empty() {
        if let Some(settings) = inspection.network_settings.as_ref() {
            for address in [
                settings.ip_address.as_deref(),
                settings.global_ipv6_address.as_deref(),
            ]
            .into_iter()
            .flatten()
            .filter(|value| !value.is_empty())
            {
                container_addresses.push(ContainerAddressRecord {
                    network: "default".into(),
                    address: address.into(),
                });
            }
        }
    }
    container_addresses.sort_by(|left, right| {
        left.network
            .cmp(&right.network)
            .then(left.address.cmp(&right.address))
    });
    container_addresses.dedup();

    let mut bindings = Vec::new();
    if let Some(ports) = inspection
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.as_ref())
    {
        for (key, values) in ports {
            let Some(values) = values else { continue };
            let (container_port, protocol) = parse_port_key(key);
            for binding in values {
                bindings.push(BindingRecord {
                    host_address: binding.host_ip.clone().filter(|value| !value.is_empty()),
                    host_port: binding
                        .host_port
                        .as_deref()
                        .and_then(|port| port.parse().ok())
                        .unwrap_or(0),
                    container_port,
                    container_addresses: container_addresses.clone(),
                    protocol: protocol.clone(),
                    // The Engine reports a binding, not whether packets use
                    // DNAT, a userland proxy, or another publication path.
                    mechanism: "unknown".into(),
                });
            }
        }
    }

    // Sort projections so HashMap iteration order in Bollard's API models does
    // not affect the normalized records.
    configured_ports.sort_by_key(|port| (port.container_port, port.protocol.clone()));
    for configured in &mut configured_ports {
        configured.host_bindings.sort_by(|left, right| {
            left.host_port
                .cmp(&right.host_port)
                .then(left.host_address.cmp(&right.host_address))
        });
        configured.host_bindings.dedup();
    }
    bindings.sort_by_key(|binding| {
        (
            binding.container_port,
            binding.host_port,
            binding.protocol.clone(),
            binding.host_address.clone(),
        )
    });

    Ok(ContainerRecord {
        netns: namespace.0,
        netns_gap: namespace.1,
        id: id.into(),
        labels,
        state,
        network_mode,
        configured_ports,
        bindings,
        observed_at,
        // Every attachment, published or not (#65 stage 5, `docker:`
        // sources).
        network_addresses: container_addresses,
        // `container:<name>` may name a container by its name (#65 stage-5
        // re-audit): the inspection's, and every name the listing shows.
        names: inspection
            .name
            .iter()
            .chain(summary.names.iter().flatten())
            .cloned()
            .collect(),
    })
}

fn label(labels: Option<&std::collections::HashMap<String, String>>, key: &str) -> Option<String> {
    labels.and_then(|labels| labels.get(key)).cloned()
}

fn parse_port_key(key: &str) -> (u16, String) {
    match key.split_once('/') {
        Some((port, protocol)) => (port.parse().unwrap_or(0), protocol.to_owned()),
        None => (0, "unknown".into()),
    }
}

fn container_state(state: bollard::models::ContainerStateStatusEnum) -> String {
    use bollard::models::ContainerStateStatusEnum as State;
    match state {
        State::CREATED => "created",
        State::RUNNING => "running",
        State::RESTARTING => "restarting",
        State::PAUSED => "paused",
        State::EXITED => "exited",
        State::DEAD => "dead",
        State::REMOVING => "unknown",
        State::EMPTY => "unknown",
    }
    .into()
}

fn classify_bollard_error(error: BollardError) -> DockerApiError {
    match error {
        BollardError::SocketNotFoundError(_) => DockerApiError::Unavailable,
        BollardError::UnsupportedURISchemeError { .. } => DockerApiError::Unavailable,
        BollardError::DockerResponseServerError {
            status_code: 401 | 403,
            ..
        } => DockerApiError::PermissionDenied,
        BollardError::DockerResponseServerError { .. } => DockerApiError::Other,
        BollardError::IOError { err } => match err.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                DockerApiError::Unavailable
            }
            io::ErrorKind::PermissionDenied => DockerApiError::PermissionDenied,
            io::ErrorKind::Interrupted => DockerApiError::Interrupted,
            io::ErrorKind::TimedOut => DockerApiError::Timeout,
            _ => DockerApiError::Other,
        },
        BollardError::HyperResponseError { err } => {
            classify_io_source(&err).unwrap_or_else(|| {
                // Hyper does not expose every connect-time OS error through
                // `source()`. Preserve actionable Unix socket permission
                // failures without retaining the raw transport error.
                if err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("permission denied")
                {
                    DockerApiError::PermissionDenied
                } else {
                    DockerApiError::Other
                }
            })
        }
        BollardError::HyperLegacyError { err } => classify_io_source(&err).unwrap_or_else(|| {
            let message = format!("{err:?}").to_ascii_lowercase();
            if message.contains("permissiondenied") || message.contains("permission denied") {
                DockerApiError::PermissionDenied
            } else if message.contains("connectionrefused") {
                DockerApiError::Unavailable
            } else {
                DockerApiError::Other
            }
        }),
        BollardError::RequestTimeoutError => DockerApiError::Timeout,
        BollardError::JsonDataError { .. } | BollardError::JsonSerdeError { .. } => {
            DockerApiError::Malformed
        }
        _ => DockerApiError::Other,
    }
}

fn classify_io_source(error: &(dyn std::error::Error + 'static)) -> Option<DockerApiError> {
    let mut source = Some(error);
    while let Some(error) = source {
        if let Some(io_error) = error.downcast_ref::<io::Error>() {
            return Some(match io_error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    DockerApiError::Unavailable
                }
                io::ErrorKind::PermissionDenied => DockerApiError::PermissionDenied,
                io::ErrorKind::Interrupted => DockerApiError::Interrupted,
                io::ErrorKind::TimedOut => DockerApiError::Timeout,
                _ => DockerApiError::Other,
            });
        }
        source = error.source();
    }
    None
}

fn to_transport_error(error: DockerApiError) -> TransportError {
    match error {
        DockerApiError::Unavailable => TransportError::Unavailable,
        DockerApiError::PermissionDenied => TransportError::PermissionDenied,
        DockerApiError::Interrupted => TransportError::Interrupted,
        DockerApiError::Timeout => TransportError::Timeout,
        DockerApiError::Malformed => {
            TransportError::Malformed("Docker returned malformed container data".into())
        }
        DockerApiError::Other => TransportError::Other("Docker Engine request failed".into()),
    }
}

fn inspection_failure(id: String, error: DockerApiError) -> InspectionFailure {
    InspectionFailure {
        instance_id: id,
        kind: match error {
            DockerApiError::Unavailable => docker::InspectionFailureKind::Unavailable,
            DockerApiError::PermissionDenied => docker::InspectionFailureKind::PermissionDenied,
            DockerApiError::Interrupted => docker::InspectionFailureKind::Interrupted,
            DockerApiError::Timeout => docker::InspectionFailureKind::Timeout,
            DockerApiError::Malformed => docker::InspectionFailureKind::Malformed,
            DockerApiError::Other => docker::InspectionFailureKind::Failed,
        },
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as u64)
}

#[cfg(test)]
mod tests;

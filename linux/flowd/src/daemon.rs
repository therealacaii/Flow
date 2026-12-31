use crate::activity::Activity;
use crate::archive::Archive;
use crate::engine::{self, Launch, Mode, Phase, Session};
use crate::relay::Counters;
use crate::{catalog, identity::Groups, net, store, Code, Result};
use flow_formats::Profile;
use flow_history::{Budget, History, HistoryRange, Interface, Limit, Period};
use flow_policy::{Policy, Query};
use flow_protocol::{self as protocol, Reply, Request, MAJOR, MINOR};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Condvar, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedLimit {
    rate: u64,
    #[serde(default)]
    upload_rate: u64,
    quota: u64,
    #[serde(default)]
    period: Period,
    expires: u64,
}

impl ExpectedLimit {
    fn check(&self, current: Limit) -> Result<()> {
        if (
            self.rate,
            self.upload_rate,
            self.quota,
            self.period,
            self.expires,
        ) != (
            current.rate,
            current.upload_rate,
            current.quota,
            current.period,
            current.expires,
        ) {
            return Err("stale_limit");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Hello,
    Status,
    Doctor,
    SubscribeStatus {
        after: u64,
        known_layout: Option<u64>,
        #[serde(default)]
        indicator: bool,
    },
    Import {
        text: String,
        #[serde(default)]
        remember: bool,
    },
    Subscribe {
        text: String,
        #[serde(default)]
        remember: bool,
    },
    Unlock,
    Select {
        index: usize,
        expected_revision: u64,
    },
    Connect {
        mode: Mode,
        port: u16,
        #[serde(default)]
        managed: bool,
        #[serde(default)]
        expected_revision: Option<u64>,
    },
    Disconnect {
        session: u64,
    },
    Cancel {
        session: u64,
    },
    EnterGroup {
        session: u64,
        generation: u64,
        name: String,
    },
    Plan {
        policy: Option<Policy>,
        query: Query,
    },
    Apply {
        expected_revision: u64,
        policy: Policy,
    },
    History {
        seconds: u64,
        end: Option<u64>,
        interface: Option<String>,
        #[serde(default)]
        payload: bool,
        app: Option<String>,
    },
    ArchiveApps {
        enabled: bool,
        expected_revision: u64,
    },
    Limit {
        rate: u64,
        #[serde(default)]
        upload_rate: u64,
        quota: u64,
        #[serde(default)]
        period: Period,
        expires: u64,
        expected_limit: ExpectedLimit,
    },
    AppLimit {
        app: String,
        rate: u64,
        #[serde(default)]
        upload_rate: u64,
        quota: u64,
        #[serde(default)]
        period: Period,
        expires: u64,
        expected_limit: ExpectedLimit,
    },
    GroupLimit {
        group: String,
        rate: u64,
        upload_rate: u64,
        quota: u64,
        period: Period,
        expires: u64,
        expected_limit: ExpectedLimit,
    },
    Monitor {
        enabled: bool,
    },
    Diagnose {
        host: String,
    },
}
impl Op {
    fn mutation(&self) -> bool {
        !matches!(
            self,
            Self::Hello
                | Self::Status
                | Self::Doctor
                | Self::SubscribeStatus { .. }
                | Self::Plan { .. }
                | Self::History { .. }
                | Self::Diagnose { .. }
        )
    }
}

struct Runtime {
    socket: PathBuf,
    listener: UnixListener,
    _lock: File,
}

impl Runtime {
    fn bind() -> Result<Self> {
        let dir = protocol::runtime_dir().map_err(|_| "private_runtime_required")?;
        protocol::private_dir(&dir).map_err(|_| "private_runtime_required")?;
        let lock = File::open(&dir).map_err(|_| "runtime_unavailable")?;
        // SAFETY: the directory fd is held until the control socket is removed.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("already_running");
        }
        let socket = dir.join("control.sock");
        if let Ok(meta) = fs::symlink_metadata(&socket) {
            if !meta.file_type().is_socket()
                || meta.uid() != protocol::uid()
                || !matches!(UnixStream::connect(&socket),Err(e) if e.kind()==io::ErrorKind::ConnectionRefused)
            {
                return Err("runtime_in_use");
            }
            fs::remove_file(&socket).map_err(|_| "runtime_unavailable")?;
        }
        let listener = UnixListener::bind(&socket).map_err(|_| "socket_unavailable")?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
            .map_err(|_| "socket_unavailable")?;
        listener
            .set_nonblocking(true)
            .map_err(|_| "socket_unavailable")?;
        Ok(Self {
            socket,
            listener,
            _lock: lock,
        })
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
    }
}

const CHECK_TTL: Duration = Duration::from_secs(60);

struct Observation {
    result: Value,
    at: Instant,
}

impl Observation {
    fn for_generation(&self, generation: u64) -> Option<&Value> {
        (generation != 0
            && self.result["generation"] == generation
            && self.at.elapsed() < CHECK_TTL)
            .then_some(&self.result)
    }
}

struct State {
    root: PathBuf,
    restricted: bool,
    settings: store::Settings,
    profiles: Vec<Profile>,
    catalog: u64,
    selected: usize,
    remembered: bool,
    // A temporary list must not replace the bindings of a saved wallet
    // catalog. An overlay lives for one import, across proxy reconnects.
    temporary_policy: Option<Policy>,
    epoch: u64,
    guard_revision: u64,
    guard_pending: bool,
    held_guard: Option<net::Guard>,
    guard_failure: Option<(u64, Code)>,
    recent: VecDeque<u64>,
    sequence: u64,
    layout: u64,
    phase: Phase,
    error: Option<Code>,
    session: u64,
    mode: Mode,
    managed: bool,
    session_revision: Option<u64>,
    last_check: Option<Observation>,
    check_number: u64,
    port: u16,
    owner: Option<Session>,
    system_available: bool,
    system_conflict: bool,
    budget: Option<Budget>,
    counts: Counters,
    activity: Activity,
    groups: Groups,
    archive: Option<Archive>,
    traffic: Vec<Interface>,
    history_error: bool,
    tick: Instant,
}

impl State {
    fn open() -> Result<Self> {
        // A corrupt user database must never strand a machine-wide filter.
        // Recovery uses the root service's ownership record, not profile data.
        let helper = net::capability();
        let load = store::state_dir()
            .and_then(|root| store::Settings::load(&root).map(|config| (root, config)));
        Self::from_inputs(helper, load)
    }

    fn from_inputs(
        (helper, held, held_guard): (Option<String>, Option<u64>, Option<net::Guard>),
        load: Result<(PathBuf, store::Settings)>,
    ) -> Result<Self> {
        let restricted = load.is_err();
        let (root, mut settings) = load.unwrap_or_else(|_| {
            (
                PathBuf::new(),
                store::Settings {
                    monitor: false,
                    ..Default::default()
                },
            )
        });
        let archive = if restricted {
            None
        } else {
            store::database(&root, "history.sqlite")
                .ok()
                .and_then(|p| Archive::open(&p).ok())
        };
        let budget = if restricted {
            None
        } else {
            store::open_budget(&root).ok()
        };
        let mut phase = Phase::Offline;
        let mut error = None;
        let mut session = 0;
        if let Some(id) = held {
            phase = if helper.as_deref() == Some("held") {
                Phase::Blocked
            } else {
                Phase::Unverified
            };
            error = Some(if phase == Phase::Blocked {
                "guard_held"
            } else {
                "recovery_required"
            });
            session = id;
        } else if let Some(old) = settings.tunnel_pending {
            if matches!(helper.as_deref(), Some("idle" | "conflict")) {
                settings.tunnel_pending = None;
                settings.save(&root)?;
            } else {
                phase = Phase::Unverified;
                error = Some("recovery_required");
                session = old;
            }
        } else if restricted && !matches!(helper.as_deref(), Some("idle" | "conflict")) {
            // Neither the damaged settings nor an unanswered Check can rule
            // out a guard. Keep observing, but never release session zero.
            phase = Phase::Unverified;
            error = Some("recovery_required");
        }
        Ok(Self {
            root,
            restricted,
            settings,
            profiles: vec![],
            catalog: 0,
            selected: 0,
            remembered: false,
            temporary_policy: None,
            epoch: 0,
            guard_revision: 0,
            guard_pending: false,
            held_guard,
            guard_failure: None,
            recent: VecDeque::new(),
            sequence: protocol::nonce().map_err(|_| "random_unavailable")?,
            layout: protocol::nonce().map_err(|_| "random_unavailable")?,
            phase,
            error,
            session,
            session_revision: None,
            managed: false,
            last_check: None,
            check_number: 0,
            mode: if phase == Phase::Offline {
                Mode::Proxy
            } else {
                Mode::Tunnel
            },
            port: 1080,
            owner: None,
            system_available: matches!(helper.as_deref(), Some("idle" | "held")),
            system_conflict: helper.as_deref() == Some("conflict"),
            budget,
            counts: Counters::default(),
            activity: Activity::default(),
            groups: Groups::default(),
            history_error: archive.is_none(),
            archive,
            traffic: vec![],
            tick: Instant::now() - Duration::from_secs(2),
        })
    }

    fn editable(&self) -> Result<()> {
        if self.owner.is_some() || !matches!(self.phase, Phase::Offline | Phase::Failed) {
            return Err("disconnect_first");
        }
        Ok(())
    }

    fn policy(&self) -> &Policy {
        self.temporary_policy
            .as_ref()
            .unwrap_or(&self.settings.policy)
    }

    fn uses_temporary_policy(&self) -> bool {
        !self.remembered && !self.profiles.is_empty() && self.settings.wallet_ref.is_some()
    }

    fn held_reason(&self, id: u64) -> Code {
        // Reconfirming a barrier after a temporary helper failure does not
        // clear the engine's original error for this specific session.
        self.guard_failure
            .filter(|(session, _)| *session == id && self.session == id)
            .map_or("guard_held", |(_, reason)| reason)
    }

    fn refresh_recovery(&mut self, helper: Option<&str>, held: Option<u64>) {
        self.system_available = helper == Some("idle");
        self.system_conflict = helper == Some("conflict");
        if self.system_available || self.system_conflict {
            self.session = 0;
            self.guard_failure = None;
            self.phase = Phase::Offline;
            self.error = self.system_conflict.then_some("network_in_use");
            return;
        }
        self.mode = Mode::Tunnel;
        if let Some(id) = held {
            if helper == Some("held") {
                self.error = Some(self.held_reason(id));
                self.phase = Phase::Blocked;
                self.session = id;
                return;
            }
            self.session = id;
        }
        self.phase = Phase::Unverified;
        self.error = Some("recovery_required");
    }

    fn update_settings(&mut self, mut next: store::Settings) -> Result<()> {
        if self.restricted {
            return Err("settings_unavailable");
        }
        next.revision = self
            .settings
            .revision
            .checked_add(1)
            .ok_or("revision_exhausted")?;
        let saved = next.save(&self.root);
        self.apply_settings(next, saved)
    }

    fn apply_settings(&mut self, mut next: store::Settings, saved: Result<()>) -> Result<()> {
        if saved == Err("settings_sync_failed") {
            // rename succeeded, but the directory sync did not. Keep the
            // new revision and wallet reference for recovery. Stop collection
            // in this process without granting a new recording interval.
            self.restricted = true;
            next.monitor = false;
            next.archive_apps = false;
            self.changed();
        } else {
            saved?;
        }
        let monitor_changed = next.monitor != self.settings.monitor;
        if monitor_changed || next.archive_apps != self.settings.archive_apps || self.restricted {
            let proxy = self.mode == Mode::Proxy;
            let flush = proxy
                && self.owner.is_some()
                && self.settings.monitor
                && self.settings.archive_apps;
            let final_counts = self
                .counts
                .configure(next.monitor, proxy && next.archive_apps);
            if let Some(history) = &mut self.archive {
                if flush {
                    history.record(false, Some(final_counts));
                }
                if monitor_changed {
                    history.pause_interfaces();
                }
                history.reset();
            }
            if monitor_changed {
                self.activity.reset();
                self.traffic.clear();
            }
        }
        self.settings = next;
        // Every import (including an unlock) and rule edit commits a new
        // revision. Never reuse a previous process's layout after restart.
        self.layout = self.layout.wrapping_add(1);
        saved
    }

    fn mark_tunnel(&mut self, id: Option<u64>) -> Result<()> {
        if self.restricted {
            return if id.is_none() {
                Ok(())
            } else {
                Err("settings_unavailable")
            };
        }
        let mut next = self.settings.clone();
        next.tunnel_pending = id;
        next.save(&self.root)?;
        self.settings = next;
        Ok(())
    }

    fn changed(&mut self) {
        self.sequence = self.sequence.wrapping_add(1).max(1);
    }

    fn generation(&self) -> u64 {
        self.owner
            .as_ref()
            .map_or(0, |owner| owner.witness.generation())
    }

    fn apply_measurements(&mut self) -> bool {
        if self
            .archive
            .as_mut()
            .is_some_and(|archive| archive.poll(&mut self.traffic, &mut self.history_error))
        {
            self.changed();
            return true;
        }
        false
    }

    fn tick(&mut self) {
        if self.mode == Mode::Tunnel
            && (self.phase == Phase::Tunnel
                || (self.phase == Phase::Unverified && self.error == Some("verify_exit")))
            && self.generation() == 0
        {
            self.phase = Phase::Unverified;
            self.error = Some("network_changed");
            self.last_check = None;
            self.changed();
        }
        // A restart backoff still has a Session. Wake both full and compact
        // subscribers on guard loss even when traffic sampling is disabled.
        if self.phase == Phase::Blocked && !self.guard_quiet() {
            self.held_guard = None;
            self.phase = Phase::Unverified;
            self.error = Some(if self.owner.is_some() {
                "network_changed"
            } else {
                "recovery_required"
            });
            self.last_check = None;
            self.changed();
        }
        if self
            .last_check
            .as_ref()
            .is_some_and(|check| check.at.elapsed() >= CHECK_TTL)
        {
            self.last_check = None;
            if self.phase == Phase::Tunnel {
                self.phase = Phase::Unverified;
                self.error = Some("verify_exit");
            }
            self.changed();
        }
        self.apply_measurements();
        if let Some(owner) = &mut self.owner {
            if let Some((phase, error)) = owner.update() {
                self.last_check = None;
                self.phase = phase;
                self.error = error;
                if owner.finished() {
                    self.held_guard = (phase == Phase::Blocked)
                        .then(|| owner.witness.guard())
                        .flatten();
                    self.owner = None;
                    if self.mode == Mode::Tunnel {
                        if phase == Phase::Blocked {
                            self.guard_failure = error
                                .filter(|code| {
                                    matches!(
                                        *code,
                                        "engine_stopped"
                                            | "managed_unavailable"
                                            | "engine_rejected_configuration"
                                    )
                                })
                                .map(|code| (self.session, code));
                        } else if phase != Phase::Unverified {
                            self.guard_failure = None;
                        }
                    }
                    if self.mode == Mode::Proxy
                        && self.settings.archive_apps
                        && self.settings.monitor
                    {
                        if let Some(archive) = &mut self.archive {
                            archive.capture(false, Some(&self.counts));
                        }
                    }
                    if self.mode == Mode::Tunnel && phase == Phase::Offline {
                        self.system_conflict = error == Some("network_in_use");
                        self.system_available = !self.system_conflict;
                    }
                    if self.mode == Mode::Tunnel
                        && matches!(phase, Phase::Offline | Phase::Failed)
                        && self.mark_tunnel(None).is_err()
                    {
                        self.phase = Phase::Unverified;
                        self.error = Some("recovery_state_write_failed");
                    }
                }
                self.changed();
            }
        }
        if self.tick.elapsed() >= Duration::from_secs(1) {
            self.tick = Instant::now();
            let generation = self.generation();
            if self.settings.monitor
                && !self.restricted
                && generation != 0
                && (self.mode == Mode::Proxy || self.managed)
            {
                self.activity
                    .sample(generation, self.tick, self.counts.totals());
            } else {
                self.activity.reset();
            }
            if let Some(archive) = &mut self.archive {
                let apps = self.settings.monitor
                    && !self.restricted
                    && self.settings.archive_apps
                    && self.mode == Mode::Proxy
                    && self.owner.is_some();
                archive.capture(self.settings.monitor, apps.then_some(&self.counts));
            } else if self.settings.monitor && self.owner.is_some() {
                self.changed();
            }
        }
    }

    fn observed_phase(&self, generation: u64) -> (Phase, Option<Code>, Option<&Value>) {
        let proof = self
            .last_check
            .as_ref()
            .and_then(|check| check.for_generation(generation));
        let (phase, error) = match self.phase {
            Phase::Blocked if !self.guard_quiet() => (Phase::Unverified, Some("recovery_required")),
            Phase::Unverified if generation == 0 && self.error == Some("verify_exit") => {
                (Phase::Unverified, Some("network_changed"))
            }
            Phase::Tunnel if proof.is_none() => (
                Phase::Unverified,
                Some(if generation == 0 {
                    "network_changed"
                } else {
                    "verify_exit"
                }),
            ),
            Phase::Proxy if generation == 0 => (Phase::Starting, Some("engine_retry")),
            _ => (self.phase, self.error),
        };
        (phase, error, proof)
    }

    fn guard(&self) -> Option<net::Guard> {
        if let Some(owner) = &self.owner {
            owner.witness.guard()
        } else {
            self.held_guard.clone()
        }
    }

    fn guard_quiet(&self) -> bool {
        self.guard().is_some_and(|g| g.quiet())
    }

    fn snapshot(&self) -> Value {
        self.status(None)
    }

    fn status(&self, known_layout: Option<u64>) -> Value {
        let budget = self.budget.as_ref().and_then(|b| b.snapshot().ok());
        let selected = self.profiles.get(self.selected);
        let routes = catalog::bindings(self.catalog, &self.profiles, self.selected, self.policy());
        let xray = engine::has_xray();
        let updating = engine::updating();
        let issue = if updating {
            Some("package_in_progress")
        } else {
            selected
                .filter(|p| p.xray.is_some() && !xray)
                .map(|_| "xray_unavailable")
        };
        let proxy_error = issue.or_else(|| routes.as_ref().err().copied());
        let tunnel_error =
            issue.or_else(|| selected.and_then(|p| net::check_plan(p, self.policy()).err()));
        let managed_error =
            issue.or_else(|| selected.and_then(|p| net::check_managed(p, self.policy()).err()));
        let managed = self.managed
            && self.mode == Mode::Tunnel
            && !matches!(self.phase, Phase::Offline | Phase::Failed);
        let udp = selected.is_some_and(|p| routes.as_ref().is_ok_and(|t| catalog::udp(p, t)));
        let mut protocols = vec!["socks5_connect", "http_connect"];
        if udp {
            protocols.push("socks5_udp_associate");
        }
        let generation = self.generation();
        let (phase, error, proof) = self.observed_phase(generation);
        let applied = self.session_revision.filter(|_| {
            generation != 0 && matches!(phase, Phase::Proxy | Phase::Tunnel | Phase::Unverified)
        });
        let caps = json!({
            "status_layout":true,"indicator":true,
            "tunnel":self.system_available,"tunnel_conflict":self.system_conflict,"apps":std::path::Path::new("/proc/self/fd").is_dir(),
            "wallet":store::wallet_installed(),"engine":engine::installed(),"xray":xray,"package_in_progress":updating,"budget":budget.is_some(),
            "group_limits":budget.is_some(),
            "managed_tunnel":managed_available(),"managed_error":managed_error,
            "history":self.archive.is_some(),"history_range":true,"payload_history":self.archive.is_some(),"local_protocols":protocols,"udp":udp,
            "rule_servers":catalog::LIMIT,"proxy_error":proxy_error,"tunnel_error":tunnel_error,
            "launch_groups":std::path::Path::new("/usr/bin/setsid").is_file() && std::path::Path::new("/proc/self/stat").is_file(),
            "upload_rate":true, "limit_periods":["day","month"],"limit_time_zone":"UTC",
            "application_scope":if managed {"managed_tunnel"} else {"local_proxy"},
            "quota_scope":if managed {"managed_tunnel_payload"} else {"local_proxy_payload"},
            "system_scope":"full",
            "tunnel_transports":["tcp"],"tunnel_addresses":["ipv4","ipv6_global"],"diagnostic_ttl":CHECK_TTL.as_secs()
        });
        let usage = self.counts.snapshot();
        let rates = if applied.is_some() && self.settings.monitor && !self.restricted {
            self.activity.rates(generation, Instant::now())
        } else {
            None
        };
        let mut snapshot = json!({
            "version":env!("CARGO_PKG_VERSION"),"package_version":protocol::PACKAGE_VERSION,
            "ipc":{"major":MAJOR,"minor":MINOR},"sequence":self.sequence,
            "phase":phase,"error":error.or(self.restricted.then_some("settings_unavailable")),
            "recovery_only":self.restricted,"mode":self.mode,"session":self.session,"generation":generation,
            "managed":managed,
            "applied_revision":applied,"last_check":proof,
            "revision":self.settings.revision,"selected":self.selected,"layout":self.layout,
            "locked":self.profiles.is_empty() && self.settings.wallet_ref.is_some(),
            "remembered":self.remembered,"port":self.port,
            "temporary_policy":self.uses_temporary_policy(),
            "temporary_catalog":self.uses_temporary_policy().then_some(self.catalog),
            "monitor":self.settings.monitor,"traffic":self.traffic,"history_error":self.history_error,
            "applications":usage,"application_rates":rates,"app_identity_missing":usage.contains_key(""),
            "limit":budget.as_ref().map(|b| b.global),"app_limits":budget.as_ref().map(|b| &b.apps),
            "group_limits":budget.as_ref().map(|b| &b.groups),
            "capabilities":caps
        });
        if known_layout == Some(self.layout) {
            snapshot["layout_unchanged"] = true.into();
        } else {
            snapshot["profiles"]=Value::Array(self.profiles.iter().enumerate().map(|(i,p)|
                json!({"name":p.name,"kind":p.kind,"id":catalog::id(self.catalog,i),"rule_target":p.xray.is_none()})
            ).collect());
            snapshot["policy"] = json!(self.policy());
        }
        snapshot["archive_apps"] = self.settings.archive_apps.into();
        snapshot["archive_gap"] = self.archive.as_ref().is_some_and(|a| a.gap).into();
        snapshot["payload_apps"] = json!(self.archive.as_ref().map(|a| &a.apps));
        snapshot
    }

    fn start(&mut self, mode: Mode, port: u16, expected: Option<u64>, managed: bool) -> Result<()> {
        self.editable()?;
        if managed && (mode != Mode::Tunnel || !managed_available()) {
            return Err("managed_unavailable");
        }
        if engine::updating() {
            return Err("package_in_progress");
        }
        if expected.is_some_and(|v| v != self.settings.revision) {
            return Err("stale_revision");
        }
        let profile = self
            .profiles
            .get(self.selected)
            .ok_or("profile_required")?
            .clone();
        if !engine::installed() {
            return Err("engine_unavailable");
        }
        if profile.xray.is_some() && !engine::has_xray() {
            return Err("xray_unavailable");
        }
        let budget = self.budget.clone().ok_or("budget_unavailable")?;
        let limits = budget.snapshot().map_err(|_| "budget_unavailable")?;
        let mut targets = catalog::Targets::new();
        let id = protocol::nonce().map_err(|_| "random_unavailable")?;
        match mode {
            Mode::Proxy if port < 1024 => return Err("invalid_port"),
            Mode::Proxy
                if port == profile.port
                    && matches!(profile.server.as_str(), "localhost" | "127.0.0.1" | "::1") =>
            {
                return Err("recursive_proxy")
            }
            Mode::Proxy => {
                for (id, extra) in
                    catalog::bindings(self.catalog, &self.profiles, self.selected, self.policy())?
                {
                    if port == extra.port
                        && matches!(extra.server.as_str(), "localhost" | "127.0.0.1" | "::1")
                    {
                        return Err("recursive_proxy");
                    }
                    targets.insert(id, extra.clone());
                }
            }
            Mode::Tunnel => {
                if expected.is_none() {
                    return Err("revision_required");
                }
                if !self.system_available {
                    return Err(if self.system_conflict {
                        "network_in_use"
                    } else {
                        "tunnel_unavailable"
                    });
                }
                if managed {
                    net::check_managed(&profile, self.policy())?;
                } else {
                    if limits.has_active_limits() {
                        return Err("proxy_limit_not_supported_in_tunnel");
                    }
                    net::check_plan(&profile, self.policy())?;
                }
                self.mark_tunnel(Some(id))?;
            }
        }
        let counts = Counters::default();
        counts.configure(
            self.settings.monitor,
            mode == Mode::Proxy && self.settings.archive_apps,
        );
        // A live launch supervisor and its descendants may outlast several
        // proxy sessions. Every use still revalidates the original leader.
        let started = Session::connect(Launch {
            id,
            mode,
            managed,
            port,
            profile,
            targets,
            policy: self.policy().clone(),
            budget,
            counts: counts.clone(),
            groups: self.groups.clone(),
        });
        if started.is_err() && mode == Mode::Tunnel {
            self.mark_tunnel(None)?;
        }
        self.owner = Some(started?);
        self.held_guard = None;
        self.guard_failure = None;
        self.session_revision = Some(self.settings.revision);
        self.last_check = None;
        self.counts = counts;
        self.activity.reset();
        if let Some(archive) = &mut self.archive {
            archive.reset();
        }
        self.phase = Phase::Starting;
        self.mode = mode;
        self.managed = managed;
        if mode == Mode::Proxy {
            self.port = port;
        }
        self.error = None;
        self.session = id;
        Ok(())
    }

    fn stop(&mut self, session: u64) -> Result<()> {
        if session != self.session {
            return Err("stale_session");
        }
        self.last_check = None;
        if let Some(owner) = &self.owner {
            owner.cancel();
        } else if matches!(self.phase, Phase::Blocked | Phase::Unverified) {
            if session == 0 {
                return Err("recovery_required");
            }
            self.owner = Some(Session::release(session)?);
        } else {
            self.phase = Phase::Offline;
            self.error = None;
            return Ok(());
        }
        self.phase = Phase::Stopping;
        self.error = None;
        Ok(())
    }
}

struct Coordinator {
    lock: Mutex<State>,
    events: Condvar,
    clients: AtomicUsize,
    watchers: AtomicUsize,
    closing: Arc<AtomicBool>,
}

struct Slot<'a>(&'a AtomicUsize);
impl<'a> Slot<'a> {
    fn claim(count: &'a AtomicUsize, max: usize) -> Result<Self> {
        count
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .map_err(|_| "busy")?;
        Ok(Self(count))
    }
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

impl Coordinator {
    fn observe_guard(self: &Arc<Self>, current: &mut State) {
        let session = current.session;
        let stamp = (current.epoch, current.guard_revision);
        let weak = Arc::downgrade(self);
        current.guard_pending = thread::Builder::new()
            .name("flow-guard-check".into())
            .spawn(move || {
                let (state, id, guard) = net::capability();
                let Some(server) = weak.upgrade() else { return };
                let Ok(mut s) = server.lock.lock() else {
                    return;
                };
                s.guard_pending = false;
                if server.closing.load(Ordering::Acquire)
                    || stamp != (s.epoch, s.guard_revision)
                    || s.owner.is_some()
                    || s.session != session
                    || s.mode != Mode::Tunnel
                    || !matches!(s.phase, Phase::Blocked | Phase::Unverified)
                {
                    return;
                }
                let before = (
                    s.phase,
                    s.error,
                    s.session,
                    s.system_available,
                    s.system_conflict,
                );
                s.held_guard = guard;
                if s.restricted {
                    s.refresh_recovery(state.as_deref(), id);
                } else if state.as_deref() == Some("held") && id == Some(session) {
                    (s.phase, s.error) = (Phase::Blocked, Some(s.held_reason(session)));
                } else {
                    (s.phase, s.error) = (Phase::Unverified, Some("recovery_required"));
                }
                if before
                    != (
                        s.phase,
                        s.error,
                        s.session,
                        s.system_available,
                        s.system_conflict,
                    )
                {
                    s.guard_revision = s.guard_revision.wrapping_add(1);
                    s.changed();
                    server.events.notify_all();
                }
            })
            .is_ok();
    }

    fn dispatch(&self, req: Request<Op>, peer_pid: u32) -> Result<Value> {
        let mut s = self.lock.lock().map_err(|_| "coordinator_unavailable")?;
        if self.closing.load(Ordering::Acquire) {
            return Err("shutting_down");
        }
        if req.major != MAJOR && !matches!(&req.body, Op::Hello | Op::Status | Op::Doctor) {
            return Err("incompatible_service");
        }
        let write = req.body.mutation();
        if s.restricted
            && !matches!(
                &req.body,
                Op::Hello
                    | Op::Status
                    | Op::Doctor
                    | Op::SubscribeStatus { .. }
                    | Op::Disconnect { .. }
            )
        {
            return Err("settings_unavailable");
        }
        if write {
            if req.id == 0 || s.recent.contains(&req.id) {
                return Err("duplicate_request");
            }
            if s.recent.len() >= 1024 {
                s.recent.pop_front();
            }
            s.recent.push_back(req.id);
            s.epoch = s.epoch.wrapping_add(1);
        }
        let mut extra = None;
        match req.body {
            Op::Hello | Op::Status => {}
            Op::Doctor => {
                if s.owner.is_none() {
                    let stamp = (s.epoch, s.guard_revision);
                    drop(s);
                    let (helper, held, guard) = net::capability();
                    s = self.lock.lock().map_err(|_| "coordinator_unavailable")?;
                    if stamp == (s.epoch, s.guard_revision) && s.owner.is_none() {
                        s.held_guard = guard;
                        s.guard_revision = s.guard_revision.wrapping_add(1);
                        if s.restricted {
                            s.refresh_recovery(helper.as_deref(), held);
                        } else {
                            s.system_available = helper.as_deref() == Some("idle");
                            s.system_conflict = helper.as_deref() == Some("conflict");
                            if s.system_available
                                && s.phase == Phase::Offline
                                && s.error == Some("network_in_use")
                            {
                                s.error = None;
                            }
                            if let Some(id) = held {
                                (s.phase, s.error) = if helper.as_deref() == Some("held") {
                                    (Phase::Blocked, Some(s.held_reason(id)))
                                } else {
                                    (Phase::Unverified, Some("recovery_required"))
                                };
                                s.session = id;
                                s.mode = Mode::Tunnel;
                            } else if s.mode == Mode::Tunnel && s.phase == Phase::Blocked {
                                s.phase = Phase::Unverified;
                                s.error = Some("recovery_required");
                            }
                        }
                        s.changed();
                        self.events.notify_all();
                    }
                }
            }
            Op::SubscribeStatus {
                after,
                known_layout,
                indicator,
            } => {
                let _slot = Slot::claim(&self.watchers, 6)?;
                let timeout = if matches!(s.phase, Phase::Offline | Phase::Failed) {
                    20
                } else {
                    1
                };
                s = self
                    .events
                    .wait_timeout_while(s, Duration::from_secs(timeout), |state| {
                        state.sequence == after && !self.closing.load(Ordering::Acquire)
                    })
                    .map_err(|_| "coordinator_unavailable")?
                    .0;
                if self.closing.load(Ordering::Acquire) {
                    return Err("shutting_down");
                }
                if indicator {
                    let (phase, _, _) = s.observed_phase(s.generation());
                    return Ok(json!({"phase":phase,"sequence":s.sequence}));
                }
                return Ok(s.status(known_layout));
            }
            op @ (Op::Import { .. } | Op::Subscribe { .. } | Op::Unlock) => {
                s.editable()?;
                let epoch = s.epoch;
                let saved = s.settings.wallet_ref.clone();
                let old = s.settings.selected;
                let catalog = if matches!(&op, Op::Unlock) {
                    s.settings.catalog
                } else {
                    None
                };
                let catalog = match catalog {
                    Some(epoch) => epoch,
                    None => protocol::nonce().map_err(|_| "random_unavailable")?,
                };
                drop(s);
                // A locked wallet or a slow subscription must not monopolize
                // the control queue. A later mutation invalidates this result.
                let (profiles, reference, index, staged) = match op {
                    Op::Unlock => (
                        store::unlock(saved.as_deref().ok_or("nothing_saved")?)?,
                        saved.clone(),
                        old,
                        false,
                    ),
                    op => {
                        let (data, remember) = match op {
                            Op::Import { text, remember } => (Zeroizing::new(text), remember),
                            Op::Subscribe { text, remember } => {
                                (store::subscribe(&Zeroizing::new(text))?, remember)
                            }
                            _ => unreachable!(),
                        };
                        let profiles = store::parse(&data)?;
                        let reference = if remember {
                            Some(store::remember(&data)?)
                        } else {
                            None
                        };
                        (profiles, reference, 0, remember)
                    }
                };
                s = self.lock.lock().map_err(|_| "coordinator_unavailable")?;
                let index = if index < profiles.len() { index } else { 0 };
                let commit = (|| {
                    if self.closing.load(Ordering::Acquire) || s.epoch != epoch {
                        return Err("operation_superseded");
                    }
                    s.editable()?;
                    let mut next = s.settings.clone();
                    if reference.is_some() {
                        next.wallet_ref = reference.clone();
                        next.catalog = Some(catalog);
                        next.selected = index;
                    }
                    s.update_settings(next)
                })();
                if let Err(e) = commit {
                    let discard = staged && s.settings.wallet_ref != reference;
                    drop(s);
                    if discard {
                        if let Some(id) = reference {
                            store::forget(&id)?;
                        }
                    }
                    return Err(e);
                }
                s.remembered = reference.is_some();
                s.temporary_policy = None;
                s.profiles = profiles;
                s.catalog = catalog;
                s.selected = index;
                s.phase = Phase::Offline;
                s.error = None;
                if staged {
                    if let Some(old) = saved.filter(|id| Some(id) != reference.as_ref()) {
                        s.changed();
                        self.events.notify_all();
                        let mut result = s.snapshot();
                        drop(s);
                        if store::forget(&old).is_err() {
                            result["error"] = json!("wallet_cleanup_failed");
                        }
                        return Ok(result);
                    }
                }
            }
            Op::Select {
                index,
                expected_revision,
            } => {
                s.editable()?;
                if s.settings.revision != expected_revision {
                    return Err("stale_revision");
                }
                if index >= s.profiles.len() {
                    return Err("invalid_index");
                }
                let mut next = s.settings.clone();
                if s.remembered {
                    next.selected = index;
                }
                s.update_settings(next)?;
                s.selected = index;
            }
            Op::Connect {
                mode,
                port,
                expected_revision,
                managed,
            } => s.start(mode, port, expected_revision, managed)?,
            Op::Disconnect { session } => s.stop(session)?,
            Op::Cancel { session } => {
                if s.phase != Phase::Starting {
                    return Err("no_pending_start");
                }
                s.stop(session)?;
            }
            Op::EnterGroup {
                session,
                generation,
                name,
            } => {
                let ready = s.phase == Phase::Proxy
                    || (s.managed
                        && s.mode == Mode::Tunnel
                        && matches!(s.phase, Phase::Tunnel | Phase::Unverified));
                if !ready || s.session != session || generation == 0 || s.generation() != generation
                {
                    return Err("stale_session");
                }
                s.groups.register(peer_pid, name)?;
            }
            Op::Plan { policy, query } => {
                let policy = policy.as_ref().unwrap_or_else(|| s.policy());
                catalog::bindings(s.catalog, &s.profiles, s.selected, policy)?;
                let (decision, examples) = preview(policy, &query)?;
                let mut snapshot = s.snapshot();
                let separate = query.domain.is_some() && query.ip.is_some();
                // Preserve the full logical decision for portable clients.
                // Only one address form is ever sent in a proxy request.
                let action = |d: &Value| d["action"].as_str().unwrap_or("block").to_owned();
                let actions = if separate {
                    json!({"domain_only":action(&examples["domain_only"]),
                           "ip_only":action(&examples["ip_only"])})
                } else {
                    json!({"request":action(&decision)})
                };
                let tunnel_error = match s.profiles.get(s.selected) {
                    Some(p) => net::check_plan(p, policy).err(),
                    None => net::check_policy(policy).err().or(Some("profile_required")),
                };
                let managed_error = match s.profiles.get(s.selected) {
                    Some(p) => net::check_managed(p, policy).err(),
                    None => net::check_managed_policy(policy)
                        .err()
                        .or(Some("profile_required")),
                };
                snapshot["preview"] = json!({"separate_addresses":separate,
                    "proxy_actions":actions,"tunnel_error":tunnel_error, "managed_error":managed_error});
                snapshot["decision"] = decision;
                snapshot["examples"] = examples;
                return Ok(snapshot);
            }
            Op::Apply {
                expected_revision,
                policy,
            } => {
                s.editable()?;
                if s.settings.revision != expected_revision {
                    return Err("stale_revision");
                }
                // A restart forgets temporary catalogs but retains the last
                // revision. Unlock/import advances it before accepting edits.
                if s.profiles.is_empty() && s.settings.wallet_ref.is_some() {
                    return Err("wallet_locked");
                }
                policy.validate().map_err(|_| "invalid_policy")?;
                catalog::bindings(s.catalog, &s.profiles, s.selected, &policy)?;
                let apps: std::collections::BTreeSet<_> = policy
                    .rules
                    .iter()
                    .filter_map(|r| r.app.as_deref())
                    .collect();
                if !apps.is_empty() {
                    // Executables may be on a sleeping or remote mount. Do
                    // not hold the command lock while resolving them.
                    let old: std::collections::BTreeSet<_> = s
                        .policy()
                        .rules
                        .iter()
                        .filter_map(|r| r.app.clone())
                        .collect();
                    let epoch = s.epoch;
                    drop(s);
                    for app in apps {
                        check_app_path(app, old.contains(app))?;
                    }
                    s = self.lock.lock().map_err(|_| "coordinator_unavailable")?;
                    if self.closing.load(Ordering::Acquire)
                        || s.epoch != epoch
                        || s.settings.revision != expected_revision
                    {
                        return Err("stale_revision");
                    }
                    s.editable()?;
                }
                let mut next = s.settings.clone();
                if s.uses_temporary_policy() {
                    // Still commit a new revision, without giving transient
                    // server IDs a place in the saved catalog's policy.
                    s.update_settings(next)?;
                    s.temporary_policy = Some(policy);
                } else {
                    next.policy = policy;
                    s.update_settings(next)?;
                }
            }
            Op::History {
                seconds,
                end,
                interface,
                payload,
                app,
            } => {
                if (payload && interface.is_some())
                    || (!payload && app.is_some())
                    || app.as_ref().is_some_and(|p| {
                        p.is_empty() || flow_history::check_history_app(p).is_err()
                    })
                    || interface.as_ref().is_some_and(|i| {
                        i.is_empty() || i.len() > 64 || i.chars().any(char::is_control)
                    })
                {
                    return Err("invalid_period");
                }
                HistoryRange::new(seconds, end).map_err(|_| "invalid_period")?;
                let root = s.root.clone();
                let capture = payload
                    && s.settings.monitor
                    && s.settings.archive_apps
                    && s.owner.is_some()
                    && s.mode == Mode::Proxy;
                let counts = s.counts.clone();
                let archive = s.archive.as_mut().ok_or("history_unavailable")?;
                if capture {
                    archive.capture(false, Some(&counts));
                }
                let flush = archive.barrier()?;
                drop(s);
                let complete = flush
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| "history_unavailable")?;
                let path = store::database(&root, "history.sqlite")?;
                let reader = History::reader(&path).map_err(|_| "history_unavailable")?;
                let name = if payload {
                    app.as_deref()
                } else {
                    interface.as_deref()
                };
                // A flush can span a minute boundary. Re-evaluate retention
                // and use the exact same bounds for the query and metadata.
                let range = HistoryRange::new(seconds, end).map_err(|_| "invalid_period")?;
                let (rows, previous) = reader
                    .compare_range(&range, payload, name)
                    .map_err(|_| "history_unavailable")?;
                let mut state = self.lock.lock().map_err(|_| "coordinator_unavailable")?;
                if state.apply_measurements() {
                    self.events.notify_all();
                }
                let mut snapshot = state.snapshot();
                drop(state);
                if !complete {
                    snapshot["archive_gap"] = true.into();
                }
                snapshot["history"] = json!(rows);
                snapshot["previous_history"] = json!(previous);
                snapshot["history_start"] = range.start().into();
                snapshot["history_end"] = range.end().into();
                snapshot["history_bucket"] = range.bucket().into();
                snapshot["history_comparable"] = range.comparable().into();
                snapshot["history_layer"] = if payload { "payload" } else { "interface" }.into();
                return Ok(snapshot);
            }
            Op::ArchiveApps {
                enabled,
                expected_revision,
            } => {
                if expected_revision != s.settings.revision {
                    return Err("stale_revision");
                }
                if enabled && s.archive.is_none() {
                    return Err("history_unavailable");
                }
                let mut next = s.settings.clone();
                if next.archive_apps != enabled {
                    next.archive_apps = enabled;
                    s.update_settings(next)?;
                }
            }
            Op::Limit {
                rate,
                upload_rate,
                quota,
                period,
                expires,
                expected_limit,
            } => {
                s.editable()?;
                let budget = s.budget.as_ref().ok_or("budget_unavailable")?;
                expected_limit.check(budget.status().map_err(|_| "budget_unavailable")?)?;
                budget
                    .configure_limit(
                        None,
                        Limit {
                            rate,
                            upload_rate,
                            quota,
                            period,
                            expires,
                            used: 0,
                        },
                    )
                    .map_err(|_| "limit_not_saved")?;
            }
            Op::AppLimit {
                app,
                rate,
                upload_rate,
                quota,
                period,
                expires,
                expected_limit,
            } => {
                s.editable()?;
                if rate != 0 || upload_rate != 0 || quota != 0 {
                    let known = s
                        .budget
                        .as_ref()
                        .ok_or("budget_unavailable")?
                        .app_limits()
                        .map_err(|_| "budget_unavailable")?
                        .contains_key(&app);
                    let epoch = s.epoch;
                    drop(s);
                    check_app_path(&app, known)?;
                    s = self.lock.lock().map_err(|_| "coordinator_unavailable")?;
                    if self.closing.load(Ordering::Acquire) || s.epoch != epoch {
                        return Err("stale_limit");
                    }
                    s.editable()?;
                }
                let budget = s.budget.as_ref().ok_or("budget_unavailable")?;
                expected_limit.check(
                    budget
                        .app_limits()
                        .map_err(|_| "budget_unavailable")?
                        .get(&app)
                        .copied()
                        .unwrap_or_default(),
                )?;
                budget
                    .configure_limit(
                        Some(&app),
                        Limit {
                            rate,
                            upload_rate,
                            quota,
                            period,
                            expires,
                            used: 0,
                        },
                    )
                    .map_err(|_| "limit_not_saved")?;
            }
            Op::GroupLimit {
                group,
                rate,
                upload_rate,
                quota,
                period,
                expires,
                expected_limit,
            } => {
                s.editable()?;
                if !flow_policy::valid_launch_group(&group) {
                    return Err("invalid_launch_group");
                }
                let budget = s.budget.as_ref().ok_or("budget_unavailable")?;
                expected_limit.check(
                    budget
                        .group_limits()
                        .map_err(|_| "budget_unavailable")?
                        .get(&group)
                        .copied()
                        .unwrap_or_default(),
                )?;
                budget
                    .configure_group(
                        &group,
                        Limit {
                            rate,
                            upload_rate,
                            quota,
                            period,
                            expires,
                            used: 0,
                        },
                    )
                    .map_err(|_| "limit_not_saved")?;
            }
            Op::Monitor { enabled } => {
                let mut next = s.settings.clone();
                next.monitor = enabled;
                s.update_settings(next)?;
            }
            Op::Diagnose { host } => {
                if !(s.phase == Phase::Proxy
                    || s.phase == Phase::Tunnel
                    || (s.phase == Phase::Unverified && s.error == Some("verify_exit")))
                {
                    return Err("connection_required");
                }
                let witness = s
                    .owner
                    .as_ref()
                    .ok_or("connection_required")?
                    .witness
                    .clone();
                let (mode, port, id, epoch, generation) =
                    (s.mode, s.port, s.session, s.epoch, witness.generation());
                if generation == 0 {
                    return Err("stale_session");
                }
                s.check_number = s.check_number.wrapping_add(1);
                let ticket = s.check_number;
                drop(s);
                let mut result = engine::diagnostic(&host, mode, port)?;
                let observed = Instant::now();
                if !witness.confirm(generation) {
                    return Err("stale_session");
                }
                s = self.lock.lock().map_err(|_| "coordinator_unavailable")?;
                if s.session != id
                    || ticket != s.check_number
                    || epoch != s.epoch
                    || generation != s.generation()
                    || s.owner.is_none()
                    || !matches!(s.phase, Phase::Proxy | Phase::Tunnel | Phase::Unverified)
                {
                    return Err("stale_session");
                }
                if mode == Mode::Tunnel {
                    if result["http"].is_number() {
                        s.phase = Phase::Tunnel;
                        s.error = None;
                    } else {
                        s.phase = Phase::Unverified;
                        s.error = Some("verify_exit");
                    }
                }
                result["session"] = id.into();
                result["generation"] = generation.into();
                result["valid_for_seconds"] = CHECK_TTL.as_secs().into();
                result["applied_revision"] = json!(s.session_revision);
                result["observed_at"] = json!(std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|v| v.as_secs()));
                s.last_check = Some(Observation {
                    result: result.clone(),
                    at: observed,
                });
                s.changed();
                self.events.notify_all();
                extra = Some(("diagnostic", result));
            }
        }
        if write {
            s.changed();
            self.events.notify_all();
        }
        let mut snapshot = s.snapshot();
        if let Some((key, value)) = extra {
            snapshot[key] = value;
        }
        Ok(snapshot)
    }

    fn accept(self: &Arc<Self>, stream: UnixStream) {
        let Ok(peer_pid) = protocol::peer_pid(&stream) else {
            return;
        };
        if self
            .clients
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 16).then_some(n + 1)
            })
            .is_err()
        {
            return;
        }
        let server = self.clone();
        let started = thread::Builder::new()
            .name("flow-control".into())
            .spawn(move || {
                let _slot = Slot(&server.clients);
                if let Ok(req) = protocol::receive::<Request<Op>>(&stream, Duration::from_secs(3)) {
                    let id = req.id;
                    let result = server.dispatch(req, peer_pid);
                    if matches!(result, Err("settings_sync_failed")) {
                        server.events.notify_all();
                    }
                    let _ = protocol::send_reply(
                        &stream,
                        &Reply {
                            major: MAJOR,
                            id,
                            result: result.map_err(String::from),
                        },
                    );
                }
            });
        if started.is_err() {
            self.clients.fetch_sub(1, Ordering::Release);
        }
    }
}

/// These are offline comparisons; none of the names are resolved or sent to
/// the engine. A real SOCKS request supplies just one address representation.
fn preview(policy: &Policy, query: &Query) -> Result<(Value, Value)> {
    let compiled = policy.compile().map_err(|_| "invalid_policy_or_query")?;
    let evaluate = |q: &Query| {
        compiled
            .evaluate(q)
            .map(|d| json!(d))
            .map_err(|_| "invalid_policy_or_query")
    };
    let decision = evaluate(query)?;
    let mut examples = json!({});
    if query.domain.is_some() && query.ip.is_some() {
        examples["domain_only"] = evaluate(&Query {
            ip: None,
            ..query.clone()
        })?;
        examples["ip_only"] = evaluate(&Query {
            domain: None,
            ..query.clone()
        })?;
    }
    if let Some(host) = &query.domain {
        let subdomain = format!("sub.{host}");
        if let Ok(value) = evaluate(&Query {
            domain: Some(subdomain.clone()),
            ..query.clone()
        }) {
            examples["subdomain"] = value;
            examples["subdomain_name"] = subdomain.into();
        }
    }
    if let Some(path) = query.app.as_deref() {
        let known = policy
            .rules
            .iter()
            .filter_map(|r| r.app.as_deref())
            .collect::<std::collections::BTreeSet<_>>();
        let other = (0..=known.len() + 1)
            .map(|i| format!("/flow-local-example-{i}"))
            .find(|app| app != path && !known.contains(app.as_str()))
            .ok_or("invalid_policy_or_query")?;
        examples["other_app"] = evaluate(&Query {
            app: Some(other),
            ..query.clone()
        })?;
    }
    Ok((decision, examples))
}

fn managed_available() -> bool {
    [
        "/proc/self/fd",
        "/proc/self/ns/net",
        "/proc/self/net/tcp",
        "/proc/self/net/tcp6",
        "/proc/self/net/udp",
        "/proc/self/net/udp6",
    ]
    .iter()
    .all(|p| std::path::Path::new(p).exists())
}

fn check_app_path(path: &str, known: bool) -> Result<()> {
    match protocol::executable(path) {
        Ok(actual) if actual == path => Ok(()),
        Err(e) if known && e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err("invalid_app_path"),
    }
}

pub fn serve() -> Result<()> {
    let _deployment = crate::deployment::acquire()?;
    let runtime = Runtime::bind()?;
    let closing = Arc::new(AtomicBool::new(false));
    for sig in [libc::SIGINT, libc::SIGTERM] {
        signal_hook::flag::register(sig, closing.clone()).map_err(|_| "signal_unavailable")?;
    }
    let server = Arc::new(Coordinator {
        lock: Mutex::new(State::open()?),
        events: Condvar::new(),
        clients: AtomicUsize::new(0),
        watchers: AtomicUsize::new(0),
        closing: closing.clone(),
    });
    let mut next_guard = Instant::now();
    while !closing.load(Ordering::Acquire) {
        let (timeout, guard) = {
            let mut s = server.lock.lock().map_err(|_| "coordinator_unavailable")?;
            let seq = s.sequence;
            s.tick();
            if s.owner.is_none()
                && !s.guard_pending
                && s.mode == Mode::Tunnel
                && matches!(s.phase, Phase::Unverified | Phase::Blocked)
                && Instant::now() >= next_guard
            {
                next_guard =
                    Instant::now() + Duration::from_secs(if s.session == 0 { 8 } else { 3 });
                server.observe_guard(&mut s);
            }
            if seq != s.sequence {
                server.events.notify_all();
            }
            let timeout = if matches!(s.phase, Phase::Starting | Phase::Stopping)
                || s.archive.as_ref().is_some_and(Archive::pending)
            {
                40
            } else if s.owner.is_some() {
                200
            } else if s.settings.monitor {
                1000i32
                    .saturating_sub(s.tick.elapsed().as_millis() as i32)
                    .max(10)
            } else {
                1000
            };
            (timeout, s.guard().filter(net::Guard::quiet))
        };
        // Wake status subscribers on helper EOF even if nobody is issuing
        // status requests. Keep both owners alive until poll returns.
        let mut fds = [
            libc::pollfd {
                fd: runtime.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: guard.as_ref().map_or(-1, net::Guard::descriptor),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two initialized pollfds, negative fd ignored by Linux.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err("socket_unavailable");
        }
        if ready > 0 && fds[0].revents & libc::POLLIN != 0 {
            if let Ok((stream, _)) = runtime.listener.accept() {
                server.accept(stream);
            }
        }
    }
    server.events.notify_all();
    let mut state = server.lock.lock().map_err(|_| "coordinator_unavailable")?;
    let owner = state.owner.take();
    let flush_apps = owner.is_some()
        && state.mode == Mode::Proxy
        && state.settings.archive_apps
        && state.settings.monitor;
    let counts = state.counts.clone();
    let mut archive = state.archive.take();
    drop(state);
    let deadline = Instant::now() + Duration::from_secs(3);
    if let Some(session) = &owner {
        session.begin_exit();
    }
    let result = archive.as_mut().map_or(Ok(()), |history| {
        history.finish_session(flush_apps.then_some(&counts), deadline, || {
            owner.as_ref().is_none_or(Session::worker_done)
        })
    });
    // Keep ownership through cleanup even when the last sample timed out.
    drop(owner);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_sync_failure_pauses_collection_before_recovery() {
        let root = std::env::temp_dir().join(format!("flow-pref-{}", protocol::nonce().unwrap()));
        protocol::private_dir(&root).unwrap();
        let mut state = State::from_inputs(
            (Some("idle".into()), None, None),
            Ok((root.clone(), store::Settings::default())),
        )
        .unwrap();
        let mut next = state.settings.clone();
        next.revision += 1;
        next.archive_apps = true;
        state.apply_settings(next.clone(), Ok(())).unwrap();
        assert!(state.counts.enabled());
        let sequence = state.sequence;
        next.revision += 1;
        next.monitor = false;
        let refusal = Err("settings_write_failed");
        assert_eq!(state.apply_settings(next.clone(), refusal), refusal);
        assert!(state.counts.enabled() && state.settings.monitor);
        assert!(!state.restricted);
        assert_eq!(state.sequence, sequence);

        let failed = Err("settings_sync_failed");
        assert_eq!(state.apply_settings(next.clone(), failed), failed);
        assert!(state.restricted);
        assert_ne!(state.sequence, sequence);
        assert_eq!(state.settings.revision, next.revision);
        assert!(!state.counts.enabled());
        assert!(!state.settings.archive_apps && !state.settings.monitor);
        assert_eq!(state.update_settings(next), Err("settings_unavailable"));
        state.archive.take().unwrap().close_for_test();
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preview_distinguishes_hypothetical_and_visible_metadata() {
        let policy =
            serde_json::from_value(json!({"rules":[{"action":"direct","domain":"example.test",
            "exact":true,"app":"/bin/test","cidr":"192.0.2.0/24"}]}))
            .unwrap();
        let query = serde_json::from_value(
            json!({"domain":"example.test","ip":"192.0.2.42","app":"/bin/test"}),
        )
        .unwrap();
        let (decision, examples) = preview(&policy, &query).unwrap();
        assert_eq!(decision["action"], "direct");
        assert_eq!(examples["ip_only"]["kind"], "uncertain");
        assert_eq!(examples["domain_only"]["kind"], "uncertain");
        assert_eq!(examples["other_app"]["action"], "proxy");
        assert_eq!(examples["subdomain"]["action"], "proxy");
    }
    #[test]
    fn observations_expire_even_if_the_network_does_not_change() {
        let mut check = Observation {
            result: json!({"generation":42,"http":503}),
            at: Instant::now(),
        };
        assert_eq!(check.for_generation(42).unwrap()["http"], 503);
        assert!(check.for_generation(43).is_none());
        assert!(check.for_generation(0).is_none());
        check.at -= CHECK_TTL;
        assert!(check.for_generation(42).is_none());
    }
    #[test]
    fn no_raw_core_arguments_or_custom_helper() {
        for val in [
            json!({"op":"connect","mode":"proxy","port":1080,"executable":"/tmp/engine"}),
            json!({"op":"connect","mode":"tun","port":1080}),
            json!({"op":"apply","policy":{"rules":[]}}),
            json!({"op":"disconnect"}),
        ] {
            assert!(serde_json::from_value::<Op>(val).is_err());
        }
    }
}

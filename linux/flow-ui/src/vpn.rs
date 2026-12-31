use super::*;
use std::path::PathBuf;

// Both entry points use the same explicit choice, even across IPC outages.
pub struct Selection {
    tunnel: gtk::CheckButton,
    managed: gtk::CheckButton,
    port: gtk::SpinButton,
    initialized: Cell<bool>,
}
impl Selection {
    pub fn new() -> Self {
        let port = gtk::SpinButton::with_range(1024., 65535., 1.);
        port.set_value(1080.);
        Self {
            tunnel: gtk::CheckButton::with_label(t("Системный туннель", "System tunnel")),
            managed: gtk::CheckButton::with_label(t(
                "Контроль интернет-трафика",
                "Internet traffic control",
            )),
            port,
            initialized: Cell::new(false),
        }
    }
    pub fn initialize(&self, s: &Value) {
        if self.initialized.replace(true) {
            return;
        }
        // A running session is evidence for the status card, never consent
        // to start another managed tunnel.
        self.tunnel.set_active(s["mode"] == "tunnel");
        if let Some(p) = s["port"].as_u64() {
            self.port.set_value(p as f64);
        }
    }

    fn mode(&self) -> Mode {
        if !self.tunnel.is_active() {
            Mode::Proxy
        } else if self.managed.is_active() {
            Mode::Managed
        } else {
            Mode::Tunnel
        }
    }

    pub(super) fn request(&self, s: &Value, fresh: bool) -> Result<Value, String> {
        connect_request(s, self.mode(), self.port.value_as_int(), fresh)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Mode {
    Proxy,
    Tunnel,
    Managed,
}

pub(super) fn managed_supported(s: &Value) -> bool {
    flow_protocol::supports_managed(s)
}

// Check each block independently: a preceding allow must not mask a rule
// that would conflict with the tunnel's mandatory resolver.
pub(super) fn managed_policy_supported(policy: &Value) -> bool {
    policy["fallback"] == "proxy"
        && serde_json::from_value::<flow_policy::Policy>(policy.clone())
            .is_ok_and(|policy| policy.supports_managed_tunnel())
}

pub(super) fn unavailable(s: &Value, mode: Mode) -> Option<&str> {
    let c = &s["capabilities"];
    let key = match mode {
        Mode::Proxy => "proxy_error",
        Mode::Tunnel => "tunnel_error",
        Mode::Managed if !managed_supported(s) => return Some("managed_unavailable"),
        Mode::Managed => "managed_error",
    };
    if let Some(code) = c[key].as_str() {
        if mode == Mode::Managed && code == "tunnel_unsupported_rule" {
            return Some("managed_unsupported_rule");
        }
        return Some(code);
    }
    if c["budget"] != true {
        return Some("budget_unavailable");
    }
    if c["engine"] != true {
        return Some("engine_unavailable");
    }
    let policy = &s["policy"];
    let rules = list(&policy["rules"]);
    if mode == Mode::Proxy {
        for rule in rules {
            if let Some(code) =
                rules::group_error(text(&rule["launch_group"]), c["launch_groups"] == true)
            {
                return Some(code);
            }
        }
        return None;
    }
    if c["tunnel"] != true {
        return Some(if c["tunnel_conflict"] == true {
            "network_in_use"
        } else {
            "tunnel_unavailable"
        });
    }
    if mode == Mode::Managed {
        if !managed_policy_supported(policy) {
            return Some("managed_unsupported_rule");
        }
    } else if policy["fallback"] != "proxy"
        || rules.iter().any(|r| {
            r["action"] == "direct"
                || r["app"].is_string()
                || r["server"].is_string()
                || !text(&r["launch_group"]).is_empty()
        })
    {
        return Some("tunnel_unsupported_rule");
    }
    if mode == Mode::Tunnel && network::has_proxy_limits(s) {
        return Some("proxy_limit_not_supported_in_tunnel");
    }
    if let Some(p) = list(&s["profiles"]).get(num(&s["selected"]) as usize) {
        if !matches!(
            text(&p["kind"]),
            "vless" | "vmess" | "trojan" | "anytls" | "http" | "socks"
        ) {
            return Some("tunnel_unsupported_transport");
        }
    }
    None
}

pub(super) fn connect_request(
    s: &Value,
    mode: Mode,
    port: i32,
    fresh: bool,
) -> Result<Value, String> {
    if !editable(s) || list(&s["profiles"]).is_empty() {
        return Err("invalid_profile".into());
    }
    if !fresh {
        return Err(if mode == Mode::Managed {
            "managed_status_stale"
        } else {
            "service_unavailable"
        }
        .into());
    }
    if let Some(code) = unavailable(s, mode) {
        return Err(code.into());
    }
    let revision = s["revision"].as_u64().ok_or("incompatible_service")?;
    let mut request = json!({"op":"connect","mode":if mode == Mode::Proxy {"proxy"} else {"tunnel"},
        "port":port,"expected_revision":revision});
    if mode == Mode::Managed {
        request["managed"] = true.into();
    }
    Ok(request)
}

pub fn read_profile(path: PathBuf) -> Result<String, String> {
    let bytes = crate::read_local_file(&path, flow_protocol::MAX_IMPORT)?;
    let s = String::from_utf8(bytes).map_err(|_| "invalid_file")?;
    if s.trim().is_empty() {
        return Err("invalid_size".into());
    }
    Ok(s)
}

fn confirm(ui: &Rc<Ui>, heading: &str, body: &str, accept: &str, request: Value) {
    let dialog = adw::MessageDialog::new(Some(&ui.window), Some(heading), Some(body));
    dialog.add_response("cancel", t("Отмена", "Cancel"));
    dialog.add_response("accept", accept);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.set_response_appearance("accept", adw::ResponseAppearance::Destructive);
    let before = ui.snapshot.borrow().clone();
    let weak = Rc::downgrade(ui);
    dialog.connect_response(Some("accept"), move |_, _| {
        if let Some(ui) = weak.upgrade() {
            let now = ui.snapshot.borrow();
            let fresh = ui.clock.trust(&now, Stamp::now()).fresh;
            if request["op"] == "connect" && !fresh {
                drop(now);
                ui.refresh_live("clock");
                return;
            }
            if [
                "phase",
                "mode",
                "managed",
                "generation",
                "error",
                "session",
                "selected",
                "profiles",
                "revision",
                "capabilities",
            ]
            .iter()
            .all(|&key| now[key] == before[key])
                && (request["op"] != "connect"
                    || ui
                        .selection
                        .request(&now, fresh)
                        .is_ok_and(|current| current == request))
            {
                drop(now);
                ui.request(request.clone());
            } else {
                show(
                    &ui.notice,
                    t(
                        "Состояние изменилось. Повторите действие.",
                        "State changed. Try again.",
                    ),
                );
            }
        }
    });
    dialog.present();
}

const STATUS_TTL: Duration = Duration::from_secs(4);

#[derive(Clone, Copy)]
pub(super) struct Stamp {
    pub mono: std::time::Instant,
    pub wall: Duration,
}

impl Stamp {
    pub fn now() -> Self {
        Self {
            mono: std::time::Instant::now(),
            wall: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
        }
    }

    fn recent(self, now: Self) -> bool {
        // Instant alone can omit suspend time on Linux.
        now.mono
            .checked_duration_since(self.mono)
            .is_some_and(|age| age < STATUS_TTL)
            && now
                .wall
                .checked_sub(self.wall)
                .is_some_and(|age| age < STATUS_TTL)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CheckId {
    session: u64,
    generation: u64,
    revision: u64,
    observed: u64,
}

impl CheckId {
    fn read(s: &Value) -> Option<Self> {
        let d = &s["last_check"];
        let id = Self {
            session: d["session"].as_u64().filter(|v| *v > 0)?,
            generation: d["generation"].as_u64().filter(|v| *v > 0)?,
            revision: d["applied_revision"].as_u64()?,
            observed: d["observed_at"].as_u64().filter(|v| *v > 0)?,
        };
        (s["session"] == id.session
            && s["generation"] == id.generation
            && s["applied_revision"] == id.revision)
            .then_some(id)
    }

    fn remaining(self, s: &Value, wall: Duration) -> Option<Duration> {
        let ttl = s["last_check"]["valid_for_seconds"]
            .as_u64()
            .filter(|n| (1..=60).contains(n))?;
        let age = wall.checked_sub(Duration::from_secs(self.observed))?;
        Duration::from_secs(ttl)
            .checked_sub(age)
            .filter(|left| !left.is_zero())
    }
}

pub(super) fn check_current(s: &Value, now: u64) -> bool {
    CheckId::read(s)
        .and_then(|id| id.remaining(s, Duration::from_secs(now)))
        .is_some()
}

#[derive(Default)]
pub(super) struct StatusClock {
    received: Cell<Option<Stamp>>,
    last_wall: Cell<Option<Duration>>,
    // Repeated snapshots of the same check must never restart its lifetime.
    deadline: Cell<Option<(CheckId, std::time::Instant)>>,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Trust {
    pub fresh: bool,
    pub check: bool,
    pub confirmed: bool,
}

impl StatusClock {
    pub fn lost(&self) {
        self.received.set(None);
    }

    pub fn disconnected(&self) -> bool {
        self.received.get().is_none()
    }

    pub fn record(&self, s: &Value, received: Stamp) {
        self.received.set(Some(received));
        if let Some(id) = CheckId::read(s) {
            let mut end = received.mono + id.remaining(s, received.wall).unwrap_or_default();
            if let Some((old, deadline)) = self.deadline.get() {
                if old == id {
                    end = end.min(deadline);
                }
            }
            self.deadline.set(Some((id, end)));
        }
    }

    pub fn trust(&self, s: &Value, now: Stamp) -> Trust {
        if self
            .last_wall
            .replace(Some(now.wall))
            .is_some_and(|last| now.wall < last)
        {
            if let Some((id, _)) = self.deadline.get() {
                self.deadline.set(Some((id, now.mono)));
            }
            self.lost();
        }
        let fresh = self.received.get().is_some_and(|stamp| stamp.recent(now));
        let check = fresh
            && self.deadline.get().is_some_and(|(id, end)| {
                CheckId::read(s) == Some(id)
                    && now.mono < end
                    && id.remaining(s, now.wall).is_some()
            });
        let d = &s["last_check"];
        let confirmed = check
            && s["phase"] == "tunnel"
            && d["stage"] == "https"
            && d["http"].as_u64().is_some_and(|n| (100..=599).contains(&n));
        Trust {
            fresh,
            check,
            confirmed,
        }
    }
}

pub(super) fn stoppable(phase: &str) -> bool {
    matches!(
        phase,
        "starting" | "blocked" | "proxy" | "tunnel" | "unverified"
    )
}

pub(super) fn can_probe_tunnel(s: &Value) -> bool {
    num(&s["generation"]) != 0
        && (s["phase"] == "tunnel" || (s["phase"] == "unverified" && s["error"] == "verify_exit"))
}

pub(super) fn managed_scope(s: &Value, trust: Trust) -> &'static str {
    if !trust.fresh || s["managed"] != true || s["mode"] != "tunnel" {
        ""
    } else if s["phase"] == "tunnel" && trust.confirmed && can_probe_tunnel(s) {
        t("Flow блокирует трафик других пользователей, системных служб и непроверенных приложений. Служебный DNS не входит в квоту.",
          "Flow blocks traffic from other users, system services and unverified apps. Internal DNS does not count towards the quota.")
    } else {
        t(
            "Выбран туннель с контролем трафика. Защита не подтверждена.",
            "Tunnel with traffic control selected. Protection is unverified.",
        )
    }
}

pub(super) fn state(s: &Value, trust: Trust) -> (&'static str, &'static str) {
    if !trust.fresh {
        return (
            t("Состояние VPN неизвестно", "VPN status unknown"),
            t(
                "Нет свежих данных от flowd. Состояние соединения и защиты сети неизвестно.",
                "No recent status from flowd. Connection and network protection are unknown.",
            ),
        );
    }
    match text(&s["phase"]) {
        "offline" => (t("VPN выключен", "VPN off"), ""),
        "starting" if s["mode"] == "tunnel" => (
            t("Подключение…", "Connecting…"),
            t("Пока Flow запрашивает права и настраивает фильтр, трафик может идти напрямую.",
              "Traffic may go directly to the network while Flow requests permission and sets up the firewall.")),
        "starting" => (t("Подключение…", "Connecting…"), t("Ждём подтверждения от службы.", "Waiting for the service to confirm.")),
        "proxy" => (t("Прокси включён", "Proxy active"), t("Прокси используют только настроенные приложения.", "Only apps configured for this proxy use it.")),
        "tunnel" if !can_probe_tunnel(s) => (t("Защита не подтверждена", "Protection unverified"), t("Дождитесь проверки сети.", "Wait for the network check.")),
        "tunnel" if s["managed"] == true && trust.confirmed => (
            t("Туннель с контролем включён", "Traffic-controlled tunnel active"),
            t("Только проверенные приложения этого пользователя. Ответ HTTPS получен менее минуты назад. IP-адрес выхода не проверялся.",
              "Verified apps for this user only. An HTTPS response was received within the last minute. The exit IP was not checked.")),
        "tunnel" if trust.confirmed => (t("Системный туннель включён", "System tunnel active"), t("Весь компьютер. Ответ HTTPS получен менее минуты назад. IP-адрес выхода не проверялся.", "Whole system. An HTTPS response was received within the last minute. The exit IP was not checked.")),
        "tunnel" => (t("Туннель ожидает проверки", "Tunnel awaiting verification"), t("Нет действующего подтверждения HTTPS. Повторите проверку.", "No current HTTPS confirmation. Run the check again.")),
        "stopping" => (t("Отключение…", "Disconnecting…"), ""),
        "blocked" => (t("Сеть заблокирована", "Network blocked"), t("Снятие защиты вернёт прямой доступ к сети.", "Removing protection restores direct network access.")),
        "failed" => (t("Ошибка подключения", "Connection failed"), t("Проверьте профиль и повторите попытку.", "Check your profile and try again.")),
        "unverified" if can_probe_tunnel(s) => (
            t("Туннель ожидает проверки", "Tunnel awaiting verification"),
            t("Проверьте HTTPS до подтверждения туннеля. Проверка не определяет IP-адрес выхода.", "Run an HTTPS check to confirm tunnel connectivity. It does not identify the exit IP."),
        ),
        "unverified" => (t("Защита не подтверждена", "Protection unverified"), t("Проверьте состояние сети перед снятием защиты.", "Check network status before removing protection.")),
        _ => (t("Состояние VPN неизвестно", "VPN status unknown"), ""),
    }
}

pub fn controls(ui: &Rc<Ui>, page: &Column, compact: bool) {
    let status = card(page, "");
    let heading = label(&status, "");
    heading.add_css_class("title-2");
    let scope = label(&status, "");
    let current = label(&status, "");
    current.set_selectable(true);
    let error = label(&status, "");
    error.add_css_class("error");
    let mode = ui.selection.tunnel.clone();
    let managed = ui.selection.managed.clone();
    let port = ui.selection.port.clone();
    let verify = button(&status, t("Перейти к проверке HTTPS", "Open HTTPS check"));
    ui.click(&verify, |ui| ui.open("check"));
    let unlock = button(&status, t("Разблокировать профили", "Unlock profiles"));
    ui.click(&unlock, |ui| {
        let s = ui.snapshot.borrow();
        if s["temporary_policy"] == true {
            drop(s);
            confirm(ui,
                t("Вернуться к сохранённым профилям?", "Return to saved profiles?"),
                t("После разблокировки Flow заменит временный список и его правила сохранёнными.",
                  "After unlocking the keyring, Flow will replace the temporary profiles and rules with the saved ones."),
                t("Вернуться", "Return"),
                json!({"op":"unlock"}));
        } else if s["locked"] == true {
            drop(s);
            ui.request(json!({"op":"unlock"}));
        }
    });
    if !compact {
        status.append(&mode);
        let weak = Rc::downgrade(ui);
        mode.connect_toggled(move |button| {
            if let Some(ui) = weak.upgrade() {
                if !button.is_active() && ui.selection.managed.is_active() {
                    ui.selection.managed.set_active(false);
                    return;
                }
                ui.refresh("mode")
            }
        });
        status.append(&managed);
        let weak = Rc::downgrade(ui);
        managed.connect_toggled(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.refresh("mode");
            }
        });
        field(&status, t("Порт прокси", "Proxy port"), &port);
    } else {
        ui.click(
            &button(&status, t("Режим и сервер", "Mode and server")),
            |ui| ui.open("vpn"),
        );
    }
    let control_scope = label(&status, "");
    control_scope.add_css_class("warning");
    let reason = label(&status, "");
    let doctor = button(
        &status,
        t("Перепроверить возможности", "Recheck capabilities"),
    );
    ui.click(&doctor, |ui| ui.request(json!({"op":"doctor"})));
    let primary = button(&status, "");
    let port_input = port.clone();
    ui.click(&primary, move |ui| {
        let s = ui.snapshot.borrow().clone();
        let stop = json!({"op":"disconnect","session":s["session"]});
        match text(&s["phase"]) {
            "offline" | "failed" => {
                if list(&s["profiles"]).is_empty() {
                    ui.open("vpn");
                    return;
                }
                port_input.update();
                let fresh = ui.clock.trust(&s, Stamp::now()).fresh;
                let request = match ui.selection.request(&s, fresh) {
                    Ok(request) => request,
                    Err(_) if !fresh => {
                        ui.refresh_live("clock");
                        return;
                    }
                    Err(code) => {
                        show(&ui.notice, messages::error(&code));
                        return;
                    }
                };
                if request["managed"] == true {
                    confirm(
                        ui,
                        t("Включить туннель с контролем трафика?", "Enable the tunnel with traffic control?"),
                        t(
                            "Экспериментальный режим для тестового компьютера с одним пользователем и доступом к консоли. До установки фильтра трафик может идти напрямую.\n\nFlow изменит маршруты и DNS и заблокирует трафик других пользователей, системных служб и непроверенных приложений. Удалённый доступ может прерваться. При обрыве связи сеть может заблокироваться. После запуска проверьте HTTPS.\n\nЛимиты и группы общие с прокси. Служебный DNS туннеля не учитывается.",
                            "Experimental. Use only on a single-user test machine with console access. Traffic may go directly to the network until the firewall is in place.\n\nFlow will change routes and DNS and block traffic from other users, system services and unverified apps. You may lose remote access. A connection failure can block network access. Run an HTTPS check after startup.\n\nLimits and groups are shared with the proxy. The tunnel’s internal DNS is excluded.",
                        ),
                        t("Включить с контролем", "Enable traffic control"),
                        request,
                    );
                } else if request["mode"] == "tunnel" {
                    confirm(
                        ui,
                        t("Включить системный туннель?", "Enable the system tunnel?"),
                        t(
                            "До установки фильтра трафик может идти напрямую. Flow изменит маршруты и DNS для всего компьютера. При обрыве связи сеть может заблокироваться. После запуска проверьте HTTPS.",
                            "Traffic may go directly to the network until the firewall is in place. Flow will change system routes and DNS. A connection failure can block network access. Run an HTTPS check after startup.",
                        ),
                        t("Включить", "Enable"),
                        request,
                    );
                } else {
                    ui.request(request);
                }
            }
            "blocked" | "unverified" | "tunnel" => confirm(
                ui,
                t("Отключить туннель и снять защиту?", "Stop the tunnel and remove protection?"),
                t(
                    "Flow запросит восстановление маршрутов и DNS. Приложения смогут выходить в сеть напрямую. Сайты могут увидеть ваш IP-адрес.",
                    "Flow will request route and DNS restoration. Apps may connect directly and sites may see your IP address.",
                ),
                t("Снять защиту", "Remove protection"),
                stop,
            ),
            "starting" if s["mode"] != "proxy" => confirm(
                ui,
                t("Отменить запуск туннеля?", "Cancel tunnel startup?"),
                t("Системная защита будет снята. Приложения смогут подключаться напрямую.", "This removes system protection. Apps may connect directly."),
                t("Остановить", "Stop"),
                stop,
            ),
            "starting" | "proxy" => ui.request(stop),
            _ => {}
        }
    });
    let owner = Rc::downgrade(ui);
    ui.watch_live(move |s, _, busy, trust| {
        let Some(ui) = owner.upgrade() else { return };
        let phase = text(&s["phase"]);
        let (title, details) = state(s, trust);
        show(&heading, title);
        let caps = &s["capabilities"];
        let profiles = list(&s["profiles"]);
        let idle = editable(s);
        let choice = ui.selection.mode();
        let tunnel = choice != Mode::Proxy;
        let controlled = choice == Mode::Managed;
        let issue = if !idle || !trust.fresh {
            None
        } else {
            unavailable(s, choice)
        };
        mode.set_sensitive(idle && !busy && (tunnel || caps["tunnel"] == true));
        managed.set_visible(idle && tunnel);
        managed.set_sensitive(idle && !busy && tunnel && (controlled || (trust.fresh && managed_supported(s))));
        port.set_sensitive(idle && !busy && !tunnel);
        show(&control_scope, if !trust.fresh {
            ""
        } else if idle && controlled {
            t("Эксперимент. Только для тестового компьютера с одним пользователем и доступом к консоли. Flow заблокирует трафик других пользователей, системных служб и непроверенных приложений.",
              "Experimental. Single-user test machines with console access only. Flow will block traffic from other users, system services and unverified apps.")
        } else if idle && tunnel && !compact && !managed_supported(s) {
            messages::error("managed_unavailable")
        } else if !idle && s["managed"] == true {
            managed_scope(s, trust)
        } else if controlled && matches!(phase,"tunnel" | "unverified") && s["managed"] != true {
            messages::error("managed_unconfirmed")
        } else { "" });
        let mut reasons = Vec::new();
        if idle && trust.fresh {
            if let Some(problem) = issue {
                reasons.push(messages::error(problem));
            }
            if !compact && !tunnel && caps["tunnel"] != true {
                reasons.push(messages::error(if caps["tunnel_conflict"]==true{"network_in_use"}else{"tunnel_unavailable"}));
            }
            if caps["wallet"] != true && (s["locked"] == true || !compact) {
                reasons.push(messages::error("wallet_unavailable"));
            }
        } else if trust.fresh && caps["budget"] == false {
            reasons.push(messages::error("budget_unavailable"));
        }
        show(&reason, &reasons.join("\n"));
        doctor.set_visible(idle && (caps["tunnel"] != true || (tunnel && !managed_supported(s))));
        doctor.set_sensitive(!busy);
        show(
            &scope,
            if !idle || !trust.fresh {
                details
            } else if controlled {
                t(
                    "Туннель с контролем. Лимиты и группы запуска общие с локальным прокси. Действуют правила приложений и групп. Нельзя задавать прямые маршруты, выбирать сервер для правила или блокировать служебный DNS.",
                    "Tunnel with traffic control. Limits and launch groups are shared with the local proxy. App and group rules apply. Direct routes, per-rule servers and blocking internal DNS are unavailable.",
                )
            } else if tunnel {
                t(
                    "Весь компьютер. Нужен IPv4 или глобальный IPv6-адрес сервера и TCP-транспорт. Прямые маршруты, правила приложений и групп запуска, лимиты прокси недоступны.",
                    "Whole system. Requires an IPv4 or global IPv6 server address and TCP transport. No direct routes, app or launch group rules, or proxy limits.",
                )
            } else {
                if caps["udp"]==true {
                    t("Только настроенные приложения. HTTP CONNECT: TCP. Для UDP через SOCKS5 Flow должен определить через /proc, что TCP-соединение и UDP-сокет принадлежат одному процессу. Поддержка UDP у провайдера не проверена.", "Configured apps only. HTTP CONNECT: TCP. For SOCKS5 UDP, Flow must verify via /proc that the same process owns the TCP connection and UDP socket. Provider UDP support is unverified.")
                }else{
                    t("Только настроенные приложения. Для этого профиля SOCKS5 и HTTP CONNECT поддерживают TCP.", "Configured apps only. This profile supports TCP over SOCKS5 and HTTP CONNECT.")
                }
            },
        );
        verify.set_visible(trust.fresh && can_probe_tunnel(s) && !trust.confirmed);
        let temporary = s["temporary_policy"] == true;
        unlock.set_label(if temporary {t("Вернуться к сохранённым профилям…", "Return to saved profiles…")}
                         else {t("Разблокировать профили", "Unlock profiles")});
        unlock.set_visible(s["locked"] == true || temporary);
        unlock.set_sensitive(idle && !busy && caps["wallet"] == true);
        let mut name = profiles.get(num(&s["selected"]) as usize).map(|p| format!("{} · {}", text(&p["name"]), text(&p["kind"]))).unwrap_or_default();
        if trust.fresh && phase == "proxy" {
            name.push_str(&format!("\n127.0.0.1:{}", num(&s["port"])));
        }
        show(&current, &name);
        show(
            &error,
            match text(&s["error"]) {
                _ if !trust.fresh => "",
                "" | "verify_exit" => "",
                "tunnel_unsupported_rule" if s["managed"] == true => messages::error("managed_unsupported_rule"),
                e => messages::error(e),
            },
        );
        primary.set_label(match phase {
            "starting" => t("Отменить", "Cancel"),
            "blocked" if !trust.fresh => t("Отключить туннель…", "Stop tunnel…"),
            "blocked" => t("Восстановить сеть…", "Restore network…"),
            "tunnel" | "unverified" => t("Отключить туннель…", "Stop tunnel…"),
            "proxy" => t("Отключить прокси", "Stop proxy"),
            _ if profiles.is_empty() => t("Добавить профиль", "Add profile"),
            _ if controlled => t("Включить с контролем…", "Start with traffic control…"),
            _ if tunnel => t("Включить туннель…", "Start tunnel…"),
            _ => t("Включить прокси", "Start proxy"),
        });
        primary.set_visible((idle && (compact || !profiles.is_empty())) || stoppable(phase));
        // A slow diagnostic or history query must not prevent stopping a session.
        let can_stop = stoppable(phase) && !ui.smoke && !ui.disconnecting.get();
        let can_start = trust.fresh && issue.is_none() && s["revision"].is_u64();
        primary.set_sensitive(can_stop || (!busy && idle && (can_start || profiles.is_empty())));
        primary.remove_css_class("destructive-action");
        primary.remove_css_class("suggested-action");
        if phase == "blocked" {
            primary.add_css_class("destructive-action");
        } else if idle {
            primary.add_css_class("suggested-action");
        }
    });
    if compact {
        return;
    }
    let profiles = card(page, t("Профили", "Profiles"));
    let locked = label(
        &profiles,
        t(
            "Отключитесь, чтобы сменить профиль.",
            "Disconnect to change profiles.",
        ),
    );
    let names = gtk::StringList::new(&[]);
    let select = gtk::DropDown::new(Some(names.clone()), None::<gtk::Expression>);
    select.set_enable_search(true);
    field(&profiles, t("Сервер", "Server"), &select);
    let choose = button(&profiles, t("Выбрать сервер", "Select server"));
    let picker = select.clone();
    ui.click(&choose, move |ui| {
        if picker.selected() != gtk::INVALID_LIST_POSITION {
            let Some(revision) = ui.snapshot.borrow()["revision"].as_u64() else {
                return;
            };
            ui.request(
                json!({"op":"select","index":picker.selected(),"expected_revision":revision}),
            );
        }
    });
    let import = card(page, t("Импорт", "Import"));
    let secret = gtk::PasswordEntry::new();
    field(
        &import,
        t("Профиль или ссылка сервера", "Profile or server link"),
        &secret,
    );
    let remember =
        gtk::CheckButton::with_label(t("Сохранить в хранилище ключей", "Remember in keyring"));
    import.append(&remember);
    let replacement = t(
        "После замены списка заново выберите серверы в правилах. Если сохранить профили в хранилище ключей, они заменят прежние. После разблокировки Flow восстановит привязки к сохранённому списку.",
        "After replacing the list, choose the servers in your rules again. Saving profiles to the keyring replaces the previous list. Unlocking restores rule assignments for the saved list.",
    );
    label(&import, replacement);
    let from_text = button(&import, t("Импортировать", "Import"));
    let from_file = button(&import, t("Выбрать файл…", "Choose file…"));
    let subscription = card(page, t("Подписка HTTPS", "HTTPS subscription"));
    label(
        &subscription,
        t(
            "Flow отправит HTTPS-запрос поставщику без VPN Flow. Поставщик увидит ваш IP-адрес. Загруженные профили заменят текущий список.",
            "Flow contacts the provider over HTTPS outside Flow VPN. The provider will see your IP address. Downloaded profiles replace the current list.",
        ),
    );
    let url = gtk::PasswordEntry::new();
    field(
        &subscription,
        t("Ссылка подписки", "Subscription URL"),
        &url,
    );
    let keep = gtk::CheckButton::with_label(t(
        "Сохранить профили в хранилище ключей",
        "Store profiles in keyring",
    ));
    subscription.append(&keep);
    label(&subscription, replacement);
    let save_subscription = keep.clone();
    ui.click(
        &button(
            &subscription,
            t("Загрузить подписку", "Download subscription"),
        ),
        move |ui| {
            let input = url.text();
            let value = input.trim();
            if !value
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
            {
                show(&ui.notice, messages::error("invalid_subscription"));
                url.grab_focus();
                return;
            }
            let body =
                json!({"op":"subscribe","text":value,"remember":save_subscription.is_active()});
            url.set_text("");
            ui.request(body);
        },
    );
    let input = secret.clone();
    let save = remember.clone();
    ui.click(&from_text, move |ui| {
        if input.text().trim().is_empty() {
            input.grab_focus();
            return;
        }
        let body = json!({"op":"import","text":input.text().as_str(),"remember":save.is_active()});
        input.set_text("");
        ui.request(body);
    });
    let save = remember.clone();
    ui.click(&from_file, move |ui| {
        let chooser = gtk::FileChooserNative::new(
            Some(t("Выберите профиль", "Choose profile")),
            Some(&ui.window),
            gtk::FileChooserAction::Open,
            Some(t("Импортировать", "Import")),
            Some(t("Отмена", "Cancel")),
        );
        let ui = ui.clone();
        let remember = save.is_active();
        glib::MainContext::default().spawn_local(async move {
            if chooser.run_future().await == gtk::ResponseType::Accept {
                if let Some(path) = chooser.file().and_then(|f| f.path()) {
                    if editable(&ui.snapshot.borrow()) {
                        ui.send(json!({"op":"import","remember":remember}), Some(path));
                    }
                } else {
                    show(
                        &ui.notice,
                        t("Выберите локальный файл.", "Choose a local file."),
                    );
                }
            }
        });
    });
    let previous = RefCell::new(Value::Null);
    let selected = Cell::new(None);
    ui.watch(move |s, _, busy| {
        let available = editable(s) && !busy;
        locked.set_visible(!editable(s));
        import.set_sensitive(available);
        subscription.set_sensitive(available);
        let wallet = s["capabilities"]["wallet"] == true;
        remember.set_sensitive(wallet);
        keep.set_sensitive(wallet);
        if !wallet {
            remember.set_active(false);
            keep.set_active(false);
        }
        let items = list(&s["profiles"]);
        let changed = *previous.borrow() != s["profiles"];
        if changed {
            previous.replace(s["profiles"].clone());
            let strings: Vec<_> = items
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    format!(
                        "{}. {} · {}",
                        i + 1,
                        text(&p["name"]).chars().take(32).collect::<String>(),
                        text(&p["kind"])
                    )
                })
                .collect();
            names.splice(
                0,
                names.n_items(),
                &strings.iter().map(String::as_str).collect::<Vec<_>>(),
            );
        }
        let current = s["selected"].as_u64();
        if selected.replace(current) != current || changed {
            select.set_selected(num(&s["selected"]) as u32);
        }
        select.set_sensitive(available && !items.is_empty());
        choose.set_sensitive(available && !items.is_empty() && s["revision"].is_u64());
    });
}

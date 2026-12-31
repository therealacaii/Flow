use adw::prelude::*;
use gtk::{gio, glib, Box as Column, Button, Label, Orientation};
use gtk4 as gtk;
use libadwaita as adw;
use serde_json::{json, Value};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};

mod messages;
mod network;
mod rules;
#[cfg(test)]
mod tests;
mod vpn;

fn read_local_file(path: &std::path::Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
        .open(path)
        .map_err(|_| "open_failed")?;
    let info = file.metadata().map_err(|_| "read_failed")?;
    if !info.is_file() {
        return Err("invalid_file");
    }
    if info.len() == 0 || info.len() > limit as u64 {
        return Err("invalid_size");
    }
    let mut bytes = Vec::with_capacity(info.len() as usize);
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read_failed")?;
    if bytes.len() as u64 != info.len() {
        return Err("invalid_size");
    }
    Ok(bytes)
}

fn t<'a>(ru: &'a str, en: &'a str) -> &'a str {
    static RU: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *RU.get_or_init(|| {
        ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|key| std::env::var(key).ok())
            .find(|s| !s.is_empty())
            .is_some_and(|s| s.to_lowercase().starts_with("ru"))
    }) {
        ru
    } else {
        en
    }
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_default()
}
fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn editable(v: &Value) -> bool {
    matches!(text(&v["phase"]), "offline" | "failed")
}
fn code(s: &str) -> &str {
    if !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        s
    } else {
        "request_failed"
    }
}
fn column(spacing: i32) -> Column {
    Column::new(Orientation::Vertical, spacing)
}
fn row() -> Column {
    Column::new(Orientation::Horizontal, 8)
}
fn contains_focus(w: &impl IsA<gtk::Widget>) -> bool {
    let w = w.upcast_ref::<gtk::Widget>();
    w.root()
        .and_then(|root| gtk::prelude::RootExt::focus(&root))
        .is_some_and(|focus| focus == *w || focus.is_ancestor(w))
}
fn inset(w: &impl IsA<gtk::Widget>, n: i32) {
    w.set_margin_start(n);
    w.set_margin_end(n);
    w.set_margin_top(n);
    w.set_margin_bottom(n);
}
fn label(parent: &Column, s: &str) -> Label {
    let l = Label::new(Some(s));
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_xalign(0.);
    l.set_visible(!s.is_empty());
    parent.append(&l);
    l
}
fn show(l: &Label, s: &str) {
    if l.text().as_str() != s {
        l.set_text(s);
    }
    l.set_visible(!s.is_empty());
}
fn card(parent: &Column, title: &str) -> Column {
    let surface = column(0);
    surface.add_css_class("card");
    let inner = column(10);
    inset(&inner, 16);
    surface.append(&inner);
    parent.append(&surface);
    if !title.is_empty() {
        label(&inner, title).add_css_class("heading");
    }
    inner
}
fn field(parent: &Column, name: &str, w: &impl IsA<gtk::Widget>) {
    let group = column(4);
    label(&group, name).set_mnemonic_widget(Some(w));
    w.upcast_ref::<gtk::Widget>()
        .update_property(&[gtk::accessible::Property::Label(name)]);
    group.append(w);
    parent.append(&group);
}
fn entry(parent: &Column, name: &str) -> gtk::Entry {
    let e = gtk::Entry::new();
    field(parent, name, &e);
    e
}
fn choice(parent: &Column, name: &str, items: &[&str]) -> gtk::DropDown {
    let d = gtk::DropDown::from_strings(items);
    field(parent, name, &d);
    d
}
fn button(parent: &Column, name: &str) -> Button {
    let b = Button::with_label(name);
    parent.append(&b);
    b
}

type Render = Box<dyn Fn(&Value, &str, bool)>;
type LiveRender = Box<dyn Fn(&Value, &str, bool, vpn::Trust)>;
struct Ui {
    window: adw::ApplicationWindow,
    stack: gtk::Stack,
    workspace: RefCell<Option<(glib::GString, i32, i32)>>,
    return_focus: glib::WeakRef<gtk::Widget>,
    notice: Label,
    spinner: gtk::Spinner,
    snapshot: RefCell<Value>,
    app_draft: RefCell<Option<String>>,
    limit_target: RefCell<Option<String>>,
    payload_target: RefCell<Option<String>>,
    period: gtk::DropDown,
    check_target: RefCell<Option<String>>,
    rule_target: RefCell<Option<usize>>,
    selection: vpn::Selection,
    renders: RefCell<Vec<Render>>,
    live_renders: RefCell<Vec<LiveRender>>,
    clock: vpn::StatusClock,
    pending: Cell<bool>,
    disconnecting: Cell<bool>,
    polling: Cell<bool>,
    generation: Cell<u64>,
    smoke: bool,
}
impl Ui {
    fn watch(&self, render: impl Fn(&Value, &str, bool) + 'static) {
        self.renders.borrow_mut().push(Box::new(render));
    }
    fn watch_live(&self, render: impl Fn(&Value, &str, bool, vpn::Trust) + 'static) {
        self.live_renders.borrow_mut().push(Box::new(render));
    }
    // Clock ticks and polls overlapping a command only update connection
    // evidence. They must not reload forms or consume a pending operation.
    fn refresh_live(&self, op: &str) {
        let s = self.snapshot.borrow();
        let trust = self.clock.trust(&s, vpn::Stamp::now());
        for render in self.live_renders.borrow().iter() {
            render(&s, op, self.pending.get() || self.smoke, trust);
        }
    }
    fn refresh(&self, op: &str) {
        self.refresh_live(op);
        let s = self.snapshot.borrow();
        for render in self.renders.borrow().iter() {
            render(&s, op, self.pending.get() || self.smoke);
        }
    }
    fn click(self: &Rc<Self>, b: &Button, f: impl Fn(&Rc<Self>) + 'static) {
        let weak = Rc::downgrade(self);
        b.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                f(&ui)
            }
        });
    }
    fn request(self: &Rc<Self>, body: Value) {
        self.send(body, None);
    }
    fn follow(self: &Rc<Self>) {
        if self.smoke || !self.window.is_visible() || self.polling.get() {
            return;
        }
        let snapshot = self.snapshot.borrow();
        if let Some(after) = snapshot["sequence"].as_u64() {
            let mut query = json!({"op":"subscribe_status","after":after});
            if snapshot["capabilities"]["status_layout"] == true
                && snapshot["profiles"].is_array()
                && snapshot["policy"].is_object()
            {
                query["known_layout"] = snapshot["layout"].clone();
            }
            drop(snapshot);
            self.request(query);
        }
    }

    fn send(self: &Rc<Self>, body: Value, path: Option<std::path::PathBuf>) {
        let op = text(&body["op"]).to_owned();
        let poll = matches!(op.as_str(), "status" | "subscribe_status");
        let stopping = op == "disconnect";
        if self.smoke || (!poll && self.pending.get() && (!stopping || self.disconnecting.get())) {
            return;
        }
        if poll {
            if self.polling.replace(true) {
                return;
            }
        } else {
            self.generation.set(self.generation.get().wrapping_add(1));
            self.pending.set(true);
            self.disconnecting.set(stopping);
            // A command can disable the entire editor, including GtkText.
            if gtk::prelude::RootExt::focus(&self.window).is_some_and(|w| w.is::<gtk::Text>()) {
                gtk::prelude::RootExt::set_focus(&self.window, None::<&gtk::Widget>);
            }
            self.spinner.start();
            show(&self.notice, t("Выполняется…", "Working…"));
            self.refresh("pending");
        }
        let generation = self.generation.get();
        let during_command = poll && self.pending.get();
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let (reply, received) = gio::spawn_blocking(move || {
                let result = (move || {
                    let mut body = body;
                    if let Some(path) = path {
                        body["text"] = vpn::read_profile(path)?.into();
                    }
                    flow_protocol::call(body)
                })();
                // A paused GTK loop must not timestamp queued replies as new.
                (result, vpn::Stamp::now())
            })
            .await
            .unwrap_or_else(|_| (Err("worker_failed".into()), vpn::Stamp::now()));
            let Some(ui) = weak.upgrade() else { return };
            if poll {
                ui.polling.set(false);
            }
            if !ui.window.is_visible() {
                return;
            }
            if ui.generation.get() != generation || (during_command && !ui.pending.get()) {
                ui.follow();
                return;
            }
            if !poll {
                ui.pending.set(false);
                ui.disconnecting.set(false);
                ui.spinner.stop();
            }
            match reply {
                Ok(mut s) if s["phase"].is_string() => {
                    if s["layout_unchanged"] == true {
                        let mut prior = ui.snapshot.borrow_mut();
                        if !poll
                            || !prior["layout"].is_u64()
                            || prior["layout"] != s["layout"]
                            || s["revision"] != prior["revision"]
                            || !prior["profiles"].is_array()
                            || !prior["policy"].is_object()
                        {
                            drop(prior);
                            ui.request(json!({"op":"status"}));
                            return;
                        }
                        s["profiles"] = prior["profiles"].take();
                        s["policy"] = prior["policy"].take();
                    }
                    if !poll || (!during_command && ui.clock.disconnected()) {
                        show(
                            &ui.notice,
                            match op.as_str() {
                                "apply" if s["temporary_policy"] == true => t(
                                    "Правила применены к временному списку",
                                    "Rules applied to the temporary list",
                                ),
                                "apply" | "limit" | "app_limit" | "group_limit" | "monitor"
                                | "archive_apps" | "select" => {
                                    t("Изменения сохранены", "Changes saved")
                                }
                                "import" | "subscribe" => t("Импорт завершён", "Import complete"),
                                "unlock" => t("Профили разблокированы", "Profiles unlocked"),
                                _ => "",
                            },
                        );
                    }
                    ui.clock.record(&s, received);
                    ui.selection.initialize(&s);
                    ui.snapshot.replace(s);
                    if during_command {
                        ui.refresh_live("status");
                    } else {
                        ui.refresh(if poll { "status" } else { &op });
                    }
                    ui.follow();
                }
                result => {
                    let error = result.err().unwrap_or_else(|| "invalid_response".into());
                    if poll {
                        ui.clock.lost();
                        // Retain the session token so the stop action can still
                        // target the last known session. Never attest it offline.
                        let retain = {
                            let s = ui.snapshot.borrow();
                            let phase = text(&s["phase"]);
                            vpn::stoppable(phase) || phase == "stopping"
                        };
                        if !retain {
                            ui.snapshot.replace(Value::Null);
                        }
                        if during_command {
                            ui.refresh_live("error");
                            return;
                        }
                    }
                    let msg = if poll
                        && !matches!(
                            error.as_str(),
                            "service_unavailable"
                                | "private_runtime_required"
                                | "incompatible_service"
                        ) {
                        t(
                            "Нет связи с flowd. Повторяем попытку",
                            "Cannot reach flowd. Retrying",
                        )
                    } else {
                        messages::error(&error)
                    };
                    show(&ui.notice, &format!("{msg} · {}", code(&error)));
                    ui.refresh("error");
                    if !poll {
                        ui.request(json!({"op":"status"}));
                    }
                }
            }
        });
    }
    fn open(&self, key: &str) {
        let key = match key {
            "monitor" | "history" => {
                let period = u32::from(key == "history");
                if self.period.selected() == period {
                    if period != 0 {
                        self.refresh("history_load");
                    }
                } else {
                    self.period.set_selected(period);
                }
                "traffic"
            }
            other => other,
        };
        if self.stack.visible_child_name().as_deref() == Some(key) {
            return;
        }
        // Let the editable finish its focus-out while still mapped. Keep a
        // weak reference: refreshing a rule can replace its entire row.
        if let Some(focus) = gtk::prelude::RootExt::focus(&self.window) {
            if key == "panel" {
                self.return_focus.set(Some(&focus));
            }
            if focus.is_ancestor(&self.stack) {
                gtk::prelude::RootExt::set_focus(&self.window, None::<&gtk::Widget>);
            }
        }
        self.stack.set_visible_child_name(key);
        if self.window.is_mapped() {
            self.stack.child_focus(gtk::DirectionType::TabForward);
        }
    }
    fn return_to_workspace(&self) {
        let key = self.workspace.borrow().as_ref().map(|w| w.0.clone());
        let focus = self.return_focus.upgrade();
        self.open(key.as_deref().unwrap_or("monitor"));
        if let Some(widget) = focus {
            if widget.is_mapped() && widget.is_sensitive() {
                widget.grab_focus();
            }
        }
    }
}

fn build(app: &adw::Application, panel: bool, smoke: bool) -> Rc<Ui> {
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Flow")
        .default_width(940)
        .default_height(720)
        .build();
    let root = column(0);
    let header = adw::HeaderBar::new();
    let title = adw::WindowTitle::new("Flow", "");
    header.set_title_widget(Some(&title));
    root.append(&header);
    let status = row();
    status.set_margin_start(16);
    status.set_margin_end(16);
    let spinner = gtk::Spinner::new();
    status.append(&spinner);
    let notice = label(&status, t("Запрашиваем состояние…", "Reading status…"));
    notice.set_hexpand(true);
    root.append(&status);
    let body = Column::new(Orientation::Horizontal, 0);
    let stack = gtk::Stack::new();
    stack.set_hexpand(true);
    stack.set_vexpand(true);
    stack.set_hhomogeneous(false);
    stack.set_vhomogeneous(false);
    let side = gtk::StackSidebar::new();
    side.set_stack(&stack);
    side.set_width_request(192);
    body.append(&side);
    body.append(&stack);
    root.append(&body);
    window.set_content(Some(&root));
    let ui = Rc::new(Ui {
        window: window.clone(),
        stack: stack.clone(),
        workspace: RefCell::default(),
        return_focus: glib::WeakRef::new(),
        notice,
        spinner,
        snapshot: RefCell::new(Value::Null),
        app_draft: RefCell::default(),
        limit_target: RefCell::default(),
        payload_target: RefCell::default(),
        period: gtk::DropDown::from_strings(&network::period_names()),
        check_target: RefCell::default(),
        rule_target: RefCell::default(),
        selection: vpn::Selection::new(),
        renders: RefCell::default(),
        live_renders: RefCell::default(),
        clock: vpn::StatusClock::default(),
        pending: Cell::new(false),
        disconnecting: Cell::new(false),
        polling: Cell::new(false),
        generation: Cell::new(0),
        smoke,
    });
    let pages = [
        (
            "traffic",
            t("Трафик", "Traffic"),
            "utilities-system-monitor-symbolic",
        ),
        ("vpn", "VPN", "network-vpn-symbolic"),
        ("rules", t("Правила", "Rules"), "view-list-symbolic"),
        ("limits", t("Ограничения", "Limits"), "speedometer-symbolic"),
        (
            "check",
            t("Диагностика", "Diagnostics"),
            "network-transmit-receive-symbolic",
        ),
        (
            "settings",
            t("Настройки", "Settings"),
            "preferences-system-symbolic",
        ),
        (
            "panel",
            t("Быстрая панель", "Quick panel"),
            "view-restore-symbolic",
        ),
    ];
    let menu = gio::Menu::new();
    for (key, name, icon) in pages {
        let page = column(16);
        inset(&page, if key == "panel" { 12 } else { 20 });
        let clamp = adw::Clamp::new();
        clamp.set_maximum_size(if key == "panel" { 460 } else { 760 });
        clamp.set_child(Some(&page));
        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&clamp)
            .build();
        stack
            .add_titled(&scroll, Some(key), name)
            .set_icon_name(icon);
        match key {
            "traffic" => network::traffic(&ui, &page),
            "vpn" => vpn::controls(&ui, &page, false),
            "rules" => rules::build(&ui, &page),
            "limits" => network::limits(&ui, &page),
            "check" => network::check(&ui, &page),
            "settings" => network::settings(&ui, &page),
            _ => {
                vpn::controls(&ui, &page, true);
                network::monitor(&ui, &page, true);
                ui.click(
                    &button(&page, t("Открыть окно", "Open workspace")),
                    |ui| ui.return_to_workspace(),
                );
            }
        }
        menu.append(Some(name), Some(&format!("win.{key}")));
    }
    // Keep the original numbered shortcuts even though history is now a period.
    for (i, key) in [
        "traffic", "vpn", "rules", "history", "limits", "check", "settings", "panel",
    ]
    .into_iter()
    .enumerate()
    {
        let action = gio::SimpleAction::new(key, None);
        let weak = Rc::downgrade(&ui);
        action.connect_activate(move |_, _| {
            if let Some(ui) = weak.upgrade() {
                ui.open(if key == "traffic" { "monitor" } else { key })
            }
        });
        window.add_action(&action);
        let action = format!("win.{key}");
        app.set_accels_for_action(&action, &[&format!("<Control>{}", i + 1)]);
    }
    let menu_button = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .menu_model(&menu)
        .tooltip_text(t("Разделы", "Sections"))
        .build();
    menu_button.update_property(&[gtk::accessible::Property::Label(t("Разделы", "Sections"))]);
    header.pack_start(&menu_button);
    let quick = Button::from_icon_name("view-restore-symbolic");
    quick.set_tooltip_text(Some(t("Быстрая панель", "Quick panel")));
    quick.update_property(&[gtk::accessible::Property::Label(t(
        "Быстрая панель",
        "Quick panel",
    ))]);
    quick.set_action_name(Some("win.panel"));
    header.pack_end(&quick);
    let layout = Rc::new(move |width: i32, s: &gtk::Stack| {
        let key = s.visible_child_name().unwrap_or_default();
        let panel = key == "panel";
        let wide = width >= 740 && !panel;
        side.set_visible(wide);
        menu_button.set_visible(!wide);
        quick.set_visible(!panel);
        if let Some((_, name, _)) = pages.iter().find(|p| p.0 == key.as_str()) {
            title.set_title(name);
        }
    });
    let weak = Rc::downgrade(&ui);
    let update = layout.clone();
    // The sidebar changes the stack directly, bypassing window actions.
    let previous = RefCell::new(stack.visible_child_name().unwrap());
    stack.connect_visible_child_name_notify(move |s| {
        if let Some(ui) = weak.upgrade() {
            let Some(key) = s.visible_child_name() else {
                return;
            };
            let old = previous.replace(key.clone());
            if key == "panel" {
                if ui.window.is_mapped() {
                    ui.workspace
                        .replace(Some((old, ui.window.width(), ui.window.height())));
                }
                ui.window.set_default_size(420, 570);
            } else if old == "panel" {
                let (width, height) = ui.workspace.take().map_or((940, 720), |(_, w, h)| (w, h));
                ui.return_focus.set(None);
                ui.window.set_default_size(width, height);
            }
            update(ui.window.width(), s)
        }
    });
    let close = gio::SimpleAction::new("close", None);
    let weak = Rc::downgrade(&ui);
    close.connect_activate(move |_, _| {
        if let Some(ui) = weak.upgrade() {
            ui.window.close();
        }
    });
    window.add_action(&close);
    app.set_accels_for_action("win.close", &["<Control>w"]);
    let keys = gtk::EventControllerKey::new();
    keys.set_name(Some("flow-panel-escape"));
    let weak = Rc::downgrade(&ui);
    keys.connect_key_pressed(move |_, key, _, state| {
        if let Some(ui) = weak.upgrade() {
            if key == gtk::gdk::Key::Escape
                && (state & gtk::accelerator_get_default_mod_mask()).is_empty()
                && ui.stack.visible_child_name().as_deref() == Some("panel")
            {
                if ui.workspace.borrow().is_some() {
                    ui.return_to_workspace();
                } else {
                    ui.window.close();
                }
                return glib::Propagation::Stop;
            }
        }
        glib::Propagation::Proceed
    });
    window.add_controller(keys);
    if panel {
        ui.open("panel");
    }
    ui.refresh("initial");
    layout(if panel { 420 } else { 940 }, &stack);
    window.present();
    if let Some(surface) = window.surface() {
        let weak = Rc::downgrade(&ui);
        surface.connect_layout(move |_, width, _| {
            if let Some(ui) = weak.upgrade() {
                layout(width, &ui.stack);
            }
        });
    }
    if smoke {
        // Even a status call could activate a systemd user unit.
        show(
            &ui.notice,
            t("Проверка интерфейса без службы", "UI check without service"),
        );
    } else {
        ui.request(json!({"op":"status"}));
    }
    let mut index: usize = 0;
    let active = ui.clone();
    glib::timeout_add_local(
        Duration::from_millis(if smoke { 250 } else { 1000 }),
        move || {
            if !ui.window.is_visible() {
                return glib::ControlFlow::Break;
            }
            if smoke {
                if index > 0 {
                    assert_eq!(
                        ui.stack.visible_child_name().as_deref(),
                        Some(pages[index - 1].0)
                    );
                    assert!(ui
                        .stack
                        .visible_child()
                        .is_some_and(|page| page.is_mapped()));
                }
                if index == pages.len() {
                    ui.window.close();
                    return glib::ControlFlow::Break;
                }
                ui.open(pages[index].0);
                index += 1;
            } else {
                ui.refresh_live("clock");
                if ui.clock.disconnected() || !ui.snapshot.borrow()["sequence"].is_u64() {
                    ui.request(json!({"op":"status"}));
                } else {
                    ui.follow();
                }
            }
            glib::ControlFlow::Continue
        },
    );
    active
}
fn main() -> glib::ExitCode {
    let smoke = std::env::args_os().any(|a| a == "--smoke-test");
    if flow_protocol::uid() == 0 {
        eprintln!("unprivileged_user_required");
        return glib::ExitCode::FAILURE;
    }
    let panel = std::env::args_os().any(|a| a == "--panel");
    let app = adw::Application::builder()
        .application_id("io.flowvpn.Flow")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(move |a| {
        build(a, panel, smoke);
    });
    app.run_with_args(&["flow"])
}

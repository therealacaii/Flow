use super::*;
use std::{path::Path, process::Command, time::Instant};
use vpn::Mode;

mod performance;

#[test]
fn selected_mode_never_claims_an_unconfirmed_filter() {
    let trust = vpn::Trust {
        fresh: true,
        confirmed: true,
        check: true,
    };
    let mut s = json!({"phase":"tunnel","mode":"tunnel","managed":true,"generation":7});
    let active = vpn::managed_scope(&s, trust);
    assert!(active.contains(t("блокирует", "blocks")));
    assert!(vpn::can_probe_tunnel(&s));
    for phase in ["starting", "unverified", "stopping", "blocked", "tunnel"] {
        s["phase"] = json!(phase);
        s["generation"] = json!(0);
        s["error"] = json!("verify_exit");
        assert_ne!(vpn::managed_scope(&s, trust), active);
        assert!(!vpn::can_probe_tunnel(&s));
        if matches!(phase, "unverified" | "tunnel") {
            assert_eq!(
                vpn::state(&s, trust).0,
                t("Защита не подтверждена", "Protection unverified")
            );
        }
    }
}

#[test]
fn pending_tunnel_warns_about_direct_traffic_in_both_modes() {
    let fresh = vpn::Trust {
        fresh: true,
        ..Default::default()
    };
    for managed in [false, true] {
        let mut s = json!({"phase":"starting", "mode":"tunnel", "managed":managed});
        let message = vpn::state(&s, fresh).1;
        assert!(message.contains(t("напрямую", "directly")));
        assert!(vpn::stoppable("starting"));
        s["mode"] = json!("proxy");
        assert_ne!(vpn::state(&s, fresh).1, message);
    }
}

#[test]
fn delayed_status_blocks_every_start_until_a_new_reply() {
    let start = Instant::now();
    let stamp = |sec: u64| vpn::Stamp {
        mono: start + Duration::from_secs(sec),
        wall: Duration::from_secs(100 + sec),
    };
    for phase in ["offline", "failed"] {
        let mut s = managed_fixture();
        s["phase"] = json!(phase);
        for mode in [Mode::Proxy, Mode::Tunnel, Mode::Managed] {
            let clock = vpn::StatusClock::default();
            clock.record(&s, stamp(0));
            let initial = clock.trust(&s, stamp(3));
            let title = vpn::state(&s, initial).0;
            let request = vpn::connect_request(&s, mode, 1080, initial.fresh).unwrap();
            // Same snapshot and revision, but the reply expired while the
            // user was reading the confirmation (or before GTK dispatched a click).
            let expired = clock.trust(&s, stamp(4));
            assert_eq!(
                vpn::state(&s, expired).0,
                t("Состояние VPN неизвестно", "VPN status unknown")
            );
            assert!(vpn::connect_request(&s, mode, 1080, expired.fresh).is_err());
            clock.record(&s, stamp(5));
            let recovered = clock.trust(&s, stamp(5));
            assert_eq!(vpn::state(&s, recovered).0, title);
            assert_eq!(
                vpn::connect_request(&s, mode, 1080, recovered.fresh).unwrap(),
                request
            );
            clock.lost();
            assert!(!clock.trust(&s, stamp(5)).fresh);
        }
    }
}

#[test]
fn stale_active_sessions_keep_stop_but_never_claim_protection() {
    for phase in [
        "starting",
        "proxy",
        "blocked",
        "unverified",
        "tunnel",
        "stopping",
        "offline",
        "failed",
    ] {
        let s = json!({"phase":phase,"session":7});
        assert_eq!(
            vpn::state(&s, vpn::Trust::default()).0,
            t("Состояние VPN неизвестно", "VPN status unknown")
        );
        assert_eq!(
            vpn::stoppable(phase),
            !matches!(phase, "offline" | "failed" | "stopping")
        );
    }
}

#[test]
fn tunnel_confirmation_needs_fresh_independent_evidence() {
    let start = Instant::now();
    let stamp = |sec: u64| vpn::Stamp {
        mono: start + Duration::from_secs(sec),
        wall: Duration::from_secs(100 + sec),
    };
    let mut body = json!({"phase":"tunnel","session":7,"generation":2,"applied_revision":5,
        "last_check":{"session":7,"generation":2,"applied_revision":5,"http":503,"stage":"https","observed_at":100,"valid_for_seconds":60}});
    let clock = vpn::StatusClock::default();
    clock.record(&body, stamp(0));
    assert!(clock.trust(&body, stamp(1)).confirmed);
    let mut managed = body.clone();
    managed["managed"] = true.into();
    assert_eq!(
        vpn::state(&managed, clock.trust(&managed, stamp(1))).0,
        t(
            "Туннель с контролем включён",
            "Traffic-controlled tunnel active"
        )
    );
    let stale = clock.trust(&body, stamp(5));
    assert!(!stale.fresh && !stale.confirmed);
    assert_eq!(vpn::state(&managed, stale), vpn::state(&body, stale));
    assert_eq!(
        vpn::state(&body, stale).0,
        t("Состояние VPN неизвестно", "VPN status unknown")
    );
    clock.record(&body, stamp(59));
    assert!(clock.trust(&body, stamp(59)).confirmed);
    clock.record(&body, stamp(60));
    let expired = clock.trust(&body, stamp(60));
    assert!(expired.fresh && !expired.confirmed && !expired.check);
    let back = vpn::Stamp {
        wall: stamp(1).wall,
        mono: stamp(61).mono,
    };
    assert!(!clock.trust(&body, back).confirmed);
    clock.record(&body, back);
    assert!(!clock.trust(&body, back).confirmed);
    for (field, bad) in [
        ("valid_for_seconds", Value::Null),
        ("valid_for_seconds", json!(61)),
        ("observed_at", json!(130)),
        ("stage", json!("tcp")),
        ("http", Value::Null),
        ("session", json!(3)),
        ("generation", json!(0)),
        ("applied_revision", json!(4)),
    ] {
        let changed = vpn::StatusClock::default();
        let mut data = body.clone();
        data["last_check"][field] = bad;
        changed.record(&data, stamp(0));
        assert!(!changed.trust(&data, stamp(0)).confirmed, "{field}");
    }
    body["phase"] = "blocked".into();
    clock.lost();
    assert_eq!(
        vpn::state(&body, clock.trust(&body, stamp(62))).0,
        t("Состояние VPN неизвестно", "VPN status unknown")
    );
}

#[track_caller]
fn until(condition: impl Fn() -> bool) {
    until_with(condition, || "GTK operation".into());
}

#[track_caller]
fn until_with(condition: impl Fn() -> bool, describe: impl FnOnce() -> String) {
    let ctx = glib::MainContext::default();
    let until = Instant::now() + Duration::from_secs(22);
    while !condition() {
        if Instant::now() >= until {
            panic!("{} timed out after 22s", describe());
        }
        ctx.iteration(false);
        std::thread::sleep(Duration::from_millis(4));
    }
}

fn children<T: IsA<gtk::Widget> + Clone>(root: &gtk::Widget) -> Vec<T> {
    let mut list = Vec::new();
    let mut child = root.first_child();
    while let Some(w) = child {
        if let Ok(item) = w.clone().downcast::<T>() {
            list.push(item);
        }
        list.extend(children::<T>(&w));
        child = w.next_sibling();
    }
    list
}

fn page(ui: &Ui, key: &str) -> gtk::Widget {
    ui.open(key);
    let page = ui.stack.visible_child().unwrap();
    until(|| page.is_mapped());
    page
}

fn find_button(page: &gtk::Widget, text: &str) -> Button {
    children::<Button>(page)
        .into_iter()
        .find(|b| b.label().as_deref() == Some(text))
        .unwrap_or_else(|| panic!("missing button: {text}"))
}

fn click(page: &gtk::Widget, text: &str) {
    let button = find_button(page, text);
    assert!(
        button.is_visible() && button.is_sensitive(),
        "unavailable button: {text}"
    );
    button.emit_clicked();
}

fn transfer_dialog(ui: &Ui, title: &str) -> gtk::Dialog {
    let current = || {
        gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|w| w.downcast::<gtk::Dialog>().ok())
            .find(|d| {
                d.is_mapped()
                    && d.title().as_deref() == Some(title)
                    && d.transient_for().as_ref() == Some(ui.window.upcast_ref::<gtk::Window>())
            })
    };
    until(|| current().is_some());
    current().unwrap()
}

fn response_button(dialog: &gtk::Dialog, response: gtk::ResponseType) -> Button {
    dialog
        .widget_for_response(response)
        .unwrap()
        .downcast()
        .unwrap()
}

fn has_label(dialog: &gtk::Dialog, message: &str) -> bool {
    children::<Label>(dialog.upcast_ref())
        .iter()
        .any(|l| l.is_mapped() && l.text().as_str() == message)
}

fn transfer_session(ui: &Ui, page: &gtk::Widget, dir: &Path, target: &Value) {
    const FIXTURE: &[u8] = include_bytes!("../../../contracts/policy/portable-v1.json");
    const APP: &str = "/usr/bin/flowctl";
    assert_eq!(Path::new(APP).canonicalize().unwrap(), Path::new(APP));
    let input = dir.join("portable-v1.json");
    let output = dir.join("exported-rules.json");
    std::fs::write(&input, FIXTURE).unwrap();
    let status = || flow_protocol::call(json!({"op":"status"})).unwrap();
    let original = status();
    let import = t("Импорт правил…", "Import rules…");
    let export = t("Экспорт…", "Export…");
    let save = t("Сохранить правила", "Save rules");
    let actions = find_button(page, import).parent().unwrap();
    let open = || {
        rules::choose_test_file(false, &input);
        click(page, import);
        assert!(!actions.is_sensitive());
        let dialog = transfer_dialog(ui, t("Импорт правил", "Import rules"));
        let path: gtk::Entry = labeled(
            dialog.upcast_ref(),
            &format!(
                "app-1 · {}",
                t("Абсолютный путь к программе", "Absolute executable path")
            ),
        );
        let server: gtk::DropDown = labeled(
            dialog.upcast_ref(),
            &format!("server-1 · {}", t("Сервер", "Server")),
        );
        assert!(path.text().is_empty());
        assert_eq!(server.selected(), 0);
        assert!(children::<Label>(dialog.upcast_ref()).iter().any(|l| {
            let text = l.text();
            text.contains("intranet.example")
                && text.contains("example.test")
                && text.contains("443-445")
                && text.contains("192.0.2.0/24")
        }));
        let accept = response_button(&dialog, gtk::ResponseType::Accept);
        (dialog, path, server, accept)
    };
    let cancel = |dialog: &gtk::Dialog| {
        response_button(dialog, gtk::ResponseType::Cancel).emit_clicked();
        until(|| !dialog.is_visible() && actions.is_sensitive());
    };
    rule_server(page);
    let draft = || labeled::<gtk::Entry>(page, t("Домен", "Domain"));
    draft().set_text("draft.example");
    let unchanged = || {
        assert_eq!(draft().text().as_str(), "draft.example");
        assert_eq!(status()["policy"], original["policy"]);
    };

    let (dialog, path, server, accept) = open();
    // Even a programmatic click must not start another transfer.
    find_button(page, export).emit_clicked();
    accept.emit_clicked();
    until(|| has_label(&dialog, messages::error("invalid_app_path")));
    path.set_text(APP);
    accept.emit_clicked();
    until(|| has_label(&dialog, messages::error("rules_choose_server")));
    server.set_selected(2);
    cancel(&dialog);
    unchanged();

    // Change the real daemon from a second client. Wait for the subscribed
    // window to observe that exact revision before confirming the old preview.
    let (dialog, path, server, accept) = open();
    path.set_text(APP);
    server.set_selected(2);
    let set_monitor = |enabled: bool| {
        let reply = flow_protocol::call(json!({"op":"monitor","enabled":enabled})).unwrap();
        let revision = reply["revision"].as_u64().unwrap();
        until(|| ui.snapshot.borrow()["revision"] == revision);
        revision
    };
    let monitoring = original["monitor"].as_bool().unwrap();
    let changed = set_monitor(!monitoring);
    assert_ne!(original["revision"], changed);
    accept.emit_clicked();
    until(|| has_label(&dialog, messages::error("rules_transfer_conflict")));
    assert!(!accept.is_sensitive());
    cancel(&dialog);
    unchanged();
    let baseline = set_monitor(monitoring);

    // The form unlocks after the real filesystem check. A late change must
    // invalidate the checked bindings before the draft can be replaced.
    let (dialog, path, server, accept) = open();
    path.set_text(APP);
    server.set_selected(2);
    accept.connect_notify_local(Some("sensitive"), move |button, _| {
        if button.is_sensitive() {
            server.set_selected(1);
        }
    });
    accept.emit_clicked();
    until(|| has_label(&dialog, messages::error("invalid_rule_bindings")));
    cancel(&dialog);
    unchanged();

    let (dialog, path, server, accept) = open();
    path.set_text(APP);
    server.set_selected(2);
    let close = response_button(&dialog, gtk::ResponseType::Cancel).downgrade();
    accept.connect_notify_local(Some("sensitive"), move |button, _| {
        if !button.is_sensitive() {
            if let Some(close) = close.upgrade() {
                close.emit_clicked();
            }
        }
    });
    accept.emit_clicked();
    until(|| !dialog.is_visible() && actions.is_sensitive());
    unchanged();

    let (dialog, path, server, accept) = open();
    path.set_text(APP);
    server.set_selected(2);
    accept.emit_clicked();
    until(|| !dialog.is_visible() && actions.is_sensitive());
    let rows: Vec<_> = children::<gtk::Expander>(page)
        .into_iter()
        .filter(|e| e.label().as_deref() == Some(t("Условия и действие", "Conditions and action")))
        .collect();
    assert_eq!(rows.len(), 3);
    rows[0].set_expanded(true);
    rows[1].set_expanded(true);
    assert_eq!(draft().text().as_str(), "intranet.example");
    let second = rows[1].upcast_ref::<gtk::Widget>();
    let local: gtk::Entry = labeled(second, t("Путь к приложению", "Application path"));
    let selected: gtk::DropDown = labeled(second, t("Сервер правила", "Rule server"));
    assert_eq!(local.text().as_str(), APP);
    assert_eq!(selected.selected(), 2);
    let before_save = status();
    assert_eq!(before_save["policy"], original["policy"]);
    assert_eq!(before_save["revision"], baseline);
    click(page, save);
    until(|| !ui.pending.get() && ui.snapshot.borrow()["revision"] != baseline);
    let persisted = status();
    let saved = list(&persisted["policy"]["rules"]);
    assert_eq!(saved.len(), 3);
    assert_eq!(saved[0]["app"], APP);
    assert_eq!(saved[1]["app"], APP);
    assert_eq!(&saved[1]["server"], target);
    assert_eq!(saved[2]["action"], "direct");

    rules::choose_test_file(true, &output);
    click(page, export);
    let preview = transfer_dialog(ui, t("Экспорт черновика", "Export draft"));
    assert!(!output.exists());
    assert!(children::<Label>(preview.upcast_ref()).iter().any(|l| {
        l.text().contains("server-1") && l.text().contains("app-1") && !l.text().contains(APP)
    }));
    response_button(&preview, gtk::ResponseType::Accept).emit_clicked();
    until(|| !preview.is_visible() && actions.is_sensitive());
    let exported: Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(exported, serde_json::from_slice::<Value>(FIXTURE).unwrap());
}

fn rule_server(page: &gtk::Widget) -> gtk::DropDown {
    let expander = children::<gtk::Expander>(page)
        .into_iter()
        .find(|e| e.label().as_deref() == Some(t("Условия и действие", "Conditions and action")))
        .unwrap();
    expander.set_expanded(true);
    labeled(page, t("Сервер правила", "Rule server"))
}

fn labeled<T: IsA<gtk::Widget>>(page: &gtk::Widget, name: &str) -> T {
    let field = children::<Label>(page)
        .into_iter()
        .find(|l| l.text().as_str() == name)
        .unwrap_or_else(|| panic!("missing field: {name}"))
        .mnemonic_widget()
        .unwrap();
    check_name(&field, name);
    field.downcast().unwrap()
}

fn check_name(widget: &gtk::Widget, name: &str) {
    assert!(!name.trim().is_empty());
    // GTK_A11Y=none has no AT context. The label-to-control link is still
    // checked above; GTK_A11Y=test also checks the actual GTK property.
    if std::env::var("GTK_A11Y").as_deref() == Ok("test") {
        use glib::translate::ToGlibPtr;
        let expected = std::ffi::CString::new(name).unwrap();
        let accessible = widget.upcast_ref::<gtk::Accessible>();
        // GTK's test assertion is variadic: LABEL takes a single const char *.
        // Both pointers remain valid for the call; GTK owns neither.
        unsafe {
            let mismatch = gtk::ffi::gtk_test_accessible_check_property(
                accessible.to_glib_none().0,
                gtk::ffi::GTK_ACCESSIBLE_PROPERTY_LABEL,
                expected.as_ptr(),
            );
            if !mismatch.is_null() {
                glib::ffi::g_free(mismatch.cast());
                panic!("unexpected accessible name for {name}");
            }
        }
    }
}

fn shortcut(app: &adw::Application, ui: &Ui, accel: &str, action: &str) {
    let actions = app.actions_for_accel(accel);
    assert_eq!(actions.len(), 1, "{accel}");
    assert_eq!(actions[0].as_str(), action);
    gtk::prelude::WidgetExt::activate_action(&ui.window, &actions[0], None).unwrap();
}

fn escape(ui: &Ui) -> bool {
    use glib::translate::IntoGlib;
    let controllers = ui.window.observe_controllers();
    let keys = (0..controllers.n_items())
        .filter_map(|i| {
            controllers
                .item(i)?
                .downcast::<gtk::EventControllerKey>()
                .ok()
        })
        .find(|c| c.name().as_deref() == Some("flow-panel-escape"))
        .unwrap();
    keys.emit_by_name::<bool>(
        "key-pressed",
        &[
            &gtk::gdk::Key::Escape.into_glib(),
            &0u32,
            &gtk::gdk::ModifierType::empty(),
        ],
    )
}

fn keyboard_session(app: &adw::Application, ui: &Ui) {
    let root = ui.window.upcast_ref::<gtk::Widget>();
    let sidebar = children::<gtk::StackSidebar>(root).pop().unwrap();
    let menu = children::<gtk::MenuButton>(root)
        .into_iter()
        .find(|b| b.tooltip_text().as_deref() == Some(t("Разделы", "Sections")))
        .unwrap();
    check_name(menu.upcast_ref(), t("Разделы", "Sections"));
    let quick = children::<Button>(root)
        .into_iter()
        .find(|b| b.action_name().as_deref() == Some("win.panel"))
        .unwrap();
    check_name(quick.upcast_ref(), t("Быстрая панель", "Quick panel"));
    let layout = || {
        let surface = ui.window.surface().map(|s| (s.width(), s.height()));
        let page = ui.stack.visible_child().map(|p| (p.width(), p.is_mapped()));
        format!(
            "window={}x{} mapped={} default={:?} surface={surface:?} \
             menu(visible={}, mapped={}) sidebar(visible={}, mapped={}, width={}) \
             section={:?} page(width, mapped)={page:?}",
            ui.window.width(),
            ui.window.height(),
            ui.window.is_mapped(),
            ui.window.default_size(),
            menu.is_visible(),
            menu.is_mapped(),
            sidebar.is_visible(),
            sidebar.is_mapped(),
            sidebar.width(),
            ui.stack.visible_child_name(),
        )
    };
    let wait_info = |stage: &str| {
        format!(
            "keyboard_session: {stage}; {}; window_min_width={}",
            layout(),
            root.measure(Orientation::Horizontal, -1).0,
        )
    };
    // The initial IPC reply can arrive before the first configure event.
    // Consume it before requesting a resize, or the initial 940x720 event
    // can supersede the test's request on both X11 and Wayland.
    until_with(
        || ui.window.width() >= 740 && sidebar.is_mapped() && sidebar.width() > 0,
        || wait_info("initial workspace layout"),
    );
    ui.window.set_default_size(520, 600);
    until_with(
        || ui.window.width() > 0 && ui.window.width() < 740 && menu.is_mapped(),
        || wait_info("520x600: waiting for 0 < window width < 740 and mapped menu"),
    );
    assert!(!sidebar.is_mapped(), "{}", layout());
    for (i, key) in [
        "traffic", "vpn", "rules", "history", "limits", "check", "settings", "panel",
    ]
    .into_iter()
    .enumerate()
    {
        shortcut(
            app,
            ui,
            &format!("<Control>{}", i + 1),
            &format!("win.{key}"),
        );
        let expected = if key == "history" { "traffic" } else { key };
        assert_eq!(ui.stack.visible_child_name().as_deref(), Some(expected));
        let page = ui.stack.visible_child().unwrap();
        until_with(
            || page.is_mapped() && page.width() > 0,
            || wait_info(&format!("{key}: waiting for mapped page with width > 0")),
        );
        let minimum = page.measure(Orientation::Horizontal, -1).0;
        assert!(minimum <= 520, "{key}: min_width={minimum}; {}", layout());
        if expected == "traffic" {
            assert!(ui.stack.child_by_name("history").is_none());
            assert_eq!(ui.period.selected(), u32::from(key == "history"));
            if key == "history" {
                ui.period.set_selected(4);
                assert!(page.measure(Orientation::Horizontal, -1).0 <= 520);
                shortcut(app, ui, "<Control>8", "win.panel");
                assert!(escape(ui));
                assert_eq!(ui.stack.visible_child_name().as_deref(), Some("traffic"));
                assert_eq!(ui.period.selected(), 4);
                shortcut(app, ui, "<Control>1", "win.traffic");
                assert_eq!(ui.period.selected(), 0);
            }
        }
        assert!(
            menu.is_mapped() && !sidebar.is_mapped(),
            "{key}: {}",
            layout()
        );
        if key == "panel" {
            assert!(!quick.is_mapped());
            assert!(contains_focus(&page));
        }
    }
    assert!(escape(ui));
    assert_eq!(ui.stack.visible_child_name().as_deref(), Some("settings"));
    assert!(!escape(ui));
    shortcut(app, ui, "<Control>5", "win.limits");
    let limits = ui.stack.visible_child().unwrap();
    let rate: gtk::Entry = labeled(&limits, t("Приём, байт/с", "Download, bytes/s"));
    let upload: gtk::Entry = labeled(&limits, t("Отдача, байт/с", "Upload, bytes/s"));
    assert!(rate.grab_focus());
    assert!(limits.child_focus(gtk::DirectionType::TabForward));
    assert!(contains_focus(&upload));
    assert!(limits.child_focus(gtk::DirectionType::TabBackward));
    assert!(contains_focus(&rate));
    for use_escape in [true, false] {
        shortcut(app, ui, "<Control>8", "win.panel");
        let panel = ui.stack.visible_child().unwrap();
        assert!(contains_focus(&panel));
        if use_escape {
            assert!(escape(ui));
        } else {
            click(&panel, t("Открыть окно", "Open workspace"));
        }
        assert_eq!(ui.stack.visible_child_name().as_deref(), Some("limits"));
        assert!(contains_focus(&rate));
    }
    ui.window.set_default_size(940, 720);
    until_with(
        || sidebar.is_mapped() && !menu.is_mapped(),
        || wait_info("940x720: waiting for mapped sidebar and unmapped menu"),
    );
}

#[test]
fn launch_group_names_and_modes() {
    for name in ["A", "0", "Work_1.beta-2", &"z".repeat(48)] {
        assert_eq!(rules::group_error(name, true), None);
        assert_eq!(
            rules::group_error(name, false),
            Some("launch_groups_unavailable")
        );
    }
    for name in [
        ".a",
        "-b",
        "_c",
        "a ",
        " a",
        "a/b",
        "a\n",
        "А",
        &"z".repeat(49),
    ] {
        assert_eq!(rules::group_error(name, true), Some("invalid_launch_group"));
    }
    assert_eq!(rules::group_error("", false), None);
    let mut s = json!({"capabilities":{"budget":true,"engine":true,"tunnel":true},
        "policy":{"fallback":"proxy","rules":[{"action":"block","launch_group":"Work"}]}});
    assert_eq!(
        vpn::unavailable(&s, Mode::Proxy),
        Some("launch_groups_unavailable")
    );
    s["capabilities"]["launch_groups"] = true.into();
    assert_eq!(vpn::unavailable(&s, Mode::Proxy), None);
    assert_eq!(
        vpn::unavailable(&s, Mode::Tunnel),
        Some("tunnel_unsupported_rule")
    );
}

fn managed_fixture() -> Value {
    json!({"phase":"offline","revision":42,"selected":0,"profiles":[{"kind":"socks"}],
        "ipc":{"major":1,"minor":4},
        "capabilities":{"budget":true,"engine":true,"tunnel":true,"managed_tunnel":true,
            "apps":true,"launch_groups":true,"managed_error":null},
        "policy":{"fallback":"proxy","rules":[]}})
}

#[test]
fn traffic_control_requires_explicit_choice_fresh_status_and_service_support() {
    let mut s = managed_fixture();
    for (mode, name) in [(Mode::Proxy, "proxy"), (Mode::Tunnel, "tunnel")] {
        assert_eq!(
            vpn::connect_request(&s, mode, 1080, true).unwrap(),
            json!({"op":"connect","mode":name,"port":1080,"expected_revision":42})
        );
    }
    let managed = |s: &Value| vpn::connect_request(s, Mode::Managed, 1080, true);
    s["capabilities"]["tunnel_error"] = json!("tunnel_unsupported_rule");
    s["limit"] = json!({"rate":30});
    s["app_limits"] = json!({"/opt/example":{"quota":20}});
    s["group_limits"] = json!({"Work":{"upload_rate":10}});
    s["policy"]["rules"] = json!([
        {"action":"block","app":"/opt/example"},
        {"action":"proxy","launch_group":"Work"}
    ]);
    assert_eq!(
        managed(&s).unwrap(),
        json!({"op":"connect","mode":"tunnel","port":1080,"expected_revision":42,"managed":true})
    );
    assert!(vpn::connect_request(&s, Mode::Tunnel, 1080, true).is_err());
    assert!(vpn::connect_request(&s, Mode::Managed, 1080, false).is_err());
    for ipc in [
        Value::Null,
        json!({"major":1,"minor":3}),
        json!({"major":2,"minor":4}),
    ] {
        let mut old = s.clone();
        old["ipc"] = ipc;
        assert_eq!(managed(&old), Err("managed_unavailable".into()));
    }
    for field in ["managed_error", "managed_tunnel"] {
        let mut old = s.clone();
        old["capabilities"].as_object_mut().unwrap().remove(field);
        assert_eq!(managed(&old), Err("managed_unavailable".into()));
    }
    s["capabilities"]["managed_error"] = json!("tunnel_requires_ip");
    assert_eq!(managed(&s), Err("tunnel_requires_ip".into()));
    s["capabilities"]["managed_error"] = Value::Null;
    s["capabilities"]["managed_tunnel"] = false.into();
    assert_eq!(managed(&s), Err("managed_unavailable".into()));
}

#[test]
fn managed_tunnel_rejects_bypasses_and_internal_dns_blocks() {
    let mut s = managed_fixture();
    for rule in [
        json!({"action":"direct","domain":"example.test"}),
        json!({"action":"proxy","server":"other","domain":"example.test"}),
        json!({"action":"block","ports":"52-55","network":"udp"}),
        json!({"action":"block","ports":"53","launch_group":"Work"}),
        json!({"action":"block","ports":"53","app":"/opt/test","cidr":"172.30.254.2/32","network":"udp"}),
        json!({"action":"block","ports":"52-55","launch_group":"Work","cidr":"172.30.254.0/30","network":"tcp"}),
        json!({"action":"block","cidr":"::ffff:172.30.254.2/128","network":"tcp"}),
        json!({"action":"block","domain":"cloudflare-dns.com"}),
        json!({"action":"block","cidr":"1.1.1.0/24","ports":"443"}),
    ] {
        s["policy"]["rules"] = json!([{"action":"proxy","ports":"1-65535"},rule]);
        assert_eq!(
            vpn::unavailable(&s, Mode::Managed),
            Some("managed_unsupported_rule"),
            "{rule}"
        );
    }
    s["policy"]["rules"] = json!([{"action":"block","cidr":"192.0.2.0/24"}]);
    assert_eq!(vpn::unavailable(&s, Mode::Managed), None);
    s["policy"]["fallback"] = "block".into();
    assert_eq!(
        vpn::unavailable(&s, Mode::Managed),
        Some("managed_unsupported_rule")
    );
}

#[test]
fn upload_alone_prevents_tunnel_start() {
    let mut s = json!({"capabilities":{"engine":true,"budget":true,"tunnel":true},
        "policy":{"fallback":"proxy","rules":[]}, "limit":{"upload_rate":1}});
    assert_eq!(
        vpn::unavailable(&s, Mode::Tunnel),
        Some("proxy_limit_not_supported_in_tunnel")
    );
    s["limit"]["upload_rate"] = json!(0);
    s["app_limits"] = json!({"/opt/example":{"upload_rate":2}});
    assert_eq!(
        vpn::unavailable(&s, Mode::Tunnel),
        Some("proxy_limit_not_supported_in_tunnel")
    );
    s["app_limits"]["/opt/example"]["expires"] = json!(1);
    assert_eq!(vpn::unavailable(&s, Mode::Tunnel), None);
    // Losing the ability to register a group does not lift its limit.
    s["group_limits"] = json!({"Work-1":{"upload_rate":2}});
    assert_eq!(
        vpn::unavailable(&s, Mode::Tunnel),
        Some("proxy_limit_not_supported_in_tunnel")
    );
    s["group_limits"]["Work-1"]["expires"] = json!(1);
    assert_eq!(vpn::unavailable(&s, Mode::Tunnel), None);
}

fn group_limit_session(ui: &Ui, page: &gtk::Widget) {
    let scope: gtk::DropDown = labeled(page, t("Область действия", "Limit scope"));
    let names = scope
        .model()
        .unwrap()
        .downcast::<gtk::StringList>()
        .unwrap();
    let index =
        |name: &str| (0..names.n_items()).find(|&i| names.string(i).as_deref() == Some(name));
    let manual = t(
        "Группа запуска · ввести имя…",
        "Launch group · enter a name…",
    );
    let initial = ui.snapshot.borrow().clone();
    let caps = &initial["capabilities"];
    let supported = caps["group_limits"] == true && caps["launch_groups"] == true;
    if !supported {
        assert!(index(manual).is_none());
        // Exercise the UI with a temporary snapshot even on a legacy daemon.
        // Never send a group request to it.
        let mut s = ui.snapshot.borrow_mut();
        s["capabilities"]["group_limits"] = true.into();
        s["capabilities"]["launch_groups"] = true.into();
        s["group_limits"] = json!({});
    }
    assert!(ui.snapshot.borrow()["group_limits"].is_object());
    ui.snapshot.borrow_mut()["group_limits"]["Preset"] = json!({"rate":13000});
    ui.refresh("status");
    let rate: gtk::Entry = labeled(page, t("Приём, байт/с", "Download, bytes/s"));
    let upload: gtk::Entry = labeled(page, t("Отдача, байт/с", "Upload, bytes/s"));
    let quota: gtk::Entry = labeled(page, t("Квота, байт", "Quota, bytes"));
    let period: gtk::DropDown = labeled(page, t("Период квоты", "Quota period"));
    let duration: gtk::DropDown = labeled(page, t("Срок действия", "Duration"));
    let save = t("Сохранить", "Save");
    let remove = t("Снять лимиты", "Remove limits");
    scope.set_selected(index("flowctl run Preset").unwrap());
    assert_eq!(rate.text().as_str(), "13000");
    rate.set_text("14000");
    ui.snapshot.borrow_mut()["group_limits"]["Preset"]["rate"] = json!(16000);
    ui.refresh("status");
    assert_eq!(rate.text().as_str(), "14000");
    assert!(!find_button(page, save).is_sensitive());
    assert!(!find_button(page, remove).is_sensitive());
    click(page, t("Отменить правки", "Discard edits"));
    assert_eq!(rate.text().as_str(), "16000");
    ui.snapshot.borrow_mut()["capabilities"]["launch_groups"] = false.into();
    ui.refresh("status");
    assert!(!find_button(page, save).is_sensitive());
    assert!(find_button(page, remove).is_sensitive());
    ui.snapshot.borrow_mut()["capabilities"]["launch_groups"] = true.into();
    ui.refresh("status");
    scope.set_selected(index(manual).unwrap());
    let name: gtk::Entry = labeled(page, t("Имя группы запуска", "Launch group name"));
    assert!(contains_focus(&name));
    name.set_text(" Work-1");
    click(page, t("Открыть лимиты группы", "Open group limits"));
    assert_eq!(
        ui.notice.text().as_str(),
        messages::error("invalid_launch_group")
    );
    assert!(!ui.pending.get() && contains_focus(&name));
    name.set_text("Work-1");
    name.emit_by_name::<()>("activate", &[]);
    let work = index("flowctl run Work-1").unwrap();
    assert_eq!(scope.selected(), work);
    assert!(contains_focus(&rate));
    rate.set_text("10000");
    upload.set_text("20000");
    quota.set_text("1048576");
    period.set_selected(1);
    duration.set_selected(3);
    scope.set_selected(1);
    let path: gtk::Entry = labeled(
        page,
        t(
            "Абсолютный путь к исполняемому файлу",
            "Absolute executable path",
        ),
    );
    path.set_text("/opt/Work-1");
    click(page, t("Открыть лимиты приложения", "Open app limits"));
    let app = scope.selected();
    assert_ne!(app, work);
    assert_eq!(rate.text().as_str(), "0");
    rate.set_text("30000");
    scope.set_selected(0);
    assert_eq!(rate.text().as_str(), "0");
    scope.set_selected(work);
    assert_eq!(rate.text().as_str(), "10000");
    assert_eq!(upload.text().as_str(), "20000");
    assert_eq!(quota.text().as_str(), "1048576");
    assert_eq!(period.selected(), 1);
    assert_eq!(duration.selected(), 3);
    ui.snapshot.replace(initial);
    ui.refresh("status");
    if supported {
        click(page, save);
        until(|| {
            !ui.pending.get() && ui.snapshot.borrow()["group_limits"]["Work-1"]["rate"] == 10000
        });
        let saved = ui.snapshot.borrow()["group_limits"]["Work-1"].clone();
        assert_eq!(saved["upload_rate"], 20000);
        assert_eq!(saved["quota"], 1048576);
        assert_eq!(saved["period"], "month");
        assert!(num(&saved["expires"]) > 0);
        assert_eq!(duration.selected(), 0);
        assert!(network::has_proxy_limits(&ui.snapshot.borrow()));
        scope.set_selected(app);
        assert_eq!(rate.text().as_str(), "30000");
        scope.set_selected(work);
        click(page, remove);
        until(|| !ui.pending.get() && !network::has_proxy_limits(&ui.snapshot.borrow()));
        assert_eq!(upload.text().as_str(), "0");
    } else {
        assert!(!find_button(page, save).is_sensitive());
    }
    scope.set_selected(0);
}

#[test]
fn server_resolution_and_mode_errors() {
    let mut s = json!({
        "profiles":[{"name":"First","id":"a"},{"name":"Second","id":"b"}],
        "selected":1,
        "policy":{"fallback":"proxy","rules":[]},
        "capabilities":{"budget":true,"engine":true,"tunnel":true,
            "proxy_error":"rule_server_missing","tunnel_error":"tunnel_unsupported_rule"}
    });
    assert_eq!(rules::server_name(&s, &Value::Null), "Second");
    assert_eq!(rules::server_name(&s, &json!("a")), "First");
    assert_eq!(
        rules::server_name(&s, &json!("stale")),
        t("Сервер недоступен", "Server unavailable")
    );
    assert_eq!(
        vpn::unavailable(&s, Mode::Proxy),
        Some("rule_server_missing")
    );
    assert_eq!(
        vpn::unavailable(&s, Mode::Tunnel),
        Some("tunnel_unsupported_rule")
    );
    s["capabilities"]["proxy_error"] = Value::Null;
    assert_eq!(vpn::unavailable(&s, Mode::Proxy), None);
    s["capabilities"]["tunnel_error"] = Value::Null;
    s["policy"]["rules"] = json!([{"action":"proxy","server":"a"}]);
    assert_eq!(
        vpn::unavailable(&s, Mode::Tunnel),
        Some("tunnel_unsupported_rule")
    );
}

fn managed_selection_session(ui: &Ui, vpn: &gtk::Widget) {
    let restored = vpn::Selection::new();
    restored.initialize(&json!({"phase":"tunnel","mode":"tunnel","managed":true}));
    let next = restored.request(&managed_fixture(), true).unwrap();
    assert_eq!(next["mode"], "tunnel");
    assert!(next.get("managed").is_none());
    // Keep the real catalog and revision. Only simulate capabilities, and
    // dismiss both warnings without accepting any network operation.
    let original = ui.snapshot.borrow().clone();
    ui.snapshot.borrow_mut()["capabilities"] = managed_fixture()["capabilities"].clone();
    ui.snapshot.borrow_mut()["ipc"] = managed_fixture()["ipc"].clone();
    ui.clock.record(&ui.snapshot.borrow(), vpn::Stamp::now());
    ui.refresh("status");
    let checkbox = |name: &str| {
        children::<gtk::CheckButton>(vpn)
            .into_iter()
            .find(|b| b.label().as_deref() == Some(name))
            .unwrap()
    };
    let tunnel = checkbox(t("Системный туннель", "System tunnel"));
    let managed = checkbox(t("Контроль интернет-трафика", "Internet traffic control"));
    let check_expiry = |name: &str| {
        let button = find_button(vpn, name);
        assert!(button.is_sensitive());
        ui.clock.lost();
        ui.refresh_live("clock");
        assert!(!button.is_sensitive());
        assert!(children::<Label>(vpn).iter().any(|label| {
            label.is_mapped()
                && label.text().as_str() == t("Состояние VPN неизвестно", "VPN status unknown")
        }));
        ui.clock.record(&ui.snapshot.borrow(), vpn::Stamp::now());
        ui.refresh_live("clock");
        assert!(button.is_sensitive());
    };
    assert!(!managed.is_active());
    check_expiry(t("Включить прокси", "Start proxy"));
    tunnel.set_active(true);
    check_expiry(t("Включить туннель…", "Start tunnel…"));
    assert!(managed.is_sensitive() && !managed.is_active());
    let request = || ui.selection.request(&ui.snapshot.borrow(), true);
    assert!(request().unwrap().get("managed").is_none());
    managed.set_active(true);
    let action = t("Включить с контролем…", "Start with traffic control…");
    ui.clock.lost();
    ui.refresh_live("clock");
    assert!(managed.is_active() && !find_button(vpn, action).is_sensitive());
    ui.clock.record(&ui.snapshot.borrow(), vpn::Stamp::now());
    ui.refresh_live("clock");
    for key in ["vpn", "panel"] {
        ui.open(key);
        let view = ui.stack.visible_child().unwrap();
        assert_eq!(request().unwrap()["managed"], true);
        click(&view, action);
        let dialog = gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|w| w.downcast::<adw::MessageDialog>().ok())
            .find(|d| {
                d.is_visible()
                    && d.transient_for().as_ref() == Some(ui.window.upcast_ref::<gtk::Window>())
            })
            .unwrap();
        assert!(children::<Label>(dialog.upcast_ref())
            .iter()
            .any(|l| l.text().contains(t("доступом к консоли", "console access"))));
        dialog.close();
        assert!(!ui.pending.get());
    }
    ui.open("vpn");
    ui.snapshot.borrow_mut()["capabilities"]["managed_tunnel"] = false.into();
    ui.refresh("status");
    assert!(managed.is_active() && managed.is_sensitive());
    assert!(!find_button(vpn, action).is_sensitive() && request().is_err());
    tunnel.set_active(false);
    assert!(!managed.is_active() && !managed.is_visible());
    tunnel.set_active(true);
    assert!(!managed.is_sensitive());
    assert!(request().unwrap().get("managed").is_none());
    tunnel.set_active(false);
    assert_eq!(request().unwrap()["mode"], "proxy");
    ui.snapshot.replace(original);
    ui.refresh("status");
}

fn wait_archive(page: &gtk::Widget, title: &str) {
    until_with(
        || {
            children::<Label>(page).iter().any(|label| {
                label.is_mapped()
                    && label.text().starts_with(title)
                    && label
                        .text()
                        .contains(t("Выбранный период:", "Selected period:"))
            })
        },
        || format!("archive: {title}"),
    );
}

fn traffic_session(ui: &Ui) -> (gtk::Widget, gtk::DropDown, gtk::Entry) {
    let history = page(ui, "history");
    let names = network::period_names();
    let extended = ui.snapshot.borrow()["capabilities"]["history_range"] == true;
    let select = |index: usize| {
        let toggle = children::<gtk::ToggleButton>(&history)
            .into_iter()
            .find(|b| b.label().as_deref() == Some(names[index]))
            .unwrap();
        if ui.period.is_mapped() {
            ui.period.set_selected(index as u32);
        } else {
            toggle.set_active(true);
        }
        assert!(toggle.is_active());
        assert_eq!(ui.period.selected(), index as u32);
    };
    if extended {
        wait_archive(
            &history,
            &format!("{} · {}", t("Все интерфейсы", "All interfaces"), names[1]),
        );
    }
    let source = labeled::<gtk::DropDown>(&history, t("Источник", "Source"));
    let interface = labeled::<gtk::Entry>(
        &history,
        t("Интерфейс (пусто — все)", "Interface (empty for all)"),
    );
    interface.set_text("lo");
    let filtered = |index: usize| {
        wait_archive(
            &history,
            &format!("{} · lo · {}", t("Интерфейс", "Interface"), names[index]),
        );
    };
    for index in [3, 0, 1, 2, 3] {
        select(index);
    }
    filtered(3);
    assert_eq!(interface.text().as_str(), "lo");
    if extended {
        select(2);
        filtered(2);
    }
    select(4);
    for name in [t("15 мин", "15 min"), t("Час", "Hour"), t("24 ч", "24 h")] {
        click(&history, name);
        filtered(4);
    }
    if extended {
        click(&history, t("Вчера", "Yesterday"));
        filtered(4);
        let start = labeled::<gtk::Entry>(&history, t("Начало", "Start"));
        let end = labeled::<gtk::Entry>(&history, t("Конец (не включая)", "End (exclusive)"));
        assert!(start.text().ends_with(" 00:00") && end.text().ends_with(" 00:00"));
        let valid = start.text();
        start.set_text(&end.text());
        click(&history, t("Показать историю", "Load history"));
        assert!(children::<Label>(&history)
            .iter()
            .any(|l| l.is_mapped() && l.text().contains(t("позже начала", "after the start"))));
        start.set_text(&valid);
        start.emit_by_name::<()>("activate", &[]);
        filtered(4);
        select(0);
        select(4);
        assert_eq!(start.text(), valid);
        filtered(4);
    }
    assert!(ui.snapshot.borrow()["history"].is_null());
    (history, source, interface)
}

#[test]
#[ignore = "requires a disposable offline container, private flowd, and a display"]
fn session_survives_the_window() {
    assert!(Path::new("/.dockerenv").exists() && flow_protocol::uid() != 0);
    assert!(std::fs::read_dir("/sys/class/net")
        .unwrap()
        .all(|i| i.unwrap().file_name() == "lo"));
    let dir = flow_protocol::runtime_dir().unwrap();
    assert!(!dir.exists(), "test requires a fresh runtime");
    let mut service = Command::new("/usr/libexec/flow/flowd").spawn().unwrap();
    until(|| dir.join("control.sock").exists());
    adw::init().unwrap();
    let app = adw::Application::builder()
        .application_id("io.flowvpn.Flow.Test")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let ui = build(&app, false, false);
    until(|| ui.snapshot.borrow()["phase"] == "offline");
    keyboard_session(&app, &ui);
    let vpn = page(&ui, "vpn");
    let secret: gtk::PasswordEntry = labeled(
        &vpn,
        t("Профиль или ссылка сервера", "Profile or server link"),
    );
    labeled::<gtk::PasswordEntry>(&vpn, t("Ссылка подписки", "Subscription URL"));
    labeled::<gtk::SpinButton>(&vpn, t("Порт прокси", "Proxy port"));
    secret.set_text("socks5://127.0.0.1:41323#Local");
    click(&vpn, t("Импортировать", "Import"));
    until(|| {
        ui.snapshot.borrow()["profiles"]
            .as_array()
            .is_some_and(|p| p.len() == 1)
    });
    assert!(secret.text().is_empty());
    ui.request(json!({"op":"import","remember":false,
        "text":"socks5://127.0.0.1:41323#Local\nsocks5://127.0.0.1:41324#Other"}));
    until(|| list(&ui.snapshot.borrow()["profiles"]).len() == 2);
    let target = ui.snapshot.borrow()["profiles"][1]["id"].clone();
    let target_name = text(&ui.snapshot.borrow()["profiles"][1]["name"]).to_owned();
    assert!(target.is_string());
    assert!(!target_name.is_empty());
    managed_selection_session(&ui, &vpn);
    let limits = page(&ui, "limits");
    let download: gtk::Entry = labeled(&limits, t("Приём, байт/с", "Download, bytes/s"));
    let upload: gtk::Entry = labeled(&limits, t("Отдача, байт/с", "Upload, bytes/s"));
    let quota: gtk::Entry = labeled(&limits, t("Квота, байт", "Quota, bytes"));
    let period: gtk::DropDown = labeled(&limits, t("Период квоты", "Quota period"));
    let duration: gtk::DropDown = labeled(&limits, t("Срок действия", "Duration"));
    let scope: gtk::DropDown = labeled(&limits, t("Область действия", "Limit scope"));
    assert!(gtk::prelude::WidgetExt::is_visible(&upload) && period.is_visible());
    download.set_text("10000");
    upload.set_text("20000");
    quota.set_text("1048576");
    period.set_selected(1);
    duration.set_selected(3);
    let capabilities = ui.snapshot.borrow()["capabilities"].clone();
    assert!(upload.grab_focus());
    {
        let mut snapshot = ui.snapshot.borrow_mut();
        let caps = snapshot["capabilities"].as_object_mut().unwrap();
        caps.remove("upload_rate");
        caps.remove("limit_periods");
    }
    ui.refresh("status");
    assert!(!gtk::prelude::WidgetExt::is_visible(&upload) && !period.is_visible());
    assert!(contains_focus(&download));
    ui.snapshot.borrow_mut()["capabilities"] = capabilities;
    ui.refresh("status");
    assert!(gtk::prelude::WidgetExt::is_visible(&upload) && period.is_visible());
    scope.set_selected(1);
    scope.set_selected(0);
    assert_eq!(upload.text().as_str(), "20000");
    assert_eq!(period.selected(), 1);
    assert_eq!(duration.selected(), 3);
    click(&limits, t("Сохранить", "Save"));
    until(|| ui.snapshot.borrow()["limit"]["rate"] == 10000);
    let saved = ui.snapshot.borrow()["limit"].clone();
    assert_eq!(saved["upload_rate"], 20000);
    assert_eq!(saved["period"], "month");
    assert_eq!(saved["quota"], 1048576);
    assert!(num(&saved["expires"]) > 0);
    assert_eq!(duration.selected(), 0);
    period.set_selected(0);
    click(&limits, t("Сохранить", "Save"));
    until(|| ui.snapshot.borrow()["limit"]["period"] == "day");
    assert_eq!(ui.snapshot.borrow()["limit"]["expires"], saved["expires"]);
    click(&limits, t("Снять лимиты", "Remove limits"));
    until(|| !ui.pending.get() && !network::has_proxy_limits(&ui.snapshot.borrow()));
    assert_eq!(upload.text().as_str(), "0");
    group_limit_session(&ui, &limits);
    download.set_text("10000");
    click(&limits, t("Сохранить", "Save"));
    until(|| ui.snapshot.borrow()["limit"]["rate"] == 10000);
    let rules = page(&ui, "rules");
    click(&rules, t("Добавить правило", "Add rule"));
    let entries = children::<gtk::Entry>(&rules);
    entries.first().unwrap().set_text("example.com");
    rule_server(&rules).set_selected(2);
    let host = children::<Label>(&rules)
        .into_iter()
        .filter(|l| l.text().as_str() == t("Домен", "Domain"))
        .filter_map(|l| l.mnemonic_widget()?.downcast::<gtk::Entry>().ok())
        .next_back()
        .unwrap();
    host.set_text("example.com");
    let group: gtk::Entry = labeled(
        &rules,
        t("Группа запуска (необязательно)", "Launch group (optional)"),
    );
    let query_group: gtk::Entry = labeled(
        &rules,
        t(
            "Группа запуска для прогноза (необязательно)",
            "Preview launch group (optional)",
        ),
    );
    group.set_text("bad group");
    click(&rules, t("Сохранить правила", "Save rules"));
    assert!(!ui.pending.get());
    assert_eq!(
        ui.notice.text().as_str(),
        messages::error("invalid_launch_group")
    );
    group.set_text("Work-1");
    query_group.set_text("Work-1");
    let supported = ui.snapshot.borrow()["capabilities"]["launch_groups"].clone();
    ui.snapshot.borrow_mut()["capabilities"]["launch_groups"] = false.into();
    ui.refresh("status");
    click(&rules, t("Сохранить правила", "Save rules"));
    assert!(!ui.pending.get());
    assert_eq!(
        ui.notice.text().as_str(),
        messages::error("launch_groups_unavailable")
    );
    assert_eq!(group.text().as_str(), "Work-1");
    assert_eq!(query_group.text().as_str(), "Work-1");
    group.set_text("");
    click(&rules, t("Показать прогноз", "Preview route"));
    assert!(!ui.pending.get());
    assert!(children::<Label>(&rules).iter().any(|l| {
        l.text().as_str() == messages::error("launch_groups_unavailable")
            && l.has_css_class("heading")
    }));
    group.set_text("Work-1");
    ui.snapshot.borrow_mut()["capabilities"]["launch_groups"] = supported.clone();
    ui.refresh("status");
    if supported == true {
        query_group.set_text("work-1");
        click(&rules, t("Показать прогноз", "Preview route"));
        until(|| ui.snapshot.borrow()["decision"]["kind"] == "default");
        query_group.set_text("Work-1");
        click(&rules, t("Показать прогноз", "Preview route"));
        until(|| ui.snapshot.borrow()["decision"]["server"] == target);
    }
    group.set_text("");
    query_group.set_text("");
    click(&rules, t("Показать прогноз", "Preview route"));
    until(|| !ui.pending.get() && ui.snapshot.borrow()["decision"]["server"] == target);
    assert!(children::<Label>(&rules)
        .iter()
        .any(|l| l.text().contains(target_name.as_str())
            && l.text().contains(t("Прогноз:", "Preview:"))));
    click(&rules, t("Сохранить правила", "Save rules"));
    until(|| ui.snapshot.borrow()["policy"]["rules"][0]["server"] == target);
    assert!(ui.snapshot.borrow()["policy"]["rules"][0]
        .get("launch_group")
        .is_none());
    let picker = rule_server(&rules);
    assert_eq!(picker.selected(), 2);
    // Same name and position, new identity: no implicit reassignment.
    ui.snapshot.borrow_mut()["profiles"][1]["id"] = json!("replacement");
    ui.refresh("status");
    assert_eq!(picker.selected(), 0);
    assert_eq!(picker.model().unwrap().n_items(), 4);
    assert!(children::<Label>(&rules)
        .iter()
        .any(|l| l.text().as_str() == messages::error("rule_server_missing")));
    ui.snapshot.borrow_mut()["profiles"][1]["id"] = target.clone();
    ui.refresh("status");
    assert_eq!(picker.selected(), 2);
    picker.set_selected(0);
    page(&ui, "panel");
    let rules = page(&ui, "rules");
    assert_eq!(rule_server(&rules).selected(), 0);
    click(&rules, t("Сохранить правила", "Save rules"));
    until(|| {
        ui.snapshot.borrow()["policy"]["rules"][0]
            .get("server")
            .is_none()
    });
    rule_server(&rules).set_selected(2);
    click(&rules, t("Сохранить правила", "Save rules"));
    until(|| ui.snapshot.borrow()["policy"]["rules"][0]["server"] == target);
    transfer_session(&ui, &rules, &dir, &target);
    click(&page(&ui, "panel"), t("Включить прокси", "Start proxy"));
    until(|| ui.snapshot.borrow()["phase"] == "proxy");
    let id = ui.snapshot.borrow()["session"].clone();
    shortcut(&app, &ui, "<Control>w", "win.close");
    until(|| !ui.window.is_visible());
    let standalone = build(&app, true, false);
    until(|| standalone.snapshot.borrow()["phase"] == "proxy");
    assert!(escape(&standalone));
    until(|| !standalone.window.is_visible());
    let next = build(&app, true, false);
    until(|| next.snapshot.borrow()["phase"] == "proxy");
    assert_eq!(next.snapshot.borrow()["session"], id);
    click(&page(&next, "panel"), t("Отключить прокси", "Stop proxy"));
    until(|| next.snapshot.borrow()["phase"] == "offline");
    let (history, source, interface) = traffic_session(&next);
    let settings = page(&next, "settings");
    let motion: gtk::DropDown = labeled(
        &settings,
        t("Движение в этом окне", "Motion in this window"),
    );
    let transition = next.stack.transition_type();
    assert_eq!(motion.selected(), 0);
    motion.set_selected(1);
    assert!(next.window.has_css_class("flow-reduced-motion"));
    assert_eq!(next.stack.transition_type(), gtk::StackTransitionType::None);
    motion.set_selected(0);
    assert!(!next.window.has_css_class("flow-reduced-motion"));
    assert_eq!(next.stack.transition_type(), transition);
    assert_eq!(next.snapshot.borrow()["archive_apps"], false);
    click(
        &settings,
        t("Включить историю приложений", "Enable app history"),
    );
    until(|| next.snapshot.borrow()["archive_apps"] == true);
    click(
        &settings,
        t("Отключить историю приложений", "Disable app history"),
    );
    until(|| next.snapshot.borrow()["archive_apps"] == false);
    // A verified live executable need not have an archived sample yet.
    let saved = next.snapshot.borrow().clone();
    {
        let mut s = next.snapshot.borrow_mut();
        s["phase"] = json!("proxy");
        s["monitor"] = true.into();
        s["capabilities"]["apps"] = true.into();
        s["session"] = json!(17);
        s["generation"] = json!(3);
        s["applied_revision"] = s["revision"].clone();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        s["last_check"] = json!({"session":17,"generation":3,"observed_at":now,"valid_for_seconds":60,
            "applied_revision":s["applied_revision"],"stage":"https","http":503,"host":"private.example"});
        s["applications"] = json!({
            "/opt/example":{"connections":1,"rx":10,"tx":20,"last_rule":1,
                "last_action":"proxy","last_outcome":"accepted","last_generation":3,"last_at":now},
            "/opt/other":{"connections":1,"rx":40}
        });
    }
    next.clock
        .record(&next.snapshot.borrow(), vpn::Stamp::now());
    next.refresh("status");
    next.open("monitor");
    let monitor = next.stack.visible_child().unwrap();
    let selected: gtk::DropDown = labeled(&monitor, t("Приложение", "Application"));
    assert_eq!(selected.selected(), 0);
    selected.set_selected(1);
    next.snapshot.borrow_mut()["applications"]["/opt/example"]["tx"] = json!(50);
    next.refresh("status");
    assert_eq!(selected.selected(), 0);
    assert!(children::<Label>(&monitor)
        .iter()
        .any(|l| l.text().as_str() == "/opt/example"));
    let proxy = next.snapshot.borrow().clone();
    {
        let mut s = next.snapshot.borrow_mut();
        s["phase"] = json!("tunnel");
        s["mode"] = json!("tunnel");
        s["managed"] = true.into();
        s["generation"] = json!(0);
    }
    next.refresh("status");
    assert!(!selected.is_sensitive());
    next.snapshot.borrow_mut()["generation"] = json!(3);
    next.refresh("status");
    assert!(selected.is_sensitive());
    let archive = find_button(&monitor, t("История", "History"));
    assert!(!archive.is_visible() && !archive.is_sensitive());
    archive.emit_clicked();
    assert_eq!(next.stack.visible_child_name().as_deref(), Some("traffic"));
    assert_eq!(next.period.selected(), 0);
    assert!(children::<Label>(&monitor).iter().any(|l| {
        l.is_mapped()
            && l.text()
                .contains(t("допущенные к передаче", "admitted TCP"))
    }));
    next.clock.lost();
    next.refresh_live("clock");
    assert!(!selected.is_mapped());
    next.clock
        .record(&next.snapshot.borrow(), vpn::Stamp::now());
    next.refresh_live("clock");
    assert!(selected.is_mapped());
    click(&monitor, t("Лимиты", "Limits"));
    assert_eq!(next.stack.visible_child_name().as_deref(), Some("limits"));
    let limits = next.stack.visible_child().unwrap();
    assert!(children::<Label>(&limits)
        .iter()
        .any(|l| l.is_mapped() && l.text().as_str() == "/opt/example"));
    assert!(!find_button(&limits, t("Сохранить", "Save")).is_sensitive());
    next.open("monitor");
    click(&monitor, t("Диагностика", "Diagnostics"));
    assert_eq!(next.stack.visible_child_name().as_deref(), Some("check"));
    let check = next.stack.visible_child().unwrap();
    assert!(children::<Label>(&check).iter().any(|label| {
        let text = label.text();
        text.contains("HTTP 503") && text.contains("curl") && !text.contains("private.example")
    }));
    assert!(children::<Label>(&check)
        .iter()
        .any(|l| l.text().as_str() == "/opt/example"));
    assert!(!next.pending.get());
    click(&check, t("Открыть правило 2", "Open rule 2"));
    assert_eq!(next.stack.visible_child_name().as_deref(), Some("rules"));
    let rules = next.stack.visible_child().unwrap();
    let expanded = children::<gtk::Expander>(&rules)
        .into_iter()
        .filter(|e| e.label().as_deref() == Some(t("Условия и действие", "Conditions and action")))
        .nth(1)
        .unwrap();
    assert!(expanded.is_expanded());
    next.snapshot.replace(proxy);
    next.refresh("status");
    next.open("monitor");
    click(&monitor, t("История", "History"));
    assert_eq!(next.stack.visible_child_name().as_deref(), Some("traffic"));
    assert_ne!(next.period.selected(), 0);
    assert_eq!(source.selected(), 1);
    let app = children::<Label>(&history)
        .into_iter()
        .find(|l| l.is_mapped() && l.text().as_str() == t("Приложение", "Application"))
        .unwrap()
        .mnemonic_widget()
        .unwrap()
        .downcast::<gtk::DropDown>()
        .unwrap();
    assert_ne!(app.selected(), 0);
    next.snapshot.replace(saved);
    next.refresh("status");
    let title = format!("{} · /opt/example", t("Локальный прокси", "Local proxy"));
    wait_archive(&history, &title);
    next.period.set_selected(3);
    wait_archive(&history, &title);
    assert!(children::<Label>(&history)
        .iter()
        .any(|l| l.text().contains("/opt/example")));
    source.set_selected(0);
    assert_eq!(interface.text().as_str(), "lo");
    page(&next, "settings");
    click(&settings, t("Остановить сбор данных", "Stop monitoring"));
    until(|| next.snapshot.borrow()["monitor"] == false);
    next.window.close();
    service.kill().unwrap();
    service.wait().unwrap();
}

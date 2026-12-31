use super::*;
use std::cmp::Reverse;

fn total(data: &Value) -> u128 {
    u128::from(num(&data["rx"])) + u128::from(num(&data["tx"]))
}

fn ranking(s: &Value) -> Vec<String> {
    let mut ranked: Vec<_> = s["applications"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(path, data)| valid_executable(path) && data.is_object())
        .map(|(path, data)| (Reverse(total(data)), path))
        .collect();
    // Full paths break ties, including executables with identical basenames.
    ranked.sort_unstable();
    ranked.into_iter().map(|(_, path)| path.clone()).collect()
}

fn short_name(path: &str) -> String {
    path.rsplit('/')
        .next()
        .unwrap_or_default()
        .chars()
        .take(32)
        .collect()
}

fn managed_session(s: &Value) -> bool {
    s["managed"] == true
        && (s["phase"] == "tunnel" || (s["phase"] == "unverified" && s["mode"] == "tunnel"))
}

fn has_session(s: &Value) -> bool {
    s["phase"] == "proxy" || (managed_session(s) && num(&s["generation"]) != 0)
}

fn offers_history(s: &Value) -> bool {
    s["phase"] == "proxy" && s["managed"] != true && s["capabilities"]["payload_history"] == true
}

// Only use a single status snapshot. Session totals and interface counters
// have different scopes and cannot serve as a baseline for these rates.
fn rate_sample(s: &Value, fresh: bool, confirmed: bool) -> Option<&Value> {
    let proxy = s["phase"] == "proxy" && s["managed"] != true;
    let tunnel = s["phase"] == "tunnel" && managed_session(s) && confirmed;
    if !fresh
        || !has_session(s)
        || !(proxy || tunnel)
        || num(&s["session"]) == 0
        || s["monitor"] != true
        || s["ipc"]["major"] != 1
        || num(&s["ipc"]["minor"]) < 5
    {
        return None;
    }
    s.get("application_rates").filter(|row| row.is_object())
}

fn rates(row: &Value) -> Option<[u64; 2]> {
    Some([row["rx_per_sec"].as_u64()?, row["tx_per_sec"].as_u64()?])
}

fn rate_pair([rx, tx]: [u64; 2]) -> String {
    format!("↓ {}   ↑ {}", speed(Some(rx)), speed(Some(tx)))
}

fn activity(s: &Value, sample: Option<&Value>) -> String {
    let Some(rows) = sample.and_then(Value::as_object) else {
        return String::new();
    };
    let mut ranked = Vec::with_capacity(4);
    let mut active = 0;
    let mut unknown = None;
    let mut measured = false;
    for (path, row) in rows {
        let Some(pair @ [rx, tx]) = rates(row) else {
            continue;
        };
        if path.is_empty() {
            if rx > 0 || tx > 0 {
                unknown = Some(pair);
            }
            continue;
        }
        if live(s, path).is_none() {
            continue;
        }
        measured = true;
        if rx > 0 || tx > 0 {
            active += 1;
            let item = (Reverse(u128::from(rx) + u128::from(tx)), path, pair);
            let index = ranked.partition_point(|other| other < &item);
            if index < 3 {
                ranked.insert(index, item);
                ranked.truncate(3);
            }
        }
    }
    if !measured && unknown.is_none() {
        return String::new();
    }
    let mut lines = vec![format!(
        "{} · {} · {}\n↓ {}   ↑ {}",
        t("Активные приложения", "Active apps"),
        active,
        t("Последний отсчёт", "Last sample"),
        t("Приём", "Download"),
        t("Отдача", "Upload")
    )];
    for (i, (_, path, pair)) in ranked.into_iter().enumerate() {
        lines.push(format!(
            "{}. {} · {}",
            i + 1,
            short_name(path),
            rate_pair(pair)
        ));
    }
    if let Some(pair) = unknown {
        lines.push(format!(
            "{} · {}",
            t("Приложение неизвестно", "Unknown app"),
            rate_pair(pair)
        ));
    }
    lines.join("\n")
}

fn selected_rate(s: &Value, sample: Option<&Value>, path: &str) -> String {
    if live(s, path).is_none() {
        return String::new();
    }
    let Some(pair) = sample.and_then(|rows| rows.get(path)).and_then(rates) else {
        return t("Нет свежего замера скорости.", "No recent speed sample.").into();
    };
    format!(
        "{} · {}",
        t("Последний отсчёт", "Last sample"),
        rate_pair(pair)
    )
}

fn summary(s: &Value, paths: &[String]) -> String {
    if s["monitor"] == false {
        return t("Сбор данных выключен.", "Monitoring is off.").into();
    }
    if managed_session(s) && num(&s["generation"]) == 0 {
        return t("Ждём данных от туннеля.", "Waiting for tunnel data.").into();
    }
    if !has_session(s) {
        if vpn::managed_supported(s) {
            return t(
                "Статистика доступна в локальном прокси и в туннеле с контролем трафика.",
                "Session statistics are available for the local proxy and tunnels with traffic control.",
            ).into();
        }
        return t(
            "Включите локальный прокси, чтобы увидеть статистику сеанса.",
            "Start the local proxy to see session statistics.",
        )
        .into();
    }
    let mut lines = Vec::new();
    if !paths.is_empty() {
        lines.push(format!(
            "{} · {}",
            t("По объёму за сеанс", "By session volume"),
            paths.len()
        ));
        for (i, path) in paths.iter().take(3).enumerate() {
            lines.push(format!(
                "{}. {} · {}",
                i + 1,
                short_name(path),
                format_bytes(total(&s["applications"][path.as_str()]))
            ));
        }
    } else if s["applications"].as_object().is_none_or(|a| a.is_empty()) {
        lines.push(if managed_session(s) {
            t("Пока нет данных о приложениях.", "No app data yet.").into()
        } else {
            t(
                "Пока нет соединений через прокси.",
                "No proxy connections yet.",
            )
            .into()
        });
    }
    if let Some(unknown) = s["applications"].get("") {
        lines.push(format!(
            "{} · {}",
            t("Приложение неизвестно", "Unknown app"),
            volume(unknown)
        ));
    }
    if s["capabilities"]["apps"] != true {
        lines.push(
            t(
                "Правила приложений недоступны: служба не определяет владельца соединения.",
                "App rules unavailable: the service cannot identify connection owners.",
            )
            .into(),
        );
    } else if managed_session(s) && s["app_identity_missing"] == true {
        lines.push(
            t(
                "Для части соединений не удалось подтвердить приложение. Проверьте состояние туннеля в разделе VPN.",
                "Some app identities could not be verified. Check tunnel status under VPN.",
            )
            .into(),
        );
    } else if s["app_identity_missing"] == true {
        lines.push(t("Для части соединений приложение неизвестно. Прокси блокирует их при активном лимите приложения или неопределённом решении правил.",
            "Some connection owners are unknown. The proxy blocks these connections if any app limit is active or the rules cannot determine an action.").into());
    }
    lines.join("\n")
}

pub(super) fn live<'a>(s: &'a Value, path: &str) -> Option<&'a Value> {
    if !has_session(s) || s["monitor"] != true || !valid_executable(path) {
        return None;
    }
    s["applications"].get(path).filter(|data| data.is_object())
}

pub(super) fn rule_index(s: &Value, data: &Value) -> Option<usize> {
    let i = usize::try_from(data["last_rule"].as_u64()?).ok()?;
    list(&s["policy"]["rules"]).get(i)?.as_object()?;
    Some(i)
}

pub(super) fn age(at: u64, now: u64) -> String {
    match now.checked_sub(at) {
        Some(seconds) if at != 0 && seconds < 60 => format!("{seconds} {}", t("с назад", "s ago")),
        Some(seconds) if at != 0 && seconds < 3600 => {
            format!("{} {}", seconds / 60, t("мин назад", "min ago"))
        }
        Some(_) if at != 0 => date(at),
        _ => "—".into(),
    }
}

pub(super) fn decision(s: &Value, data: &Value, now: u64) -> String {
    let action = match text(&data["last_action"]) {
        "proxy" if managed_session(s) => t("через туннель", "via tunnel"),
        "proxy" => t("через прокси", "proxy"),
        "direct" => t("напрямую", "direct"),
        "block" => t("блокировать", "block"),
        _ => "—",
    };
    let outcome = match text(&data["last_outcome"]) {
        "accepted" if managed_session(s) => {
            t("туннель принял запрос", "tunnel accepted the request")
        }
        "rejected" if managed_session(s) => {
            t("туннель отклонил запрос", "tunnel rejected the request")
        }
        "accepted" => t("прокси принял запрос", "proxy accepted the request"),
        "rejected" => t("прокси отклонил запрос", "proxy rejected the request"),
        "failed" => t("ошибка соединения", "connection failed"),
        _ => "—",
    };
    let rule = data["last_rule"]
        .as_u64()
        .map(|i| i.saturating_add(1).to_string())
        .unwrap_or_else(|| "—".into());
    let mut lines = vec![
        format!(
            "{}: {action} · {}: {rule}",
            t("Решение", "Decision"),
            t("Правило", "Rule")
        ),
        format!("{}: {outcome}", t("Результат", "Outcome")),
    ];
    if data["last_action"] == "proxy" {
        lines.push(format!(
            "{}: {}",
            t("Выбранный сервер", "Selected server"),
            rules::server_name(s, &data["last_server"])
        ));
    }
    let group = text(&data["last_group"]);
    if !group.is_empty() && rules::group_error(group, true).is_none() {
        lines.push(format!("{}: {group}", t("Группа запуска", "Launch group")));
    }
    let generation = num(&data["last_generation"]);
    let current = num(&s["generation"]);
    let mut when = format!(
        "{}: {}",
        t("Последний запрос", "Last request"),
        age(num(&data["last_at"]), now)
    );
    if generation != 0 {
        when.push_str(&format!(" · {} {generation}", t("поколение", "generation")));
        if current != 0 && generation != current {
            when.push_str(&format!(" ({} {current})", t("сейчас", "current")));
        }
    }
    lines.push(when);
    lines.join("\n")
}

pub(super) fn build(ui: &Rc<Ui>, page: &Column) {
    let stale = label(page, "");
    let panel = card(page, "");
    let view = panel.clone();
    ui.watch_live(move |s, _, _, trust| {
        let missing = managed_session(s) && !trust.fresh;
        view.set_visible(!missing);
        show(
            &stale,
            if missing {
                t(
                    "Нет свежих данных от flowd. Статистика приложений туннеля недоступна.",
                    "No recent status from flowd. Tunnel app statistics are unavailable.",
                )
            } else {
                ""
            },
        );
    });
    let heading = label(&panel, "");
    heading.add_css_class("heading");
    let scope = label(&panel, "");
    let active_apps = label(&panel, "");
    let top = label(&panel, "");
    let names = gtk::StringList::new(&[]);
    let picker = gtk::DropDown::new(Some(names.clone()), None::<gtk::Expression>);
    picker.set_enable_search(true);
    field(&panel, t("Приложение", "Application"), &picker);
    let path_label = label(&panel, "");
    path_label.set_selectable(true);
    path_label.update_property(&[gtk::accessible::Property::Description(t(
        "Путь к программе",
        "Executable path",
    ))]);
    let current_rate = label(&panel, "");
    let stats = label(&panel, "");
    stats.set_selectable(true);
    let note = label(&panel, "");
    note.add_css_class("caption");
    let primary = row();
    let secondary = row();
    for actions in [&primary, &secondary] {
        actions.set_homogeneous(true);
        panel.append(actions);
    }
    let check = button(&primary, t("Диагностика", "Diagnostics"));
    let draft = button(&primary, t("Правило", "Rule"));
    let limits = button(&secondary, t("Лимиты", "Limits"));
    let history = button(&secondary, t("История", "History"));
    let hint = label(&panel, "");
    let paths = Rc::new(RefCell::new(Vec::<String>::new()));
    let selected = {
        let paths = paths.clone();
        move |picker: &gtk::DropDown| paths.borrow().get(picker.selected() as usize).cloned()
    };
    // Clock ticks run even when the status stream has stopped. Refresh only
    // the two rate labels here; never rebuild the picker on a clock tick.
    let live_picker = picker.downgrade();
    let live_selected = selected.clone();
    let live_rate = current_rate.clone();
    ui.watch_live(move |s, _, _, trust| {
        let sample = rate_sample(s, trust.fresh, trust.confirmed);
        show(&active_apps, &activity(s, sample));
        let path = live_picker
            .upgrade()
            .and_then(|picker| live_selected(&picker));
        show(
            &live_rate,
            &selected_rate(s, sample, path.as_deref().unwrap_or_default()),
        );
    });
    for (action, page) in [
        (&draft, "rules"),
        (&limits, "limits"),
        (&history, "history"),
        (&check, "check"),
    ] {
        let selected = selected.clone();
        let picker = picker.downgrade();
        ui.click(action, move |ui| {
            let Some(picker) = picker.upgrade() else {
                return;
            };
            let Some(path) = selected(&picker) else {
                return;
            };
            let s = ui.snapshot.borrow();
            let Some(data) = live(&s, &path) else { return };
            if (managed_session(&s) && !ui.clock.trust(&s, vpn::Stamp::now()).fresh)
                || s["capabilities"]["apps"] != true
                || (page == "history" && !offers_history(&s))
                || (page == "limits" && !s["app_limits"].is_object())
            {
                return;
            }
            let matched = rule_index(&s, data);
            drop(s);
            if page == "rules" {
                if let Some(index) = matched {
                    ui.rule_target.replace(Some(index));
                    ui.open("rules");
                    ui.refresh("rule_target");
                    return;
                }
            }
            let (target, event) = match page {
                "check" => (&ui.check_target, "check_target"),
                "history" => (&ui.payload_target, "payload_target"),
                "limits" => (&ui.limit_target, "limit_target"),
                _ => (&ui.app_draft, "app_draft"),
            };
            target.replace(Some(path));
            if page == "history" {
                ui.refresh(event);
                ui.open("traffic");
                ui.period
                    .set_selected(if periods::supported(&ui.snapshot.borrow()) {
                        1
                    } else {
                        3
                    });
                return;
            }
            ui.open(page);
            ui.refresh(event);
        });
    }
    let rule_button = draft.clone();
    let rate_owner = Rc::downgrade(ui);
    let render = move |s: &Value, picker: &gtk::DropDown| {
        let path = selected(picker).unwrap_or_default();
        show(&path_label, &path);
        // The regular render follows watch_live and can change the selection
        // after a session change or a reorder. User selection also enters here.
        if let Some(ui) = rate_owner.upgrade() {
            let trust = ui.clock.trust(s, vpn::Stamp::now());
            let sample = rate_sample(s, trust.fresh, trust.confirmed);
            show(&current_rate, &selected_rate(s, sample, &path));
        }
        if let Some(data) = live(s, &path) {
            let title = rule_index(s, data)
                .map(|i| format!("{} {}", t("Правило", "Rule"), i + 1))
                .unwrap_or_else(|| t("Правило приложения", "App rule").into());
            if rule_button.label().as_deref() != Some(title.as_str()) {
                rule_button.set_label(&title);
            }
            show(
                &stats,
                &format!(
                    "{} · {}: {} · {}: {}\n{}",
                    volume(data),
                    t("Соединений", "Connections"),
                    num(&data["connections"]),
                    t("Отклонено", "Rejected"),
                    num(&data["rejected"]),
                    decision(s, data, unix_time())
                ),
            );
            show(
                &note,
                t(
                    "Решение правила и приём запроса не подтверждают IP-адрес выхода.",
                    "Neither a rule decision nor request acceptance confirms the exit IP.",
                ),
            );
        } else {
            show(&stats, "");
            show(&note, "");
        }
    };
    let updating = Rc::new(Cell::new(false));
    let guard = updating.clone();
    let owner = Rc::downgrade(ui);
    let draw = render.clone();
    picker.connect_selected_notify(move |picker| {
        if !guard.get() {
            if let Some(ui) = owner.upgrade() {
                draw(&ui.snapshot.borrow(), picker);
            }
        }
    });
    let session = Cell::new((None, false));
    ui.watch(move |s, _, busy| {
        let managed = managed_session(s);
        show(&heading, if managed {
            t("Приложения · туннель с контролем", "Apps · tunnel with traffic control")
        } else if s["phase"] == "proxy" {
            t("Приложения · локальный прокси", "Apps · local proxy")
        } else {
            t("Приложения за сеанс", "Apps this session")
        });
        show(&scope, if managed {
            t("Экспериментальный учёт: только полезные данные TCP и UDP, допущенные к передаче, даже если они не дошли. Заголовки IP, TCP и UDP, DNS и трафик служебного резолвера не учитываются.",
              "Experimental counters include admitted TCP and UDP payload, even if delivery fails. They exclude IP, TCP and UDP headers, DNS and internal resolver traffic.")
        } else if s["phase"] == "proxy" {
            t("Здесь только нагрузка, которую локальный прокси переслал за сеанс. Лимиты учитывают байты, допущенные к передаче, даже если соединение оборвалось.",
              "This view counts payload forwarded by the local proxy this session. Limits count bytes admitted for transfer, even if the connection drops.")
        } else { "" });
        let active = has_session(s) && s["monitor"] == true;
        let keys = if active { ranking(s) } else { Vec::new() };
        show(&top, &summary(s, &keys));
        let current = (s["session"].as_u64(), managed);
        let changed = session.replace(current) != current;
        if changed || *paths.borrow() != keys {
            let old = paths.borrow().get(picker.selected() as usize).cloned();
            let index = if changed {
                0
            } else {
                keys.iter()
                    .position(|k| Some(k) == old.as_ref())
                    .unwrap_or(0)
            };
            let labels: Vec<_> = keys
                .iter()
                .enumerate()
                .map(|(i, k)| format!("{}. {}", i + 1, short_name(k)))
                .collect();
            // Both GTK operations can synchronously notify selected.
            updating.set(true);
            paths.replace(keys);
            names.splice(
                0,
                names.n_items(),
                &labels.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            picker.set_selected(if labels.is_empty() {
                gtk::INVALID_LIST_POSITION
            } else {
                index as u32
            });
            updating.set(false);
        }
        render(s, &picker);
        let has_apps = !paths.borrow().is_empty();
        let available = has_apps && !busy && s["capabilities"]["apps"] == true;
        picker.set_sensitive(has_apps && !busy);
        primary.set_visible(has_apps);
        secondary.set_visible(has_apps);
        check.set_sensitive(available);
        draft.set_sensitive(available);
        limits.set_sensitive(available && s["app_limits"].is_object());
        history.set_visible(s["managed"] != true);
        history.set_sensitive(available && offers_history(s));
        if s["managed"] == true {
            show(&hint, t("История приложений хранит только данные локального прокси. Этот сеанс в неё не попадёт.",
                          "App history covers only the local proxy. This session is not archived."));
        } else {
            show(&hint, &archive_status(s));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sampled_proxy() -> Value {
        json!({
            "ipc":{"major":1,"minor":5},"phase":"proxy","session":7,"monitor":true,
            "capabilities":{"apps":true},"traffic":[{"rx_rate":999,"tx_rate":999}],
            "applications":{
                "/opt/idle":{"rx":1024,"tx":0},
                "/opt/up":{"rx":1,"tx":5},
                "/opt/down":{"rx":3,"tx":4}
            },
            "application_rates":{
                "/opt/idle":{"rx_per_sec":0,"tx_per_sec":0},
                "/opt/up":{"rx_per_sec":0,"tx_per_sec":5},
                "/opt/down":{"rx_per_sec":3,"tx_per_sec":0},
                "":{"rx_per_sec":11,"tx_per_sec":0}
            }
        })
    }

    #[test]
    fn activity_and_volume_are_independent() {
        let s = sampled_proxy();
        let sample = rate_sample(&s, true, false);
        let lines = activity(&s, sample);
        assert!(lines.starts_with(&format!("{} · 2", t("Активные приложения", "Active apps"))));
        assert!(lines.contains("1. up · ↓ 0 B/s   ↑ 5 B/s"));
        assert!(lines.contains("2. down · ↓ 3 B/s   ↑ 0 B/s"));
        assert!(lines.contains(t("Приложение неизвестно", "Unknown app")));
        assert!(!lines.contains("idle") && !lines.contains("999"));
        assert!(selected_rate(&s, sample, "/opt/idle").contains("↓ 0 B/s   ↑ 0 B/s"));
        assert!(selected_rate(&s, sample, "/opt/up").contains("↑ 5 B/s"));
        assert!(selected_rate(&s, sample, "").is_empty());
        assert_eq!(ranking(&s), ["/opt/idle", "/opt/down", "/opt/up"]);
        assert!(summary(&s, &ranking(&s)).contains("1. idle · 1.0 KiB"));
    }

    #[test]
    fn rates_require_fresh_status_and_the_current_scope() {
        let mut s = sampled_proxy();
        assert!(rate_sample(&s, false, true).is_none());
        for (field, value) in [
            ("phase", json!("offline")),
            ("monitor", json!(false)),
            ("ipc", json!({"major":1,"minor":4})),
            ("session", Value::Null),
            ("application_rates", Value::Null),
            ("managed", json!(true)),
        ] {
            let mut changed = s.clone();
            changed[field] = value;
            assert!(rate_sample(&changed, true, true).is_none(), "{field}");
        }
        s["phase"] = json!("tunnel");
        s["mode"] = json!("tunnel");
        s["managed"] = json!(true);
        assert!(rate_sample(&s, true, true).is_none());
        s["generation"] = json!(2);
        assert!(rate_sample(&s, true, true).is_some());
        assert!(rate_sample(&s, true, false).is_none());
        assert!(rate_sample(&s, false, true).is_none());
        s["phase"] = json!("unverified");
        assert!(rate_sample(&s, true, true).is_none());
        assert!(activity(&s, None).is_empty());
        assert!(!selected_rate(&s, None, "/opt/up").contains("B/s"));
    }

    #[test]
    fn missing_rows_are_not_zero_and_top_rates_are_bounded() {
        let mut s = sampled_proxy();
        s["session"] = json!(8);
        s["applications"] = json!({"/opt/new":{}});
        let sample = rate_sample(&s, true, false);
        assert!(!activity(&s, sample).contains("up ·"));
        assert!(!selected_rate(&s, sample, "/opt/new").contains("B/s"));
        s["application_rates"] = json!({"/opt/new":{"rx_per_sec":0}});
        let sample = rate_sample(&s, true, false);
        assert!(activity(&s, sample).is_empty());
        assert!(!selected_rate(&s, sample, "/opt/new").contains("B/s"));
        s["application_rates"]["/opt/new"]["tx_per_sec"] = json!(0);
        let idle = activity(&s, rate_sample(&s, true, false));
        assert!(idle.starts_with(&format!("{} · 0", t("Активные приложения", "Active apps"))));
        for (path, rx, tx) in [
            ("/c", 1, 1),
            ("/b", 2, 0),
            ("/a", 0, 2),
            ("/fast", u64::MAX, u64::MAX),
            ("relative", 100, 100),
        ] {
            s["applications"][path] = json!({});
            s["application_rates"][path] = json!({"rx_per_sec":rx,"tx_per_sec":tx});
        }
        let top = activity(&s, rate_sample(&s, true, false));
        assert!(top.starts_with(&format!("{} · 4", t("Активные приложения", "Active apps"))));
        assert!(top.contains("1. fast ·") && top.contains("2. a ·") && top.contains("3. b ·"));
        assert!(!top.contains("4. c ·") && !top.contains("relative"));
    }

    #[test]
    fn managed_payload_needs_a_live_generation_and_has_no_app_archive() {
        let path = "/opt/example";
        let mut s = json!({"phase":"tunnel","mode":"tunnel","managed":true,"generation":2,
            "monitor":true,"capabilities":{"apps":true,"payload_history":true},
            "applications":{"/opt/example":{"rx":56,"tx":44,"last_action":"proxy","last_outcome":"accepted"}}});
        let data = live(&s, path).unwrap();
        assert_eq!(total(data), 100);
        assert!(decision(&s, data, 100).contains(t("через туннель", "via tunnel")));
        assert!(!offers_history(&s));
        s["phase"] = "unverified".into();
        assert!(live(&s, path).is_some());
        for (field, bad) in [
            ("managed", json!(false)),
            ("managed", Value::Null),
            ("generation", json!(0)),
            ("generation", Value::Null),
            ("phase", json!("blocked")),
            ("monitor", json!(false)),
        ] {
            let mut changed = s.clone();
            changed[field] = bad;
            assert!(live(&changed, path).is_none(), "{field}");
        }
        s["phase"] = "proxy".into();
        s["managed"] = false.into();
        assert!(live(&s, path).is_some() && offers_history(&s));
    }

    #[test]
    fn ranking_uses_both_directions_and_stable_full_paths() {
        let s = json!({"phase":"proxy","monitor":true,"applications":{
            "/b/tool":{"rx":8,"tx":2},
            "/a/tool":{"rx":1,"tx":9},
            "/a/smaller":{"rx":u64::MAX,"tx":0},
            "/z/larger":{"rx":u64::MAX,"tx":u64::MAX},
            "":{"rx":u64::MAX,"tx":u64::MAX},
            "relative":{"tx":90}
        }});
        let paths = ranking(&s);
        assert_eq!(paths, ["/z/larger", "/a/smaller", "/a/tool", "/b/tool"]);
        let top = summary(&s, &paths);
        assert!(top.contains("32.0 EiB"));
        assert!(!top.contains("4. tool"));
        assert!(live(&s, "relative").is_none());
    }

    #[test]
    fn failed_proxy_attempt_keeps_rule_and_generation_separate() {
        let s = json!({"generation":8,"profiles":[{"id":"internal-id","name":"Exit"}],
            "policy":{"rules":[{"action":"proxy"}]}});
        let mut data = json!({"last_rule":0,"last_action":"proxy","last_outcome":"failed",
            "last_server":"internal-id","last_generation":7,"last_at":90,"last_group":"Work"});
        let display = decision(&s, &data, 100);
        for field in [
            "Exit",
            "Work",
            "10",
            "7",
            "8",
            t("ошибка соединения", "connection failed"),
        ] {
            assert!(display.contains(field));
        }
        assert!(!display.contains("internal-id"));
        assert_eq!(rule_index(&s, &data), Some(0));
        data["last_rule"] = json!(1);
        assert_eq!(rule_index(&s, &data), None);
    }
}

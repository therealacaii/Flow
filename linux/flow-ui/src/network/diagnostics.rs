use super::*;

fn can_check(s: &Value) -> bool {
    s["phase"] == "proxy" || vpn::can_probe_tunnel(s)
}

fn last_check(s: &Value, now: u64) -> Option<String> {
    let d = &s["last_check"];
    let observed = d["observed_at"].as_u64()?;
    if !can_check(s) || !vpn::check_current(s, now) {
        return None;
    }
    let source = if s["phase"] == "proxy" {
        t("curl через локальный прокси", "curl via local proxy")
    } else {
        t("curl через системный туннель", "curl via system tunnel")
    };
    // Whitelist the diagnostic fields rendered here. The host is private.
    let result = if let Some(http) = d["http"]
        .as_u64()
        .filter(|n| d["stage"] == "https" && (100..=599).contains(n))
    {
        let detail = match http {
            503 => t(
                "Получен ответ HTTPS. Ошибка приложения: сервис недоступен.",
                "HTTPS response received. Application error: service unavailable.",
            ),
            400..=599 => t(
                "Получен ответ HTTPS с ошибкой приложения.",
                "HTTPS response received with an application error.",
            ),
            _ => t("Получен ответ HTTPS.", "HTTPS response received."),
        };
        format!("HTTP {http} · {detail}")
    } else {
        match text(&d["stage"]) {
            "dns" => t("Ошибка DNS", "DNS lookup failed"),
            "tls" => t("Ошибка TLS", "TLS failed"),
            "tcp" => t("Не удалось подключиться по TCP", "TCP connection failed"),
            "proxy" => t("Ошибка прокси", "Proxy failed"),
            "timeout" => t("Время ожидания истекло", "Timed out"),
            _ => t("Сайт не ответил по HTTPS", "No HTTPS response"),
        }
        .to_owned()
    };
    let mut line = format!(
        "{result}\n{} · {source}\n{} · {}",
        t("Последняя проверка", "Last check"),
        utc_date(observed),
        apps::age(observed, now)
    );
    if let Some(ms) = d["ms"].as_u64() {
        line.push_str(&format!(" · {ms} {}", t("мс", "ms")));
    }
    Some(line)
}

struct Target {
    session: u64,
    path: String,
}

impl Target {
    fn data<'a>(&self, s: &'a Value) -> Option<&'a Value> {
        if s["session"] != self.session {
            return None;
        }
        apps::live(s, &self.path)
    }
}

fn app_context(ui: &Rc<Ui>, page: &Column) {
    let panel = column(8);
    page.append(&panel);
    let group = card(&panel, t("Последний запрос приложения", "Last app request"));
    let path = label(&group, "");
    path.set_selectable(true);
    let details = label(&group, "");
    details.set_selectable(true);
    label(&group, t(
        "Выбор маршрута и приём запроса не подтверждают IP-адрес выхода. Программа может использовать другой маршрут, чем curl.",
        "The route decision and request acceptance do not confirm the exit IP. The app may use a different route from curl.",
    ));
    let open = button(&group, "");
    let back = button(&group, t("К трафику", "Back to traffic"));
    ui.click(&back, |ui| ui.open("monitor"));
    let target: Rc<RefCell<Option<Target>>> = Rc::default();
    let selected = target.clone();
    ui.click(&open, move |ui| {
        let (index, path, supports_apps) = {
            let s = ui.snapshot.borrow();
            let selected = selected.borrow();
            let Some(app) = selected.as_ref() else { return };
            let Some(data) = app.data(&s) else { return };
            (
                apps::rule_index(&s, data),
                app.path.clone(),
                s["capabilities"]["apps"] == true,
            )
        };
        if let Some(index) = index {
            ui.rule_target.replace(Some(index));
            ui.open("rules");
            ui.refresh("rule_target");
        } else if supports_apps {
            ui.app_draft.replace(Some(path));
            ui.open("rules");
            ui.refresh("app_draft");
        }
    });
    let selected = target.clone();
    let view = panel.clone();
    ui.stack.connect_visible_child_name_notify(move |stack| {
        if stack.visible_child_name().as_deref() != Some("check") {
            selected.take();
            view.set_visible(false);
        }
    });
    let owner = Rc::downgrade(ui);
    ui.watch(move |s, op, busy| {
        if op == "check_target" {
            let requested = owner.upgrade().and_then(|ui| ui.check_target.take());
            target.replace(requested.and_then(|path| {
                Some(Target {
                    path,
                    session: s["session"].as_u64()?,
                })
            }));
        }
        let data = target.borrow().as_ref().and_then(|app| app.data(s));
        let Some(data) = data else {
            target.take();
            panel.set_visible(false);
            return;
        };
        let name = target
            .borrow()
            .as_ref()
            .map(|app| app.path.clone())
            .unwrap_or_default();
        show(&path, &name);
        show(&details, &apps::decision(s, data, unix_time()));
        panel.set_visible(true);
        let index = apps::rule_index(s, data);
        open.set_visible(index.is_some() || s["capabilities"]["apps"] == true);
        open.set_sensitive(!busy);
        if let Some(i) = index {
            open.set_label(&format!("{} {}", t("Открыть правило", "Open rule"), i + 1));
        } else {
            open.set_label(t("Правило приложения", "App rule"));
        }
    });
}

pub fn check(ui: &Rc<Ui>, page: &Column) {
    app_context(ui, page);
    let group = card(page, "HTTPS / TLS");
    label(&group, t(
        "Flow отправит отдельный запрос HEAD по HTTPS через curl. Результат действует до 60 секунд и не подтверждает IP-адрес выхода.",
        "Flow uses curl for a separate HTTPS HEAD request. The result is valid for up to 60 seconds and does not verify the exit IP.",
    ));
    let scope = label(&group, "");
    let previous = label(&group, "");
    previous.set_selectable(true);
    let host = entry(&group, t("Имя хоста без пути", "Hostname without path"));
    let run = button(&group, t("Проверить соединение", "Check connection"));
    let error = label(&group, "");
    let field = host.clone();
    let result = error.clone();
    ui.click(&run, move |ui| {
        let s = ui.snapshot.borrow();
        if !can_check(&s) || !ui.clock.trust(&s, vpn::Stamp::now()).fresh {
            return;
        }
        drop(s);
        let value = field.text();
        let name = value.trim();
        if name.is_empty()
            || name.contains(['/', '@', '?', '#'])
            || name.chars().any(char::is_whitespace)
        {
            show(
                &result,
                t(
                    "Введите имя хоста без адреса страницы.",
                    "Enter a hostname without a page URL.",
                ),
            );
            field.grab_focus();
            return;
        }
        show(&result, "");
        ui.request(json!({"op":"diagnose","host":name}));
    });
    host.connect_changed(move |_| show(&error, ""));
    let back = button(&group, t("Вернуться к VPN", "Back to VPN"));
    ui.click(&back, |ui| ui.open("vpn"));
    ui.watch_live(move |s, _, busy, trust| {
        let allowed = can_check(s) && trust.fresh;
        show(&scope, match text(&s["phase"]) {
            "proxy" | "tunnel" | "blocked" | "unverified" if !trust.fresh =>
                t("Нет свежих данных от flowd. Состояние сети неизвестно.", "No recent status from flowd. Network state unknown."),
            "proxy" => t("curl использует локальный прокси. Правила выбранной программы могут направлять её трафик иначе.", "curl uses the local proxy. Rules for your app may route its traffic differently."),
            "tunnel" if trust.confirmed => t("Проверка через системный туннель.", "Checking through the system tunnel."),
            "tunnel" => t("Подтверждение туннеля недействительно. Повторите проверку HTTPS.", "The tunnel has no current confirmation. Run the HTTPS check again."),
            "unverified" if allowed => t("Для подтверждения соединения через туннель нужен ответ HTTPS. Введите имя доступного сайта.", "The tunnel needs an HTTPS response to confirm connectivity. Enter a reachable hostname."),
            "blocked" | "unverified" => t("Проверка недоступна. Проверьте состояние защиты в разделе VPN.", "Check unavailable. Review protection status in VPN."),
            _ => messages::error("connection_required"),
        });
        run.set_sensitive(!busy && allowed);
        host.set_sensitive(!busy);
        if trust.check {
            show(&previous, &last_check(s, unix_time()).unwrap_or_default());
        } else {
            show(&previous, "");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_service_error_is_scoped_and_expires() {
        let mut s = json!({"phase":"proxy","session":7,"generation":2,"applied_revision":15,
            "last_check":{"stage":"https","http":503,"ms":17,"observed_at":100,
                "host":"private.example","session":7,"generation":2,"applied_revision":15,"valid_for_seconds":60}});
        let result = last_check(&s, 159).unwrap();
        assert!(result.starts_with("HTTP 503") && result.contains("curl"));
        assert!(result.contains(t("Ошибка приложения", "Application error")));
        assert!(!result.contains("private.example"));
        assert!(last_check(&s, 160).is_none());
        assert!(last_check(&s, 99).is_none());
        for key in ["session", "generation", "applied_revision"] {
            let mut other = s.clone();
            other[key] = json!(18);
            assert!(last_check(&other, 101).is_none());
        }
        s["last_check"] = Value::Null;
        assert!(last_check(&s, 101).is_none());
    }
}

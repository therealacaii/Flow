use super::*;
mod apps;
mod archive;
mod diagnostics;
mod periods;
pub use diagnostics::check;
pub use periods::{period_names, traffic};
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

fn bytes(n: u64) -> String {
    format_bytes(n.into())
}
fn format_bytes(n: u128) -> String {
    let mut value = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if value < 1024. {
            return if unit == "B" {
                format!("{n} B")
            } else {
                format!("{value:.1} {unit}")
            };
        }
        value /= 1024.;
    }
    unreachable!()
}
fn date(n: u64) -> String {
    glib::DateTime::from_unix_local(n as i64)
        .and_then(|d| d.format("%Y-%m-%d %H:%M %z"))
        .map(|s| s.to_string())
        .unwrap_or_else(|_| "—".into())
}
fn sum(rows: &[Value], key: &str) -> u64 {
    rows.iter()
        .fold(0u64, |a, item| a.saturating_add(num(&item[key])))
}
fn volume(r: &Value) -> String {
    format!("↓ {}   ↑ {}", bytes(num(&r["rx"])), bytes(num(&r["tx"])))
}

fn archive_status(s: &Value) -> String {
    if s["capabilities"]["payload_history"] != true {
        return messages::error("payload_history_unavailable").into();
    }
    let mut lines = Vec::new();
    if s["archive_apps"] != true {
        lines.push(t("Запись выключена. Включите историю приложений в настройках. Прежние записи доступны до конца срока хранения.",
            "Recording is off. Enable app history in Settings. Existing records remain available until they expire."));
    } else if s["monitor"] != true {
        lines.push(t(
            "Запись приостановлена. Включите мониторинг в настройках.",
            "Recording paused. Enable monitoring in Settings.",
        ));
    }
    if s["archive_gap"] == true {
        lines.push(messages::error("archive_gap"));
    }
    lines.join("\n")
}

type Samples = VecDeque<(Instant, Option<[u64; 2]>)>;
fn peak(samples: &Samples) -> Option<u64> {
    samples.iter().filter_map(|(_, p)| *p).flatten().max()
}
fn measured_rates(row: &Value) -> Option<[u64; 2]> {
    if row["rate_valid"] == false {
        return None;
    }
    Some([row["rx_rate"].as_u64()?, row["tx_rate"].as_u64()?])
}
fn speed(value: Option<u64>) -> String {
    value
        .map(|v| format!("{}/s", bytes(v)))
        .unwrap_or_else(|| "—".into())
}
pub fn monitor(ui: &Rc<Ui>, page: &Column, compact: bool) {
    let graph = card(
        page,
        if compact {
            t("Сеть · график скорости", "Network · speed graph")
        } else {
            t("Скорость сети", "Network speed")
        },
    );
    let totals = gtk::ToggleButton::with_label(t("Объём по интерфейсам", "Interface totals"));
    let detail = label(&graph, "");
    if compact {
        graph.append(&totals);
        let owner = Rc::downgrade(ui);
        totals.connect_toggled(move |_| {
            if let Some(ui) = owner.upgrade() {
                ui.refresh("panel_metric");
            }
        });
    }
    let metrics = row();
    metrics.set_homogeneous(true);
    graph.append(&metrics);
    let values = [
        t("↓ Приём · линия", "↓ Download · solid"),
        t("↑ Отдача · пунктир", "↑ Upload · dashed"),
    ]
    .map(|s| {
        let group = column(4);
        label(&group, s).add_css_class("caption");
        metrics.append(&group);
        let l = label(&group, "—");
        l.add_css_class("title-3");
        l
    });
    let chart = gtk::DrawingArea::new();
    chart.set_content_height(if compact { 80 } else { 170 });
    chart.set_hexpand(true);
    graph.append(&chart);
    let scale = label(&graph, "");
    scale.add_css_class("caption");
    let pause = gtk::ToggleButton::with_label(t("Приостановить график", "Pause graph"));
    if !compact {
        graph.append(&pause);
    }
    let samples = Rc::new(RefCell::new(Samples::new()));
    let trace = samples.clone();
    chart.set_draw_func(move |_, cr, w, h| {
        let data = trace.borrow();
        let Some((end, _)) = data.back() else { return };
        let max = peak(&data).unwrap_or_default().max(1) as f64;
        let (w, h) = (w as f64, h as f64 - 6.);
        cr.set_source_rgba(0.5, 0.5, 0.5, 0.35);
        for i in 0..=4 {
            let y = 3. + i as f64 * h / 4.;
            cr.move_to(0., y);
            cr.line_to(w, y);
        }
        cr.set_line_width(1.);
        let _ = cr.stroke();
        for channel in 0..2 {
            if channel == 0 {
                cr.set_source_rgb(0.15, 0.49, 0.86);
            } else {
                cr.set_source_rgb(0.79, 0.39, 0.08);
                cr.set_dash(&[6., 4.], 0.);
            }
            cr.set_line_width(2.5);
            let mut last = None;
            for (at, rates) in data.iter() {
                let Some(rates) = rates else {
                    last = None;
                    continue;
                };
                let x = w * (1. - end.duration_since(*at).as_secs_f64() / 60.);
                let y = 3. + h * (1. - rates[channel] as f64 / max);
                if last.is_some_and(|p| at.duration_since(p) < Duration::from_secs(3)) {
                    cr.line_to(x, y);
                } else {
                    cr.move_to(x, y);
                }
                last = Some(*at);
            }
            let _ = cr.stroke();
        }
    });
    let interfaces = if compact {
        None
    } else {
        apps::build(ui, page);
        let details = card(page, t("Счётчики интерфейсов", "Interface counters"));
        label(
            &details,
            t(
                "Сумма может учитывать один пакет на нескольких интерфейсах.",
                "The same packet can count on more than one interface.",
            ),
        );
        Some(label(&details, ""))
    };
    ui.watch_live(move |s, op, _, trust| {
        if op == "clock" && trust.fresh {
            return;
        }
        let rows = list(&s["traffic"]);
        let history_error = s["history_error"] == true
            || s["error"] == "history_error"
            || s["capabilities"]["history"] == false;
        let active = trust.fresh && s["monitor"] == true && !history_error && !rows.is_empty();
        let counters = compact && totals.is_active();
        show(&detail, if counters {
            t("Сумма системных счётчиков, включая данные до начала мониторинга. Возможен повторный учёт. График показывает скорость.",
              "System counters include earlier traffic and can count packets more than once. The graph shows speed.")
        } else { "" });
        if !active {
            samples.borrow_mut().clear();
            for l in &values {
                show(l, "—");
            }
            show(
                &scale,
                if !trust.fresh {
                    t("Нет свежих данных от flowd", "No recent data from flowd")
                } else if s["monitor"] == false {
                    t("Сбор данных выключен", "Monitoring is off")
                } else if history_error {
                    messages::error("history_error")
                } else {
                    t("Нет измерений", "No samples")
                },
            );
            if let Some(l) = &interfaces {
                show(l, "");
            }
            chart.queue_draw();
            return;
        }
        // A partial sum would understate the rate when an interface has no baseline.
        let rates = rows.iter().try_fold([0u64; 2], |[rx, tx], row| {
            let [down, up] = measured_rates(row)?;
            Some([rx.saturating_add(down), tx.saturating_add(up)])
        });
        for (channel, l) in values.iter().enumerate() {
            let value = if counters {
                let key = ["rx","tx"][channel];
                if rows.iter().all(|r| r[key].is_u64()) {
                    bytes(sum(rows, key))
                } else {
                    "—".into()
                }
            } else {
                speed(rates.map(|r| r[channel]))
            };
            show(l, &value);
        }
        if let Some(l) = &interfaces {
            show(
                l,
                &rows
                    .iter()
                    .map(|r| {
                        let pair = measured_rates(r);
                        format!(
                            "{}   {}\n↓ {}   ↑ {}",
                            text(&r["name"]),
                            volume(r),
                            speed(pair.map(|p| p[0])),
                            speed(pair.map(|p| p[1]))
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n\n"),
            );
        }
        if op == "panel_metric" || (op != "status" && rates.is_some()) || pause.is_active() {
            return;
        }
        let now = Instant::now();
        let mut data = samples.borrow_mut();
        data.push_back((now, rates));
        while data
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at).as_secs() > 60)
        {
            data.pop_front();
        }
        show(
            &scale,
            &format!(
                "{} · {} {}",
                t("60 секунд", "60 seconds"),
                t("Пик", "Peak"),
                speed(peak(&data))
            ),
        );
        chart.queue_draw();
    });
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HistorySource {
    Interface(String),
    Payload(Option<String>),
}

impl HistorySource {
    fn request(&self, seconds: u64) -> Option<Value> {
        let mut body = json!({"op":"history","seconds":seconds});
        match self {
            Self::Interface(name) if !name.is_empty() => body["interface"] = name.as_str().into(),
            Self::Interface(_) => {}
            Self::Payload(app) => {
                body["payload"] = true.into();
                if let Some(path) = app {
                    if !valid_executable(path) {
                        return None;
                    }
                    body["app"] = path.as_str().into();
                }
            }
        }
        Some(body)
    }

    fn matches(&self, s: &Value) -> bool {
        match self {
            Self::Payload(_) => s["history_layer"] == "payload",
            Self::Interface(_) => {
                s["history_layer"] == "interface"
                    || (s["history_layer"].is_null()
                        && s["capabilities"]["payload_history"] != true)
            }
        }
    }

    fn title(&self) -> String {
        match self {
            Self::Interface(name) if name.is_empty() => {
                t("Все интерфейсы", "All interfaces").into()
            }
            Self::Interface(name) => format!("{} · {name}", t("Интерфейс", "Interface")),
            Self::Payload(None) => t(
                "Все приложения · локальный прокси",
                "All apps · local proxy",
            )
            .into(),
            Self::Payload(Some(path)) => {
                format!("{} · {path}", t("Локальный прокси", "Local proxy"))
            }
        }
    }
}

fn observation(row: &Value) -> Option<[u64; 3]> {
    let samples = row["samples"].as_u64().filter(|n| *n > 0)?;
    Some([row["rx"].as_u64()?, row["tx"].as_u64()?, samples])
}

fn history_totals(rows: &[Value]) -> Option<[u64; 3]> {
    rows.iter()
        .filter_map(observation)
        .reduce(|a, b| std::array::from_fn(|i| a[i].saturating_add(b[i])))
}

fn comparison(s: &Value, seconds: u64) -> Vec<String> {
    let mut lines = Vec::new();
    let payload = s["history_layer"] == "payload";
    let current = history_totals(list(&s["history"]));
    let comparable = s["history_comparable"] != false && seconds != 2592000;
    let previous = if comparable {
        history_totals(list(&s["previous_history"]))
    } else {
        None
    };
    for (name, totals) in [
        (t("Выбранный период", "Selected period"), current),
        (t("Предыдущий период", "Previous period"), previous),
    ] {
        if !lines.is_empty() && previous.is_none() {
            if !comparable {
                lines.push(
                    t(
                        "Сравнение недоступно: история хранится 30 дней.",
                        "No comparison available: history covers 30 days.",
                    )
                    .into(),
                );
                break;
            }
            if !s["previous_history"].is_array() {
                break;
            }
        }
        if let Some([rx, tx, samples]) = totals {
            if payload {
                lines.push(format!(
                    "{name}: ↓ {}   ↑ {}   · {} {} {}",
                    bytes(rx),
                    bytes(tx),
                    t("Передача:", "Activity:"),
                    samples.min(seconds),
                    t("с", "s")
                ));
                continue;
            }
            lines.push(format!(
                "{name}: ↓ {}   ↑ {}   · {} {}/{} {}",
                bytes(rx),
                bytes(tx),
                t("Покрытие:", "Coverage:"),
                samples.min(seconds),
                seconds,
                t("с", "s")
            ));
        } else {
            lines.push(format!("{name}: {}", t("нет измерений", "no samples")));
        }
    }
    if let (Some([rx, tx, n]), Some([old_rx, old_tx, old_n])) = (current, previous) {
        let change = |now: u64, old: u64| match now.cmp(&old) {
            std::cmp::Ordering::Equal => t("без изменений", "unchanged").to_owned(),
            std::cmp::Ordering::Less => format!("−{}", bytes(old - now)),
            std::cmp::Ordering::Greater => format!("+{}", bytes(now - old)),
        };
        lines.push(format!(
            "{}: ↓ {}   ↑ {}",
            t("Разница", "Change"),
            change(rx, old_rx),
            change(tx, old_tx)
        ));
        if !payload && (n < seconds || old_n < seconds) {
            lines.push(
                t(
                    "Покрытие неполное. Сравнение учитывает только секунды с измерениями.",
                    "Coverage is incomplete. Only measured seconds count toward the comparison.",
                )
                .into(),
            );
        }
    }
    lines
}

fn history(ui: &Rc<Ui>, page: &Column) {
    let filters = card(page, t("Расход за интервал", "Traffic over time"));
    let custom = periods::Custom::build(ui, &filters);
    let warning = label(&filters, "");
    let source = choice(
        &filters,
        t("Источник", "Source"),
        &[
            t("Сетевые интерфейсы", "Network interfaces"),
            t("Приложения · локальный прокси", "Apps · local proxy"),
        ],
    );
    let interface_group = column(6);
    filters.append(&interface_group);
    let interface = entry(
        &interface_group,
        t("Интерфейс (пусто — все)", "Interface (empty for all)"),
    );
    let app_group = column(6);
    filters.append(&app_group);
    label(&app_group, t(
        "Здесь только полезные данные через локальный прокси. Счётчики интерфейсов включают другой трафик. Не складывайте эти объёмы.",
        "This view counts only local proxy payload. Interface counters include other traffic. Do not add these volumes together.",
    ));
    let names = gtk::StringList::new(&[t("Все приложения", "All apps")]);
    let app = gtk::DropDown::new(Some(names.clone()), None::<gtk::Expression>);
    app.set_enable_search(true);
    field(&app_group, t("Приложение", "Application"), &app);
    let path_label = label(&app_group, "");
    path_label.set_selectable(true);
    let paths = Rc::new(RefCell::new(Vec::<String>::new()));
    let switching = Rc::new(Cell::new(false));
    for control in [&source, &app] {
        let guard = switching.clone();
        let weak = Rc::downgrade(ui);
        control.connect_selected_notify(move |_| {
            if !guard.get() {
                if let Some(ui) = weak.upgrade() {
                    ui.refresh("history_filter");
                }
            }
        });
    }
    let weak = Rc::downgrade(ui);
    interface.connect_changed(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.refresh("history_edit");
        }
    });
    let load = button(&filters, t("Показать историю", "Load history"));
    ui.click(&load, |ui| ui.refresh("history_load"));
    let weak = Rc::downgrade(ui);
    interface.connect_activate(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.refresh("history_load");
        }
    });
    let feedback = label(&filters, "");
    let results = column(8);
    filters.append(&results);
    results.set_visible(false);
    let chart = gtk::DrawingArea::new();
    chart.set_content_height(150);
    chart.set_hexpand(true);
    chart.set_visible(false);
    results.append(&chart);
    let legend = label(&results, "");
    legend.add_css_class("caption");
    let points = Rc::new(RefCell::new(Vec::<[u64; 3]>::new()));
    let data = points.clone();
    let range = Rc::new(Cell::new((0u64, 0u64, 60u64)));
    let duration = range.clone();
    chart.set_draw_func(move |_, cr, w, h| {
        let rows = data.borrow();
        let (start, end, width) = duration.get();
        if rows.is_empty() || end <= start {
            return;
        }
        let span = end - start;
        let dx = w as f64 * width as f64 / span as f64;
        let peak = rows
            .iter()
            .map(|p| p[1].max(p[2]))
            .max()
            .unwrap_or(0)
            .max(1) as f64;
        let mid = h as f64 / 2.;
        cr.set_source_rgba(0.5, 0.5, 0.5, 0.5);
        cr.move_to(0., mid);
        cr.line_to(w as f64, mid);
        cr.set_line_width(1.);
        let _ = cr.stroke();
        for &[time, rx, tx] in rows.iter() {
            let x = w as f64 * time.saturating_sub(start) as f64 / span as f64;
            let bar = (dx * 0.85).max(0.7);
            cr.set_source_rgb(0.15, 0.49, 0.86);
            cr.rectangle(x, mid, bar, -(mid - 2.) * rx as f64 / peak);
            let _ = cr.fill();
            cr.set_source_rgb(0.79, 0.39, 0.08);
            cr.rectangle(x, mid, bar, (mid - 2.) * tx as f64 / peak);
            let _ = cr.fill();
            cr.set_source_rgba(0.5, 0.5, 0.5, 0.85);
            cr.rectangle(x, mid - 1., bar, 2.);
            let _ = cr.fill();
        }
    });
    let output = label(&results, "");
    output.set_selectable(true);
    let queue = Rc::new(archive::Queue::default());
    let waiting = Cell::new(false);
    let rendered = results.clone();
    let render = move |s: &Value, req: &archive::Request| {
        let rows = list(&s["history"]);
        let seconds = req.range.seconds;
        let width = s["history_bucket"]
            .as_u64()
            .unwrap_or(if seconds > 86400 { 3600 } else { 60 });
        let data: Vec<_> = rows
            .iter()
            .filter_map(|r| {
                let [rx, tx, _] = observation(r)?;
                Some([r["time"].as_u64()?, rx, tx])
            })
            .collect();
        let mut lines = vec![format!("{} · {}", req.source.title(), req.title)];
        if let (Some(start), Some(end)) = (s["history_start"].as_u64(), s["history_end"].as_u64()) {
            range.set((start, end, width));
            lines.push(format!(
                "{} – {} · {}",
                date(start),
                date(end),
                t("конечная минута не входит в период", "end exclusive")
            ));
            if s["history_comparable"] == true {
                lines.push(format!(
                    "{}: {} – {}",
                    t("Сравнение", "Compared with"),
                    date(start.saturating_sub(seconds)),
                    date(start)
                ));
            }
        } else {
            let first = data.first().map_or(0, |p| p[0]);
            let last = data.last().map_or(0, |p| p[0]);
            range.set((first, last.saturating_add(width), width));
            lines.push(format!(
                "{} {} · {}",
                seconds / 60,
                t("мин", "min"),
                t(
                    "Служба не указала границы периода.",
                    "The service did not report range boundaries."
                )
            ));
        }
        if let Some(peak) = data.iter().map(|p| p[1].max(p[2])).max() {
            show(
                &legend,
                &format!(
                    "{} {} · {} {}\n{}",
                    t("Пик", "Peak"),
                    bytes(peak),
                    width / 60,
                    t("мин", "min"),
                    if s["history_layer"] == "payload" {
                        t("Сверху приём, снизу отдача. Время учитывает только секунды с передачей данных. Пустой участок может означать простой или отсутствие замеров.",
                      "Download above, upload below. Time counts only seconds with transfers. A gap can mean inactivity or missing samples.")
                    } else {
                        t(
                            "Сверху приём, снизу отдача. Пробелы означают пропущенные измерения.",
                            "Download above, upload below. Gaps indicate missing samples.",
                        )
                    }
                ),
            );
        } else {
            show(&legend, "");
        }
        chart.set_visible(!data.is_empty());
        points.replace(data);
        chart.queue_draw();
        lines.extend(comparison(s, seconds));
        for r in rows {
            let value = match observation(r) {
                Some([_, _, count]) => format!("{} · {count} {}", volume(r), t("с", "s")),
                None => t("Нет данных", "No data").into(),
            };
            if let Some(time) = r["time"].as_u64() {
                lines.push(format!("{}   {value}", date(time)));
            }
        }
        show(&output, &lines.join("\n"));
        rendered.set_visible(true);
    };
    let weak = Rc::downgrade(ui);
    ui.watch(move |s, op, _| {
        let Some(ui) = weak.upgrade() else { return };
        let supported = s["capabilities"]["payload_history"] == true;
        let target = ui
            .payload_target
            .take()
            .filter(|path| valid_executable(path));
        switching.set(true);
        if target.is_some() {
            source.set_selected(1);
        }
        let payload = source.selected() == 1;
        if payload && supported {
            // A selected live app may not yet have a stored sample. Never
            // change a specific request to an aggregate on archive refresh.
            let chosen = target.or_else(|| {
                app.selected()
                    .checked_sub(1)
                    .and_then(|i| paths.borrow().get(i as usize).cloned())
            });
            let mut keys: Vec<String> = list(&s["payload_apps"])
                .iter()
                .filter_map(Value::as_str)
                .filter(|p| valid_executable(p))
                .map(str::to_owned)
                .collect();
            if let Some(path) = &chosen {
                if !keys.contains(path) {
                    keys.push(path.clone());
                }
            }
            let index = chosen
                .as_ref()
                .and_then(|path| keys.iter().position(|k| k == path))
                .map_or(0, |i| i as u32 + 1);
            if *paths.borrow() != keys {
                let labels: Vec<_> = keys
                    .iter()
                    .enumerate()
                    .map(|(i, k)| {
                        format!(
                            "{}. {}",
                            i + 1,
                            k.rsplit('/')
                                .next()
                                .unwrap_or("")
                                .chars()
                                .take(32)
                                .collect::<String>()
                        )
                    })
                    .collect();
                names.splice(
                    1,
                    names.n_items() - 1,
                    &labels.iter().map(String::as_str).collect::<Vec<_>>(),
                );
                paths.replace(keys);
            }
            app.set_selected(index);
            show(&path_label, chosen.as_deref().unwrap_or_default());
        }
        switching.set(false);
        interface_group.set_visible(!payload);
        app_group.set_visible(payload);
        app_group.set_sensitive(supported);
        let index = ui.period.selected();
        let extended = periods::supported(s);
        custom.display(index, extended);
        let available = if payload {
            supported
        } else {
            !s.is_null() && s["capabilities"]["history"] != false
        };
        load.set_sensitive(!ui.smoke && available);
        let archive = archive_status(s);
        show(
            &warning,
            if payload {
                &archive
            } else if s["history_error"] == true
                || s["error"] == "history_error"
                || s["capabilities"]["history"] == false
            {
                messages::error("history_error")
            } else {
                ""
            },
        );
        let automatic = matches!(op, "history_load" | "history_filter" | "payload_target");
        if automatic || op == "history_edit" || !available || index == 0 {
            queue.invalidate();
            results.set_visible(false);
            show(&feedback, "");
            waiting.set(index != 0 && s.is_null() && op != "history_edit");
        }
        if index == 0 || !available || !(automatic || waiting.get()) {
            return;
        }
        waiting.set(false);
        let selected = match custom.range(index, extended) {
            Ok(range) => range,
            Err(message) => {
                show(&feedback, message);
                return;
            }
        };
        let layer = if payload {
            let path = match app.selected() {
                0 => None,
                i => {
                    let Some(path) = paths.borrow().get((i - 1) as usize).cloned() else {
                        show(&feedback, messages::error("invalid_app_path"));
                        return;
                    };
                    Some(path)
                }
            };
            HistorySource::Payload(path)
        } else {
            let name = interface.text().trim().to_owned();
            if name.len() > 64 || name.chars().any(char::is_control) {
                show(
                    &feedback,
                    t("Проверьте имя интерфейса.", "Check the interface name."),
                );
                return;
            }
            HistorySource::Interface(name)
        };
        let Some(mut body) = layer.request(selected.seconds) else {
            show(&feedback, messages::error("invalid_app_path"));
            return;
        };
        if let Some(end) = selected.end {
            body["end"] = end.into();
        }
        queue.submit(
            &ui,
            archive::Request {
                source: layer,
                range: selected,
                body,
                title: period_names()[index as usize],
            },
            &feedback,
            render.clone(),
        );
    });
}

pub(super) fn valid_executable(path: &str) -> bool {
    path.starts_with('/')
        && path.len() < 4096
        && path.trim() == path
        && !path.chars().any(char::is_control)
        && !path[1..].split('/').any(|p| matches!(p, "" | "." | ".."))
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn utc_date(n: u64) -> String {
    glib::DateTime::from_unix_utc(n as i64)
        .and_then(|d| d.format(t("%d.%m.%Y %H:%M:%S UTC", "%Y-%m-%d %H:%M:%S UTC")))
        .map(|s| s.to_string())
        .unwrap_or_else(|_| "—".into())
}

fn extended_limits(s: &Value) -> bool {
    let caps = &s["capabilities"];
    let periods = list(&caps["limit_periods"]);
    caps["upload_rate"] == true
        && ["day", "month"]
            .iter()
            .all(|&p| periods.iter().any(|v| v == p))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct Limit {
    rate: u64,
    upload_rate: u64,
    quota: u64,
    monthly: bool,
    expires: u64,
}

impl Limit {
    fn read(value: &Value) -> Self {
        Self {
            rate: num(&value["rate"]),
            upload_rate: num(&value["upload_rate"]),
            quota: num(&value["quota"]),
            monthly: value["period"] == "month",
            expires: num(&value["expires"]),
        }
    }

    fn expired(self, now: u64) -> bool {
        self.expires != 0 && self.expires <= now
    }

    fn configured(self) -> bool {
        self.rate != 0 || self.upload_rate != 0 || self.quota != 0
    }

    fn active(self, now: u64) -> bool {
        !self.expired(now) && self.configured()
    }

    fn wire(self, extended: bool) -> Value {
        let mut v = json!({"rate":self.rate, "quota":self.quota, "expires":self.expires});
        if extended {
            v["upload_rate"] = self.upload_rate.into();
            v["period"] = if self.monthly { "month" } else { "day" }.into();
        }
        v
    }

    fn summary(self, used: u64, now: u64) -> String {
        let mut lines = Vec::new();
        if self.expired(now) {
            lines.push(format!(
                "{} {}",
                t("Срок истёк:", "Expired:"),
                utc_date(self.expires)
            ));
        } else if self.active(now) {
            for (name, rate) in [
                (t("Приём", "Download"), self.rate),
                (t("Отдача", "Upload"), self.upload_rate),
            ] {
                if rate > 0 {
                    lines.push(format!("{name}: {}{}", bytes(rate), t("/с", "/s")));
                }
            }
            if self.quota > 0 {
                lines.push(format!(
                    "{} {} · {} {} · {} {}",
                    if self.monthly {
                        t("Квота за месяц:", "Monthly quota:")
                    } else {
                        t("Квота за сутки:", "Daily quota:")
                    },
                    bytes(self.quota),
                    t("Зарезервировано из квоты:", "Quota reserved:"),
                    bytes(used),
                    t("Осталось:", "Remaining:"),
                    bytes(self.quota.saturating_sub(used))
                ));
            }
            if self.expires > 0 {
                lines.push(format!("{} {}", t("До", "Until"), utc_date(self.expires)));
            } else {
                lines.push(t("Без срока", "No expiry").into());
            }
        } else {
            lines.push(t("Без лимита", "Unlimited").into());
        }
        lines.join(" · ")
    }
}

pub fn has_proxy_limits(s: &Value) -> bool {
    let now = unix_time();
    Limit::read(&s["limit"]).active(now)
        || ["app_limits", "group_limits"]
            .into_iter()
            .filter_map(|field| s[field].as_object())
            .flat_map(|limits| limits.values())
            .any(|v| Limit::read(v).active(now))
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum LimitScope {
    Shared,
    App(String),
    Group(String),
}

// Existing path-based callers use an empty key for the shared proxy.
// Group names never travel through this conversion.
impl From<&str> for LimitScope {
    fn from(path: &str) -> Self {
        if path.is_empty() {
            Self::Shared
        } else {
            Self::App(path.to_owned())
        }
    }
}

fn can_create_group_limit(s: &Value) -> bool {
    s["group_limits"].is_object()
        && s["capabilities"]["group_limits"] == true
        && s["capabilities"]["launch_groups"] == true
}

impl LimitScope {
    fn saved<'a>(&self, s: &'a Value) -> &'a Value {
        match self {
            Self::Shared => &s["limit"],
            Self::App(path) => &s["app_limits"][path.as_str()],
            Self::Group(name) => &s["group_limits"][name.as_str()],
        }
    }

    fn title(&self) -> String {
        match self {
            Self::Shared => t("Все приложения · общий лимит", "All apps · shared limit").into(),
            Self::App(path) => path.clone(),
            Self::Group(name) => format!(
                "{} · flowctl run {name}",
                t("Группа запуска", "Launch group")
            ),
        }
    }

    fn validate(&self, s: &Value) -> Result<(), &'static str> {
        match self {
            Self::App(path) if !valid_executable(path) => Err("invalid_app_path"),
            Self::App(_) if !s["app_limits"].is_object() => Err("app_limits_unavailable"),
            Self::Group(name) if !flow_policy::valid_launch_group(name) => {
                Err("invalid_launch_group")
            }
            Self::Group(_) if !s["group_limits"].is_object() => Err("incompatible_service"),
            _ => Ok(()),
        }
    }

    fn creation_error(&self, s: &Value) -> Option<&'static str> {
        match self {
            Self::App(_) if s["capabilities"]["apps"] != true => Some("app_owner_unavailable"),
            Self::Group(_) if !can_create_group_limit(s) => Some("launch_groups_unavailable"),
            _ => None,
        }
    }
}

// Keep the original deadline, even when flowd zeros an expired limit's rate
// and quota. A changed "used" counter never invalidates an edit.
struct LimitDraft {
    original: Limit,
    rate: String,
    upload_rate: String,
    quota: String,
    monthly: bool,
    duration: u32,
    submitted: bool,
}

impl LimitDraft {
    fn new(original: Limit) -> Self {
        Self {
            original,
            rate: original.rate.to_string(),
            upload_rate: original.upload_rate.to_string(),
            quota: original.quota.to_string(),
            monthly: original.monthly,
            duration: if original.expires == 0 { 1 } else { 0 },
            submitted: false,
        }
    }

    fn dirty(&self) -> bool {
        self.submitted
            || self.rate != self.original.rate.to_string()
            || self.upload_rate != self.original.upload_rate.to_string()
            || self.quota != self.original.quota.to_string()
            || self.monthly != self.original.monthly
            || self.duration != u32::from(self.original.expires == 0)
    }

    fn conflicts(&self, saved: Limit, now: u64) -> bool {
        self.original != saved
            && !(self.original.expired(now)
                && !saved.configured()
                && (saved.expires == 0 || saved.expires == self.original.expires))
    }

    fn request(
        &self,
        scope: impl Into<LimitScope>,
        s: &Value,
        clear: bool,
        now: u64,
    ) -> Result<Value, &'static str> {
        let scope = scope.into();
        scope.validate(s)?;
        let saved = Limit::read(scope.saved(s));
        if self.conflicts(saved, now) {
            return Err("stale_limit");
        }
        let extended = extended_limits(s);
        let mut next = Limit::default();
        if !clear {
            let parse = |value: &str, field| {
                value
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| n <= i64::MAX as u64)
                    .ok_or(field)
            };
            next.rate = parse(&self.rate, "invalid_rate")?;
            if extended {
                next.upload_rate = parse(&self.upload_rate, "invalid_upload_rate")?;
                next.monthly = self.monthly;
            } else if self.upload_rate != "0" || self.monthly {
                return Err("incompatible_service");
            }
            next.quota = parse(&self.quota, "invalid_quota")?;
            if next.configured() {
                if let Some(code) = scope.creation_error(s) {
                    return Err(code);
                }
                next.expires = match self.duration {
                    0 if !self.original.expired(now) => self.original.expires,
                    1 => 0,
                    2 => now + 900,
                    3 => now + 3600,
                    4 => now + 86400,
                    _ => return Err("limit_expired"),
                };
            }
        }
        let mut body = next.wire(extended);
        body["expected_limit"] = saved.wire(extended);
        match scope {
            LimitScope::Shared => body["op"] = "limit".into(),
            LimitScope::App(path) => {
                body["op"] = "app_limit".into();
                body["app"] = path.into();
            }
            LimitScope::Group(name) => {
                body["op"] = "group_limit".into();
                body["group"] = name.into();
            }
        }
        Ok(body)
    }
}

struct LimitForm {
    rate: gtk::Entry,
    upload_rate: gtk::Entry,
    quota: gtk::Entry,
    period: gtk::DropDown,
    duration: gtk::DropDown,
    current: RefCell<Option<LimitScope>>,
    original: Cell<Option<Limit>>,
    submitted: Cell<bool>,
    drafts: RefCell<BTreeMap<LimitScope, LimitDraft>>,
}

impl LimitForm {
    fn read(&self) -> Option<LimitDraft> {
        Some(LimitDraft {
            original: self.original.get()?,
            rate: self.rate.text().to_string(),
            upload_rate: self.upload_rate.text().to_string(),
            quota: self.quota.text().to_string(),
            monthly: self.period.selected() == 1,
            duration: self.duration.selected(),
            submitted: self.submitted.get(),
        })
    }

    fn select(&self, key: Option<LimitScope>) {
        if *self.current.borrow() == key {
            return;
        }
        if let (Some(old), Some(draft)) = (self.current.replace(key), self.read()) {
            self.drafts.borrow_mut().insert(old, draft);
        }
        self.original.set(None);
        self.submitted.set(false);
    }

    fn sync(&self, key: &LimitScope, saved: Limit, now: u64, reset: bool) {
        let mut draft = if reset {
            self.drafts.borrow_mut().remove(key);
            LimitDraft::new(saved)
        } else if let Some(active) = self.read() {
            if active.original == saved || active.dirty() || active.original.expired(now) {
                return;
            }
            LimitDraft::new(saved)
        } else {
            self.drafts
                .borrow_mut()
                .remove(key)
                .unwrap_or_else(|| LimitDraft::new(saved))
        };
        if !draft.dirty() && !draft.original.expired(now) {
            draft = LimitDraft::new(saved);
        }
        self.original.set(Some(draft.original));
        self.submitted.set(draft.submitted);
        self.rate.set_text(&draft.rate);
        self.upload_rate.set_text(&draft.upload_rate);
        self.quota.set_text(&draft.quota);
        self.period.set_selected(u32::from(draft.monthly));
        self.duration.set_selected(draft.duration);
    }

    fn send(&self, ui: &Rc<Ui>, clear: bool) {
        let Some(key) = self.current.borrow().clone() else {
            return;
        };
        let Some(draft) = self.read() else { return };
        let s = ui.snapshot.borrow();
        if !editable(&s) || s["capabilities"]["budget"] != true {
            return;
        }
        let body = match draft.request(key, &s, clear, unix_time()) {
            Ok(body) => body,
            Err(code) => {
                show(&ui.notice, messages::error(code));
                match code {
                    "invalid_rate" => self.rate.grab_focus(),
                    "invalid_upload_rate" => self.upload_rate.grab_focus(),
                    "invalid_quota" => self.quota.grab_focus(),
                    "limit_expired" => self.duration.grab_focus(),
                    _ => false,
                };
                return;
            }
        };
        drop(s);
        // Even a remove request may conflict without any text field changing.
        // Keep its base until a successful response or an explicit reload.
        self.submitted.set(true);
        ui.request(body);
    }
}

#[derive(Clone, PartialEq, Eq)]
enum LimitChoice {
    EnterPath,
    EnterGroup,
    Target(LimitScope),
}

impl LimitChoice {
    fn label(&self, index: usize) -> String {
        match self {
            Self::EnterPath => t("Приложение · указать путь…", "App · enter a path…").into(),
            Self::EnterGroup => t(
                "Группа запуска · ввести имя…",
                "Launch group · enter a name…",
            )
            .into(),
            Self::Target(LimitScope::App(path)) => {
                let name: String = path
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(24)
                    .collect();
                format!("{index}. {name}")
            }
            Self::Target(LimitScope::Group(name)) => format!("flowctl run {name}"),
            Self::Target(scope) => scope.title(),
        }
    }
}

pub fn limits(ui: &Rc<Ui>, page: &Column) {
    let group = card(page, t("Лимиты трафика", "Traffic limits"));
    let limit_scope = label(&group, "");
    let directions = label(&group, "");
    label(&group, t(
        "Лимиты учитывают байты, допущенные к передаче. Квота действует в обе стороны. Перед запуском обычного системного туннеля снимите все лимиты.",
        "Limits count bytes admitted for transfer. The quota covers both directions. Remove all limits before starting a standard system tunnel.",
    ));
    label(&group,t(
        "Flow резервирует квоту до передачи данных. При обрыве связи часть резерва может остаться списанной, даже если данные не дошли. При одном ограничении скорости квота не расходуется.",
        "Flow reserves quota before forwarding data. If a connection drops, some undelivered bytes may still count against the quota. A rate limit alone uses no quota.",
    ));
    label(&group, t(
        "Общий лимит и лимит приложения действуют одновременно. При любом активном лимите приложения прокси отклоняет передачу, если не удалось определить исполняемый файл.",
        "Shared and app limits apply together. With any app limit active, the proxy rejects transfers if it cannot identify the executable.",
    ));
    let names = gtk::StringList::new(&[]);
    let choices = RefCell::new(vec![
        LimitChoice::Target(LimitScope::Shared),
        LimitChoice::EnterPath,
    ]);
    for (index, item) in choices.borrow().iter().enumerate() {
        names.append(&item.label(index));
    }
    let picker = gtk::DropDown::new(Some(names.clone()), None::<gtk::Expression>);
    picker.set_enable_search(true);
    field(&group, t("Область действия", "Limit scope"), &picker);
    let manual = column(8);
    group.append(&manual);
    let path = entry(
        &manual,
        t(
            "Абсолютный путь к исполняемому файлу",
            "Absolute executable path",
        ),
    );
    let manual_focus = path.clone();
    let open = button(&manual, t("Открыть лимиты приложения", "Open app limits"));
    ui.click(&open, move |ui| {
        let value = path.text();
        if !valid_executable(&value) {
            show(&ui.notice, messages::error("invalid_app_path"));
            path.grab_focus();
            return;
        }
        ui.limit_target.replace(Some(value.to_string()));
        ui.refresh("limit_target");
    });
    let group_input = column(8);
    group.append(&group_input);
    let group_name = entry(&group_input, t("Имя группы запуска", "Launch group name"));
    let group_focus = group_name.clone();
    let open_group = button(
        &group_input,
        t("Открыть лимиты группы", "Open group limits"),
    );
    let activate = open_group.downgrade();
    group_name.connect_activate(move |_| {
        if let Some(button) = activate.upgrade().filter(|b| b.is_sensitive()) {
            button.emit_clicked();
        }
    });
    let requested_group = Rc::new(RefCell::new(None));
    let request = requested_group.clone();
    ui.click(&open_group, move |ui| {
        if !can_create_group_limit(&ui.snapshot.borrow()) || ui.pending.get() {
            return;
        }
        let name = group_name.text();
        if !flow_policy::valid_launch_group(&name) {
            show(&ui.notice, messages::error("invalid_launch_group"));
            group_name.grab_focus();
            return;
        }
        show(&ui.notice, "");
        request.replace(Some(LimitScope::Group(name.to_string())));
        ui.refresh("limit_target");
    });
    let target = label(&group, "");
    target.add_css_class("heading");
    target.set_selectable(true);
    let group_help = label(&group, t(
        "Все зарегистрированные запуски через flowctl run с одним именем и все их потомки делят квоту и скорость группы. Общий лимит и лимиты отдельных приложений тоже действуют.",
        "All registered flowctl run launches with the same name and all their descendants share the group’s quota and bandwidth. The shared limit and individual app limits also apply.",
    ));
    let saved = label(&group, "");
    let progress = gtk::ProgressBar::new();
    progress.update_property(&[gtk::accessible::Property::Label(t(
        "Доля зарезервированной квоты",
        "Share of quota reserved",
    ))]);
    group.append(&progress);
    let hint = label(&group, "");
    let edit = card(page, t("Параметры лимита", "Limit settings"));
    label(
        &edit,
        t(
            "Ноль отключает ограничение. Снятие лимита не возвращает зарезервированную квоту.",
            "Zero disables a limit. Removing a limit does not restore reserved quota.",
        ),
    );
    let rate = entry(&edit, t("Приём, байт/с", "Download, bytes/s"));
    let upload_group = column(4);
    edit.append(&upload_group);
    let upload_rate = entry(&upload_group, t("Отдача, байт/с", "Upload, bytes/s"));
    let quota = entry(&edit, t("Квота, байт", "Quota, bytes"));
    for input in [&rate, &upload_rate, &quota] {
        input.set_input_purpose(gtk::InputPurpose::Digits);
    }
    let period_group = column(4);
    edit.append(&period_group);
    let period = choice(
        &period_group,
        t("Период квоты", "Quota period"),
        &[
            t("Сутки (UTC)", "Day (UTC)"),
            t("Календарный месяц (UTC)", "Calendar month (UTC)"),
        ],
    );
    label(&period_group, t(
        "Сутки начинаются в 00:00 UTC, месяц — в 00:00 UTC первого числа. При смене периода счётчик не обнуляется: Flow учитывает байты, уже использованные за выбранный период.",
        "Days start at 00:00 UTC and months start at 00:00 UTC on the first day. Changing the period keeps the bytes already used during the selected day or month.",
    ));
    let form = Rc::new(LimitForm {
        rate,
        upload_rate,
        quota,
        period,
        duration: choice(
            &edit,
            t("Срок действия", "Duration"),
            &[
                t("До прежней даты", "Keep expiry"),
                t("Без срока", "No expiry"),
                t("15 минут", "15 minutes"),
                t("Час", "One hour"),
                t("Сутки", "One day"),
            ],
        ),
        current: RefCell::default(),
        original: Cell::new(None),
        submitted: Cell::new(false),
        drafts: RefCell::default(),
    });
    let deadline = label(&edit, "");
    deadline.add_css_class("error");
    let apply = button(&edit, t("Сохранить", "Save"));
    apply.add_css_class("suggested-action");
    let clear = button(&edit, t("Снять лимиты", "Remove limits"));
    let reset = button(&edit, t("Отменить правки", "Discard edits"));
    for (action, remove) in [(&apply, false), (&clear, true)] {
        let form = form.clone();
        ui.click(action, move |ui| form.send(ui, remove));
    }
    ui.click(&reset, |ui| {
        ui.refresh("reload_limit");
        show(
            &ui.notice,
            t("Загружены сохранённые значения.", "Saved values reloaded."),
        );
    });
    let summary = card(page, t("Действующие лимиты", "Active limits"));
    let overview = label(&summary, "");
    overview.set_selectable(true);
    let updating = Rc::new(Cell::new(false));
    let guard = updating.clone();
    let owner = Rc::downgrade(ui);
    picker.connect_selected_notify(move |_| {
        if !guard.get() {
            if let Some(ui) = owner.upgrade() {
                ui.refresh("limit_scope");
            }
        }
    });
    let owner = Rc::downgrade(ui);
    ui.watch(move |s, op, busy| {
        let now = unix_time();
        let extended = extended_limits(s);
        if !extended && (contains_focus(&upload_group) || contains_focus(&period_group)) {
            form.rate.grab_focus();
        }
        upload_group.set_visible(extended);
        period_group.set_visible(extended);
        show(&directions, if extended {
            t("Для UDP запас скорости за 100 мс рассчитывается отдельно на приём и отдачу. Если датаграмма превышает запас своего направления или остаток квоты, Flow отбрасывает её без списания.",
              "UDP has separate 100 ms rate allowances for downloads and uploads. Flow drops a datagram without charging the quota if it exceeds the allowance for its direction or the remaining quota.")
        } else {
            t("Служба ограничивает скорость только на приём. Для входящих датаграмм UDP действует запас за 100 мс. Суточная квота обновляется в 00:00 UTC.",
              "This service limits download speed only. Incoming UDP datagrams have a 100 ms rate allowance. The daily quota resets at 00:00 UTC.")
        });
        let budget = s["capabilities"]["budget"] == true && s["limit"].is_object();
        show(&limit_scope, if vpn::managed_supported(s) || s["managed"] == true {
            t("Локальный прокси и туннель с контролем трафика используют общие лимиты и группы запуска. В туннеле учитываются допущенные данные TCP и UDP без заголовков, DNS и трафика служебного резолвера.",
              "The local proxy and the tunnel with traffic control share limits and launch groups. Tunnel usage counts admitted TCP and UDP payload, excluding headers, DNS and internal resolver traffic.")
        } else {
            t("Лимиты действуют в локальном прокси.", "Limits apply to the local proxy.")
        });
        let supported = s["app_limits"].is_object();
        let requested = requested_group.take().or_else(|| {
            owner.upgrade().and_then(|ui| ui.limit_target.take())
                .filter(|path| valid_executable(path))
                .map(LimitScope::App)
        });
        let mut entries = Vec::new();
        let mut add = |title: &str, value: &Value| {
            let l = Limit::read(value);
            if l.active(now) {
                entries.push(format!("{title}\n{}", l.summary(num(&value["used"]), now)));
            }
        };
        add(&LimitScope::Shared.title(), &s["limit"]);
        updating.set(true);
        // Append only: a status update must not reassign the selected row
        // or drop an unsaved draft when a different client removes a limit.
        let selected = {
            let mut items = choices.borrow_mut();
            let mut include = |item: LimitChoice| {
                if let Some(index) = items.iter().position(|old| old == &item) {
                    return index;
                }
                let index = items.len();
                names.append(&item.label(index));
                items.push(item);
                index
            };
            if can_create_group_limit(s) {
                include(LimitChoice::EnterGroup);
            }
            for field in ["group_limits", "app_limits"] {
                for (key, value) in s[field].as_object().into_iter().flatten() {
                    let scope = if field == "group_limits" {
                        LimitScope::Group(key.clone())
                    } else {
                        LimitScope::App(key.clone())
                    };
                    if scope.validate(s).is_ok() {
                        add(&scope.title(), value);
                        include(LimitChoice::Target(scope));
                    }
                }
            }
            if let Some(scope) = requested {
                picker.set_selected(include(LimitChoice::Target(scope)) as u32);
            }
            items.get(picker.selected() as usize).cloned()
        };
        updating.set(false);
        show(&overview, &entries.join("\n\n"));
        summary.set_visible(budget && !entries.is_empty());
        let enter_path = selected == Some(LimitChoice::EnterPath);
        let enter_group = selected == Some(LimitChoice::EnterGroup);
        let key = match selected {
            Some(LimitChoice::Target(scope)) => Some(scope),
            _ => None,
        };
        form.select(key.clone());
        if (!enter_path && contains_focus(&manual))
            || ((!enter_group || !can_create_group_limit(s)) && contains_focus(&group_input))
            || (key.is_none() && contains_focus(&edit)) {
            picker.grab_focus();
        }
        manual.set_visible(enter_path);
        group_input.set_visible(enter_group);
        edit.set_visible(key.is_some());
        picker.set_sensitive(!busy);
        manual.set_sensitive(!busy && supported);
        group_input.set_sensitive(!busy && can_create_group_limit(s));
        let app = enter_path || matches!(key, Some(LimitScope::App(_)));
        let is_group = enter_group || matches!(key, Some(LimitScope::Group(_)));
        group_help.set_visible(is_group);
        let available = budget && key.as_ref().is_some_and(|scope| scope.validate(s).is_ok());
        let writable = available && editable(s) && !busy;
        edit.set_sensitive(available && !busy);
        show(&hint, if !budget && !s.is_null() {
            messages::error("budget_unavailable")
        } else if app && !supported && !s.is_null() {
            messages::error("app_limits_unavailable")
        } else if app && s["capabilities"]["apps"] == false {
            messages::error("app_owner_unavailable")
        } else if is_group && !can_create_group_limit(s) {
            t("Сейчас нельзя задать лимит группы. Проверьте поддержку групп в flowd.",
              "You cannot set a group limit right now. Check launch group support in flowd.")
        } else if !editable(s) {
            t("Отключите VPN, чтобы сохранить или снять лимиты.", "Disconnect VPN to save or remove limits.")
        } else { "" });
        let Some(key) = key else {
            show(&target, "");
            show(&saved, "");
            progress.set_visible(false);
            if op == "limit_scope" && enter_group && can_create_group_limit(s) {
                group_focus.grab_focus();
            } else if op == "limit_scope" && enter_path && supported {
                manual_focus.grab_focus();
            }
            return;
        };
        show(&target, &key.title());
        let value = key.saved(s);
        let l = Limit::read(value);
        let used = num(&value["used"]);
        if available {
            form.sync(&key, l, now, matches!(op, "limit" | "app_limit" | "group_limit" | "reload_limit"));
            if is_group && value.is_null() {
                show(&saved, t("Лимит группы не задан.", "No group limit set."));
            } else if app && value.is_null() {
                show(&saved, t(
                    "Лимит приложения не задан. Если снова задать квоту, Flow учтёт уже зарезервированные байты.",
                    "No app limit set. If you set a quota again, previously reserved bytes still count.",
                ));
            } else {
                show(&saved, &l.summary(used, now));
            }
        } else {
            show(&saved, "");
        }
        progress.set_visible(available && l.active(now) && l.quota > 0);
        if l.quota > 0 {
            progress.set_fraction((used as f64 / l.quota as f64).min(1.));
        }
        let conflict = form.read().is_some_and(|draft| draft.conflicts(l, now));
        apply.set_sensitive(writable && !conflict && key.creation_error(s).is_none());
        clear.set_sensitive(writable && !conflict && (l.configured() || l.expired(now) || ((app || is_group) && value.is_object())));
        let expired = form.original.get().is_some_and(|base| base.expired(now));
        show(&deadline, if available && conflict {
            messages::error("stale_limit")
        } else if expired && form.duration.selected() == 0 {
            messages::error("limit_expired")
        } else { "" });
        if op == "limit_target" {
            if available {
                form.rate.grab_focus();
            } else {
                picker.grab_focus();
            }
        }
    });
}

pub fn settings(ui: &Rc<Ui>, page: &Column) {
    let group = card(page, t("Служба Flow", "Flow service"));
    label(&group, t("После закрытия окна служба продолжит работу. Чтобы завершить сеанс, отключите VPN.", "The service keeps running when you close the window. Disconnect VPN to end the session."));
    let toggle = button(&group, "");
    ui.click(&toggle, |ui| {
        let enabled = ui.snapshot.borrow()["monitor"] != true;
        ui.request(json!({"op":"monitor","enabled":enabled}));
    });
    let archive = card(page, t("История приложений", "App history"));
    label(&archive, t(
        "При включённом мониторинге Flow хранит на этом компьютере 30 дней пути к исполняемым файлам и объёмы данных через локальный прокси. Домены и серверы в архив не попадают. Отключение остановит новые записи. Прежние останутся до истечения 30 дней.",
        "While monitoring is on, Flow stores executable paths and local proxy traffic volumes on this computer for 30 days. The archive excludes domains and servers. Turning it off stops new records. Existing records remain until their 30 days expire.",
    ));
    let archive_state = label(&archive, "");
    let record = button(&archive, "");
    ui.click(&record, |ui| {
        let s = ui.snapshot.borrow();
        let (Some(enabled), Some(revision)) = (s["archive_apps"].as_bool(), s["revision"].as_u64())
        else {
            return;
        };
        // The daemon can still revoke consent when storage is unavailable.
        if !enabled && s["capabilities"]["payload_history"] != true {
            return;
        }
        drop(s);
        ui.request(json!({"op":"archive_apps","enabled":!enabled,"expected_revision":revision}));
    });
    let support = card(page, t("Возможности системы", "System support"));
    let info = label(&support, "");
    ui.watch(move |s, _, busy| {
        toggle.set_sensitive(!busy && s["monitor"].is_boolean());
        toggle.set_label(if s["monitor"] == true {
            t("Остановить сбор данных", "Stop monitoring")
        } else {
            t("Включить мониторинг", "Start monitoring")
        });
        let caps = &s["capabilities"];
        let supported = caps["payload_history"] == true && s["archive_apps"].is_boolean();
        record.set_sensitive(
            (supported || s["archive_apps"] == true) && !busy && s["revision"].is_u64(),
        );
        record.set_label(if s["archive_apps"] == true {
            t("Отключить историю приложений", "Disable app history")
        } else {
            t("Включить историю приложений", "Enable app history")
        });
        show(
            &archive_state,
            if !supported {
                messages::error("payload_history_unavailable")
            } else if s["archive_gap"] == true {
                messages::error("archive_gap")
            } else if s["archive_apps"] == true && s["monitor"] != true {
                t(
                    "Запись приостановлена до включения мониторинга.",
                    "Recording paused until monitoring resumes.",
                )
            } else {
                ""
            },
        );
        show(
            &info,
            &[
                ("engine", t("Движок VPN", "VPN engine")),
                ("xray", "Xray · XHTTP"),
                ("tunnel", t("Системный туннель", "System tunnel")),
                (
                    "managed_tunnel",
                    t("Контроль интернет-трафика", "Internet traffic control"),
                ),
                ("apps", t("Правила для приложений", "App rules")),
                ("launch_groups", t("Группы запуска", "Launch groups")),
                ("wallet", t("Хранилище ключей", "Keyring")),
                ("budget", t("Учёт квоты", "Quota tracking")),
                ("history", t("Архив интерфейсов", "Interface history")),
                ("payload_history", t("История приложений", "App history")),
            ]
            .iter()
            .map(|&(key, name)| {
                format!(
                    "{name}: {}",
                    match caps[key].as_bool() {
                        Some(true) => t("доступно", "available"),
                        Some(false) => t("недоступно", "unavailable"),
                        None => "—",
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        );
    });
    let appearance = card(page, t("Оформление", "Appearance"));
    let theme = choice(
        &appearance,
        t("Тема окна", "Window theme"),
        &[
            t("Системная", "System"),
            t("Светлая", "Light"),
            t("Тёмная", "Dark"),
        ],
    );
    theme.connect_selected_notify(|d| {
        adw::StyleManager::default().set_color_scheme(match d.selected() {
            1 => adw::ColorScheme::ForceLight,
            2 => adw::ColorScheme::ForceDark,
            _ => adw::ColorScheme::Default,
        })
    });
    let motion = choice(
        &appearance,
        t("Движение в этом окне", "Motion in this window"),
        &[
            t("Как в системе", "System default"),
            t("Минимум", "Reduced"),
        ],
    );
    // GTK settings are shared across windows. Scope the CSS to the opted-in
    // window and restore its original stack transition on return to System.
    let css = gtk::CssProvider::new();
    css.load_from_data(".flow-reduced-motion, .flow-reduced-motion * { transition-duration: 0s; transition-delay: 0s; animation-name: none; }");
    let display = gtk::prelude::WidgetExt::display(&ui.window);
    gtk::style_context_add_provider_for_display(
        &display,
        &css,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    ui.window.connect_destroy(move |_| {
        gtk::style_context_remove_provider_for_display(&display, &css);
    });
    let initial = ui.stack.transition_type();
    let owner = Rc::downgrade(ui);
    motion.connect_selected_notify(move |picker| {
        let Some(ui) = owner.upgrade() else { return };
        if picker.selected() == 1 {
            ui.window.add_css_class("flow-reduced-motion");
            ui.stack.set_transition_type(gtk::StackTransitionType::None);
        } else {
            ui.window.remove_css_class("flow-reduced-motion");
            ui.stack.set_transition_type(initial);
        }
    });
    let launch = card(page, t("Быстрый доступ", "Quick access"));
    label(&launch, t(
        "flow --panel открывает компактную панель. Команду можно назначить на сочетание клавиш в настройках рабочего стола.\nflowctl tray добавляет значок, если оболочка поддерживает StatusNotifierItem.\nДля модуля Waybar используйте flowctl watch --format waybar с форматом вывода JSON.",
        "flow --panel opens the quick panel. You can assign it a keyboard shortcut in your desktop settings.\nflowctl tray adds a tray icon on desktops with StatusNotifierItem support.\nFor a Waybar module, use flowctl watch --format waybar with JSON output.",
    )).set_selectable(true);
    label(
        page,
        t(
            "Ctrl+1…8 — разделы · Ctrl+W — закрыть окно · Esc — закрыть панель",
            "Ctrl+1…8: sections · Ctrl+W: close window · Esc: close panel",
        ),
    );
}

#[cfg(test)]
mod limit_tests;

#[cfg(test)]
mod group_limit_tests {
    use super::*;

    fn status() -> Value {
        json!({
            "capabilities":{"group_limits":true,"launch_groups":true,"apps":false,
                "upload_rate":true,"limit_periods":["day","month"]},
            "limit":{"quota":1},
            "app_limits":{"/opt/Work-1":{"quota":2}},
            "group_limits":{"Work-1":{"rate":7,"upload_rate":8,"quota":9,"used":5,
                "period":"month","expires":100},"work-1":{"quota":3}}
        })
    }

    #[test]
    fn group_edits_keep_identity_and_compare_saved_settings_only() {
        let mut s = status();
        let group = LimitScope::Group("Work-1".into());
        let mut draft = LimitDraft::new(Limit::read(group.saved(&s)));
        draft.rate = "44".into();
        draft.duration = 2;
        s["group_limits"]["Work-1"]["used"] = json!(8);
        assert_eq!(
            draft.request(group.clone(), &s, false, 5).unwrap(),
            json!({
                "op":"group_limit","group":"Work-1","rate":44,"upload_rate":8,
                "quota":9,"period":"month","expires":905,
                "expected_limit":{"rate":7,"upload_rate":8,"quota":9,"period":"month","expires":100}
            })
        );
        s["group_limits"]["Work-1"]["upload_rate"] = json!(99);
        for clear in [true, false] {
            assert_eq!(
                draft.request(group.clone(), &s, clear, 5),
                Err("stale_limit")
            );
        }
    }

    #[test]
    fn group_creation_requires_both_capabilities_but_removal_keeps_its_guard() {
        let group = LimitScope::Group("Work-1".into());
        for cap in ["group_limits", "launch_groups"] {
            let mut s = status();
            s["capabilities"][cap] = false.into();
            let draft = LimitDraft::new(Limit::read(group.saved(&s)));
            assert_eq!(
                draft.request(group.clone(), &s, false, 5),
                Err("launch_groups_unavailable")
            );
            assert_eq!(
                draft.request(group.clone(), &s, true, 5).unwrap(),
                json!({
                    "op":"group_limit","group":"Work-1","rate":0,"upload_rate":0,
                    "quota":0,"period":"day","expires":0,
                    "expected_limit":{"rate":7,"upload_rate":8,"quota":9,"period":"month","expires":100}
                })
            );
        }
        let mut s = status();
        let draft = LimitDraft::new(Limit::default());
        for invalid in ["", "/opt/Work-1", "group:Work-1", "bad name", "Work-1 "] {
            assert_eq!(
                draft.request(LimitScope::Group(invalid.into()), &s, true, 5),
                Err("invalid_launch_group")
            );
        }
        s["group_limits"] = Value::Null;
        assert!(!can_create_group_limit(&s));
        assert_eq!(
            draft.request(group, &s, true, 5),
            Err("incompatible_service")
        );
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;

    #[test]
    fn queries_and_replies_keep_layers_separate() {
        let link = HistorySource::Interface("eth0".into());
        let app = HistorySource::Payload(Some("/usr/bin/example".into()));
        assert_eq!(
            link.request(900).unwrap(),
            json!({"op":"history","seconds":900,"interface":"eth0"})
        );
        assert_eq!(
            app.request(3600).unwrap(),
            json!({"op":"history","seconds":3600,"payload":true,"app":"/usr/bin/example"})
        );
        assert_eq!(
            HistorySource::Payload(None).request(900).unwrap(),
            json!({"op":"history","seconds":900,"payload":true})
        );
        assert_eq!(
            HistorySource::Interface(String::new())
                .request(900)
                .unwrap(),
            json!({"op":"history","seconds":900})
        );
        for invalid in ["", "relative", "/bin/../app", "/bin/app\n"] {
            assert!(HistorySource::Payload(Some(invalid.into()))
                .request(900)
                .is_none());
        }
        let response = json!({"history_layer":"payload"});
        assert!(!link.matches(&response));
        assert!(app.matches(&response));
        assert!(!app.matches(&json!({"history_layer":"interface"})));
        assert!(!app.matches(&json!({})));
        assert!(link.matches(&json!({})));
    }

    #[test]
    fn incomplete_previous_range_never_produces_a_delta() {
        let s = json!({"history":[{"samples":5,"rx":42,"tx":0}],
            "previous_history":[{"samples":1,"rx":256,"tx":50}],
            "history_comparable":false});
        let lines = comparison(&s, 604800);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("42 B"));
        assert!(lines[1].contains(t("30 дней", "30 days")));
    }

    #[test]
    fn missing_history_does_not_become_idle_traffic() {
        let mut s = json!({"history":[{"samples":0,"rx":42,"tx":0},{"samples":1}],
            "previous_history":[{"samples":2,"rx":20,"tx":30}]});
        assert_eq!(history_totals(list(&s["history"])), None);
        assert!(!comparison(&s, 900)[0].contains("0 B"));
        assert_eq!(comparison(&s, 900).len(), 2);
        s["history"] = json!([{"samples":5,"rx":0,"tx":0},{"samples":1,"rx":0,"tx":40}]);
        assert_eq!(history_totals(list(&s["history"])), Some([0, 40, 6]));
        let lines = comparison(&s, 900);
        assert!(lines[0].contains("6/900") && lines[1].contains("2/900"));
        assert!(lines[2].contains("−20 B") && lines[2].contains("+10 B"));
        s["history_layer"] = "payload".into();
        let activity = comparison(&s, 900);
        assert!(
            activity[0].contains(t("Передача:", "Activity:")) && !activity[0].contains("6/900")
        );
        s["previous_history"] = json!([]);
        assert_eq!(comparison(&s, 2592000).len(), 2);
    }
}

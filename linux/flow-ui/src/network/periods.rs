use super::*;

const DAY: u64 = 86400;
const RETENTION: u64 = 30 * DAY;

pub fn period_names() -> [&'static str; 5] {
    [
        t("Сейчас", "Now"),
        t("Сегодня", "Today"),
        t("7 дней", "7 days"),
        t("30 дней", "30 days"),
        t("Свой период", "Custom range"),
    ]
}

pub(super) fn supported(s: &Value) -> bool {
    flow_protocol::supports_history_range(s)
}

fn local(n: u64, format: &str) -> String {
    glib::DateTime::from_unix_local(n as i64)
        .and_then(|d| d.format(format))
        .map(|s| s.to_string())
        .unwrap_or_default()
}

fn input(n: u64) -> String {
    local(n, "%Y-%m-%d %H:%M")
}

fn parse(input_text: &str) -> Option<u64> {
    let text = input_text.trim();
    if text.len() != 16 || !text.is_ascii() {
        return None;
    }
    let iso = format!("{}T{}:00", &text[..10], &text[11..]);
    let date = glib::DateTime::from_iso8601(&iso, Some(&glib::TimeZone::local())).ok()?;
    let instant = u64::try_from(date.to_unix()).ok()?;
    // Reject malformed dates and times normalized across a DST gap.
    (input(instant) == text).then_some(instant)
}

fn midnight(now: u64, days: i32) -> Option<u64> {
    let (today, _) = flow_protocol::history_today(now).ok()?;
    match days {
        0 => Some(today),
        -1 => flow_protocol::history_today(today.checked_sub(1)?)
            .ok()
            .map(|r| r.0),
        _ => None,
    }
}

fn minute_end(now: u64) -> u64 {
    now / 60 * 60 + 60
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Range {
    pub seconds: u64,
    pub end: Option<u64>,
    pub extended: bool,
}

impl Range {
    fn new(
        index: u32,
        custom: Option<(u64, u64)>,
        quick: Option<u64>,
        now: u64,
        extended: bool,
    ) -> Result<Self, &'static str> {
        let latest = minute_end(now);
        let invalid = t(
            "Укажите начало и конец за последние 30 дней. Конец должен быть позже начала.",
            "Enter a range within the last 30 days. The end must be after the start.",
        );
        let unsupported = t(
            "Для этого периода обновите flowd до версии IPC 1.5. Доступны 30 дней и быстрые интервалы до 24 часов.",
            "Update flowd to IPC 1.5 for this range. You can use 30 days or a quick range of up to 24 hours.",
        );
        let (seconds, end) = match (index, quick) {
            (3, _) => (RETENTION, None),
            (4, Some(span @ (900 | 3600 | DAY))) => (span, None),
            _ if !extended => return Err(unsupported),
            (1, _) => (
                latest
                    .checked_sub(midnight(now, 0).ok_or(invalid)?)
                    .ok_or(invalid)?,
                Some(latest),
            ),
            (2, _) => (7 * DAY, None),
            (4, None) => {
                let (start, end) = custom.ok_or_else(|| {
                    t(
                        "Введите местную дату и время: ГГГГ-ММ-ДД ЧЧ:ММ.",
                        "Enter local date and time: YYYY-MM-DD HH:MM.",
                    )
                })?;
                (end.checked_sub(start).ok_or(invalid)?, Some(end))
            }
            _ => return Err(invalid),
        };
        let finish = end.unwrap_or(latest);
        if !(60..=RETENTION).contains(&seconds)
            || !seconds.is_multiple_of(60)
            || !finish.is_multiple_of(60)
            || finish > latest
            || finish.saturating_sub(latest.saturating_sub(RETENTION)) < seconds
        {
            return Err(invalid);
        }
        Ok(Self {
            seconds,
            end,
            extended,
        })
    }

    pub fn accepts(self, s: &Value) -> bool {
        if !s["history"].is_array() {
            return false;
        }
        if !self.extended {
            return true;
        }
        let (Some(start), Some(end)) = (s["history_start"].as_u64(), s["history_end"].as_u64())
        else {
            return false;
        };
        end.checked_sub(start) == Some(self.seconds)
            && end.is_multiple_of(60)
            && self.end.is_none_or(|fixed| fixed == end)
            && matches!(s["history_bucket"].as_u64(), Some(60 | 3600))
            && s["history_comparable"].is_boolean()
            && s["previous_history"].is_array()
    }
}

pub fn traffic(ui: &Rc<Ui>, page: &Column) {
    let selector = adw::Squeezer::new();
    let linked = Column::new(Orientation::Horizontal, 0);
    linked.add_css_class("linked");
    let title = t("Период", "Period");
    linked.update_property(&[gtk::accessible::Property::Label(title)]);
    ui.period
        .update_property(&[gtk::accessible::Property::Label(title)]);
    let buttons = period_names().map(gtk::ToggleButton::with_label);
    for (index, button) in buttons.iter().enumerate() {
        button.set_hexpand(true);
        if index != 0 {
            button.set_group(Some(&buttons[0]));
        }
        let period = ui.period.downgrade();
        button.connect_toggled(move |b| {
            if b.is_active() {
                if let Some(period) = period.upgrade() {
                    period.set_selected(index as u32);
                }
            }
        });
        linked.append(button);
    }
    buttons[0].set_active(true);
    selector.add(&linked);
    selector.add(&ui.period);
    page.append(&selector);
    let now = column(16);
    let archive = column(16);
    page.append(&now);
    page.append(&archive);
    archive.set_visible(false);
    monitor(ui, &now, false);
    history(ui, &archive);
    let owner = Rc::downgrade(ui);
    ui.period.connect_selected_notify(move |picker| {
        let index = picker.selected() as usize;
        let Some(button) = buttons.get(index) else {
            return;
        };
        let move_focus = if index == 0 {
            contains_focus(&archive)
        } else {
            contains_focus(&now)
        };
        button.set_active(true);
        now.set_visible(index == 0);
        archive.set_visible(index != 0);
        if move_focus {
            if picker.is_mapped() {
                picker.grab_focus();
            } else {
                button.grab_focus();
            }
        }
        if let Some(ui) = owner.upgrade() {
            if let Some(scroll) = ui
                .stack
                .child_by_name("traffic")
                .and_then(|w| w.downcast::<gtk::ScrolledWindow>().ok())
            {
                scroll.vadjustment().set_value(0.);
            }
            ui.refresh("history_load");
        }
    });
}

pub(super) struct Custom {
    group: Column,
    start: gtk::Entry,
    end: gtk::Entry,
    quick: Rc<Cell<Option<u64>>>,
    editing: Rc<Cell<bool>>,
    yesterday: Button,
}

impl Custom {
    pub fn build(ui: &Rc<Ui>, filters: &Column) -> Self {
        let group = column(8);
        filters.append(&group);
        let shortcuts = Column::new(Orientation::Horizontal, 0);
        shortcuts.add_css_class("linked");
        group.append(&shortcuts);
        let start = entry(&group, t("Начало", "Start"));
        let end = entry(&group, t("Конец (не включая)", "End (exclusive)"));
        label(
            &group,
            t(
                "Местное время · ГГГГ-ММ-ДД ЧЧ:ММ",
                "Local time · YYYY-MM-DD HH:MM",
            ),
        )
        .add_css_class("caption");
        let quick = Rc::new(Cell::new(Some(3600)));
        let editing = Rc::new(Cell::new(false));
        for field in [&start, &end] {
            let weak = Rc::downgrade(ui);
            let guard = editing.clone();
            let preset = quick.clone();
            field.connect_changed(move |_| {
                if !guard.get() {
                    preset.set(None);
                    if let Some(ui) = weak.upgrade() {
                        ui.refresh("history_edit");
                    }
                }
            });
            let weak = Rc::downgrade(ui);
            field.connect_activate(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.refresh("history_load");
                }
            });
        }
        let yesterday = Button::with_label(t("Вчера", "Yesterday"));
        for (b, span) in [
            (Button::with_label(t("15 мин", "15 min")), Some(900)),
            (Button::with_label(t("Час", "Hour")), Some(3600)),
            (Button::with_label(t("24 ч", "24 h")), Some(DAY)),
            (yesterday.clone(), None),
        ] {
            b.set_hexpand(true);
            shortcuts.append(&b);
            let preset = quick.clone();
            let guard = editing.clone();
            let from = start.clone();
            let to = end.clone();
            ui.click(&b, move |ui| {
                preset.set(span);
                if span.is_none() {
                    let now = unix_time();
                    guard.set(true);
                    from.set_text(&midnight(now, -1).map(input).unwrap_or_default());
                    to.set_text(&midnight(now, 0).map(input).unwrap_or_default());
                    guard.set(false);
                }
                ui.refresh("history_load");
            });
        }
        Self {
            group,
            start,
            end,
            quick,
            editing,
            yesterday,
        }
    }

    pub fn display(&self, index: u32, extended: bool) {
        self.group.set_visible(index == 4);
        self.yesterday.set_sensitive(extended);
        self.start.set_editable(extended);
        self.end.set_editable(extended);
    }

    pub fn range(&self, index: u32, extended: bool) -> Result<Range, &'static str> {
        let now = unix_time();
        if index == 4 {
            if let Some(span) = self.quick.get() {
                let end = minute_end(now);
                self.editing.set(true);
                self.start.set_text(&input(end - span));
                self.end.set_text(&input(end));
                self.editing.set(false);
            }
        }
        let custom = parse(&self.start.text()).zip(parse(&self.end.text()));
        Range::new(index, custom, self.quick.get(), now, extended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_and_rolling_periods() {
        let now = parse("2026-01-15 12:34").unwrap() + 59;
        let today = Range::new(1, None, None, now, true).unwrap();
        let end = today.end.unwrap();
        assert_eq!(input(end), "2026-01-15 12:35");
        assert_eq!(input(end - today.seconds), "2026-01-15 00:00");
        assert_eq!(input(midnight(now, -1).unwrap()), "2026-01-14 00:00");
        let midnight = parse("2026-01-15 00:00").unwrap();
        assert_eq!(
            Range::new(1, None, None, midnight, true).unwrap().seconds,
            60
        );
        for (index, seconds) in [(2, 604800), (3, RETENTION)] {
            let range = Range::new(index, None, None, now, true).unwrap();
            assert_eq!(range.seconds, seconds);
            assert_eq!(range.end, None);
        }
        for invalid in [
            "2026-02-29 12:00",
            "2026-01-15 24:00",
            "2026-01-01 1:00",
            "вчера",
        ] {
            assert_eq!(parse(invalid), None);
        }
    }

    #[test]
    fn legacy_requires_both_capability_and_protocol_for_new_ranges() {
        let mut s = json!({"ipc":{"major":1,"minor":4},"capabilities":{"history_range":true}});
        assert!(!supported(&s));
        s["ipc"]["minor"] = json!(5);
        assert!(supported(&s));
        s["capabilities"]["history_range"] = json!(false);
        assert!(!supported(&s));
        let now = 1_800_000_000;
        for index in [1, 2, 4] {
            assert!(Range::new(index, Some((now - 60, now)), None, now, false).is_err());
        }
        assert!(Range::new(3, None, None, now, false).is_ok());
        for span in [900, 3600, DAY] {
            let range = Range::new(4, None, Some(span), now, false).unwrap();
            assert_eq!((range.seconds, range.end), (span, None));
        }
    }

    #[test]
    fn custom_bounds_and_mismatched_replies() {
        let now = 1_800_000_000;
        let end = minute_end(now);
        let custom = |a, b| Range::new(4, Some((a, b)), None, now, true);
        assert!(custom(end - RETENTION, end).is_ok());
        for (a, b) in [
            (end, end),
            (end, end - 60),
            (end - 61, end),
            (end - 60, end + 60),
            (end - RETENTION - 60, end - 60),
        ] {
            assert!(custom(a, b).is_err());
        }
        let range = custom(end - 60, end).unwrap();
        let mut reply = json!({"history":[],"previous_history":[],"history_start":end-60,
            "history_end":end,"history_bucket":60,"history_comparable":true});
        assert!(range.accepts(&reply));
        reply["history_start"] = json!(end - 120);
        reply["history_end"] = json!(end - 60);
        assert!(!range.accepts(&reply));
        reply["history_start"] = json!(end - 60);
        reply["history_end"] = json!(end);
        reply["history_bucket"] = json!(1);
        assert!(!range.accepts(&reply));
    }
}

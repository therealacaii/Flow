use super::*;
use std::collections::{HashMap, HashSet};

mod transfer;
#[cfg(test)]
pub(crate) use transfer::choose_test_file;

pub(super) fn server_name<'a>(s: &'a Value, id: &Value) -> &'a str {
    let profiles = list(&s["profiles"]);
    let profile = match id.as_str() {
        Some(id) => profiles.iter().find(|p| p["id"] == id),
        None => s["selected"]
            .as_u64()
            .and_then(|i| profiles.get(i as usize)),
    };
    profile
        .and_then(|p| p["name"].as_str())
        .unwrap_or(unavailable_server())
}

fn unavailable_server() -> &'static str {
    t("Сервер недоступен", "Server unavailable")
}

// Position zero follows the main server. Explicit bindings survive reordering,
// replacement and temporary keyring locks independently of GTK selection.
struct Servers {
    profiles: Value,
    selected: Option<u64>,
    model: gtk::StringList,
    stale_model: std::cell::OnceCell<gtk::StringList>,
    ids: Vec<String>,
    positions: HashMap<String, u32>,
    limit: usize,
}
impl Servers {
    fn new(s: &Value) -> Self {
        let selected = s["selected"].as_u64();
        let mut labels = vec![format!(
            "{} · {}",
            t("Основной сервер", "Main server"),
            server_name(s, &Value::Null)
                .chars()
                .take(32)
                .collect::<String>()
        )];
        let mut ids = Vec::new();
        let mut positions = HashMap::new();
        for (i, p) in list(&s["profiles"]).iter().enumerate() {
            let id = text(&p["id"]);
            if p["rule_target"] == true && !id.is_empty() {
                positions.insert(id.to_owned(), labels.len() as u32);
                ids.push(id.to_owned());
                labels.push(format!(
                    "{}. {} · {}",
                    i + 1,
                    text(&p["name"]).chars().take(32).collect::<String>(),
                    text(&p["kind"])
                ));
            }
        }
        Self {
            profiles: s["profiles"].clone(),
            selected,
            model: gtk::StringList::new(&labels.iter().map(String::as_str).collect::<Vec<_>>()),
            stale_model: std::cell::OnceCell::new(),
            ids,
            positions,
            limit: num(&s["capabilities"]["rule_servers"]) as usize,
        }
    }
    fn position(&self, id: Option<&str>) -> u32 {
        id.map_or(0, |id| {
            self.positions
                .get(id)
                .copied()
                .unwrap_or(gtk::INVALID_LIST_POSITION)
        })
    }
    fn main_id(&self) -> Option<&str> {
        self.profiles.get(self.selected? as usize)?["id"].as_str()
    }
    fn select(&self, picker: &gtk::DropDown, id: Option<&str>) {
        let pos = self.position(id);
        if pos == gtk::INVALID_LIST_POSITION {
            // GTK can auto-select the first entry. Give stale bindings their
            // own placeholder so choosing Main server is always explicit.
            let model = self.stale_model.get_or_init(|| {
                let model = gtk::StringList::new(&[unavailable_server()]);
                for i in 0..self.model.n_items() {
                    if let Some(label) = self.model.string(i) {
                        model.append(&label);
                    }
                }
                model
            });
            picker.set_model(Some(model));
            picker.set_selected(0);
        } else {
            picker.set_model(Some(&self.model));
            picker.set_selected(pos);
        }
    }
}
const ACTIONS: [&str; 3] = ["proxy", "direct", "block"];
fn action_names() -> [&'static str; 3] {
    [
        t("Прокси", "Proxy"),
        t("Напрямую", "Direct"),
        t("Блокировать", "Block"),
    ]
}
fn index(items: &[&str], v: &Value) -> usize {
    items.iter().position(|&s| s == text(v)).unwrap_or(0)
}
fn optional(target: &mut Value, key: &str, e: &gtk::Entry) {
    let value = e.text();
    if !value.trim().is_empty() {
        target[key] = value.trim().into();
    }
}
fn valid_app(entry: &gtk::Entry) -> bool {
    let path = entry.text();
    path.is_empty() || crate::network::valid_executable(path.as_str())
}
pub(super) fn group_error(name: &str, supported: bool) -> Option<&'static str> {
    if name.is_empty() {
        return None;
    }
    if !flow_policy::valid_launch_group(name) {
        return Some("invalid_launch_group");
    }
    (!supported).then_some("launch_groups_unavailable")
}

fn group_entry(parent: &Column, name: &str) -> gtk::Entry {
    let field = entry(parent, name);
    field.set_placeholder_text(Some("Work-1"));
    let help = messages::error("invalid_launch_group");
    field.set_tooltip_text(Some(help));
    field.update_property(&[gtk::accessible::Property::Description(help)]);
    field
}

fn network(target: &mut Value, d: &gtk::DropDown) {
    match d.selected() {
        1 => target["network"] = "tcp".into(),
        2 => target["network"] = "udp".into(),
        _ => {}
    }
}

struct Rule {
    group: Column,
    expander: gtk::Expander,
    title: Label,
    domain: gtk::Entry,
    exact: gtk::CheckButton,
    cidr: gtk::Entry,
    app: gtk::Entry,
    launch_group: gtk::Entry,
    ports: gtk::Entry,
    network: gtk::DropDown,
    action: gtk::DropDown,
    server_group: Column,
    server: gtk::DropDown,
    binding: Rc<RefCell<Option<String>>>,
}
impl Rule {
    fn value(&self) -> Value {
        let mut v = json!({"action":ACTIONS[self.action.selected() as usize]});
        if v["action"] == "proxy" {
            if let Some(id) = self.binding.borrow().as_deref() {
                v["server"] = id.into();
            }
        }
        optional(&mut v, "domain", &self.domain);
        if v["domain"].is_string() {
            v["exact"] = self.exact.is_active().into();
        }
        optional(&mut v, "cidr", &self.cidr);
        optional(&mut v, "app", &self.app);
        optional(&mut v, "launch_group", &self.launch_group);
        optional(&mut v, "ports", &self.ports);
        network(&mut v, &self.network);
        v
    }
}
struct Editor {
    fields: Column,
    rows: RefCell<Vec<Rule>>,
    fallback: gtk::DropDown,
    revision: Cell<Option<u64>>,
    temporary_catalog: Cell<Option<u64>>,
    output: Label,
    dirty: Cell<bool>,
    servers: RefCell<Servers>,
    syncing: Cell<bool>,
    warning: Label,
    issue: Cell<Option<&'static str>>,
    base_policy: RefCell<Value>,
}
impl Editor {
    fn sync_servers(&self, s: &Value) {
        let servers = self.servers.borrow();
        if servers.profiles == s["profiles"]
            && servers.selected == s["selected"].as_u64()
            && servers.limit == num(&s["capabilities"]["rule_servers"]) as usize
        {
            return;
        }
        drop(servers);
        self.syncing.set(true);
        let next = Servers::new(s);
        for r in self.rows.borrow().iter() {
            next.select(&r.server, r.binding.borrow().as_deref());
        }
        self.servers.replace(next);
        self.syncing.set(false);
        show(&self.output, "");
        self.number();
    }
    fn validate_conditions(&self, ui: &Ui, local_export: bool) -> bool {
        let supported =
            local_export || ui.snapshot.borrow()["capabilities"]["launch_groups"] == true;
        for rule in self.rows.borrow().iter() {
            if let Some(code) = group_error(&rule.launch_group.text(), supported) {
                rule.expander.set_expanded(true);
                rule.launch_group.grab_focus();
                show(&ui.notice, messages::error(code));
                return false;
            }
            if !valid_app(&rule.app) {
                rule.expander.set_expanded(true);
                rule.app.grab_focus();
                show(&ui.notice, messages::error("invalid_app_path"));
                return false;
            }
        }
        true
    }
    fn policy(&self) -> Value {
        let rules: Vec<_> = self.rows.borrow().iter().map(Rule::value).collect();
        json!({"rules":rules,"fallback":ACTIONS[self.fallback.selected() as usize]})
    }
    fn changed(&self) {
        self.dirty.set(true);
        show(&self.output, "");
        self.number();
    }
    fn number(&self) {
        let servers = self.servers.borrow();
        let mut extra = HashSet::new();
        let mut issue = None;
        for (i, r) in self.rows.borrow().iter().enumerate() {
            let mut filters = Vec::new();
            for entry in [&r.domain, &r.cidr, &r.app, &r.ports] {
                if !entry.text().is_empty() {
                    filters.push(entry.text().to_string());
                }
            }
            if !r.launch_group.text().is_empty() {
                filters.push(format!(
                    "{}: {}",
                    t("Группа", "Group"),
                    r.launch_group.text()
                ));
            }
            if r.network.selected() > 0 {
                filters.push(
                    if r.network.selected() == 1 {
                        "TCP"
                    } else {
                        "UDP"
                    }
                    .into(),
                );
            }
            let proxy = r.action.selected() == 0;
            r.server_group.set_visible(proxy);
            let mut action = action_names()[r.action.selected() as usize].to_owned();
            if proxy {
                let binding = r.binding.borrow();
                let pos = servers.position(binding.as_deref());
                if let Some(id) = binding.as_deref() {
                    if pos == gtk::INVALID_LIST_POSITION {
                        issue = Some(if list(&servers.profiles).iter().any(|p| p["id"] == id) {
                            "rule_server_unsupported"
                        } else {
                            "rule_server_missing"
                        });
                    } else if Some(id) != servers.main_id() {
                        extra.insert(id.to_owned());
                    }
                }
                action.push_str(" · ");
                if pos == gtk::INVALID_LIST_POSITION {
                    action.push_str(unavailable_server());
                } else if let Some(name) = servers.model.string(pos) {
                    action.push_str(&name);
                }
            }
            show(
                &r.title,
                &format!("{}. {} → {}", i + 1, filters.join(" · "), action),
            );
        }
        if extra.len() > servers.limit {
            issue = Some("too_many_rule_servers");
        }
        self.issue.set(issue);
        show(
            &self.warning,
            issue.map(messages::error).unwrap_or_default(),
        );
    }
    fn add(self: &Rc<Self>, v: &Value) {
        let group = column(8);
        self.fields.append(&group);
        let title = label(&group, "");
        title.add_css_class("heading");
        let expander = gtk::Expander::new(Some(t("Условия и действие", "Conditions and action")));
        let inner = column(8);
        inset(&inner, 8);
        expander.set_child(Some(&inner));
        group.append(&expander);
        expander.set_expanded(v.is_null());
        let domain = entry(&inner, t("Домен", "Domain"));
        let exact = gtk::CheckButton::with_label(t("Без поддоменов", "Exclude subdomains"));
        exact.set_active(v["exact"] == true);
        inner.append(&exact);
        let cidr = entry(&inner, t("Сеть CIDR", "CIDR network"));
        let app = entry(&inner, t("Путь к приложению", "Application path"));
        let launch_group = group_entry(
            &inner,
            t("Группа запуска (необязательно)", "Launch group (optional)"),
        );
        let ports = entry(&inner, t("Порт или диапазон", "Port or range"));
        let net = choice(
            &inner,
            t("Протокол", "Protocol"),
            &[t("Любой", "Any"), "TCP", "UDP"],
        );
        net.set_selected(index(&["", "tcp", "udp"], &v["network"]) as u32);
        let action = choice(&inner, t("Действие", "Action"), &action_names());
        action.set_selected(index(&ACTIONS, &v["action"]) as u32);
        let server_group = column(4);
        inner.append(&server_group);
        let binding = Rc::new(RefCell::new(v["server"].as_str().map(str::to_owned)));
        let servers = self.servers.borrow();
        let server = gtk::DropDown::new(Some(servers.model.clone()), None::<gtk::Expression>);
        server.set_enable_search(true);
        servers.select(&server, binding.borrow().as_deref());
        drop(servers);
        field(&server_group, t("Сервер правила", "Rule server"), &server);
        let weak = Rc::downgrade(self);
        let target = binding.clone();
        server.connect_selected_notify(move |picker| {
            let Some(ed) = weak.upgrade() else { return };
            if ed.syncing.get() || picker.selected() == gtk::INVALID_LIST_POSITION {
                return;
            }
            let servers = ed.servers.borrow();
            let stale = servers.position(target.borrow().as_deref()) == gtk::INVALID_LIST_POSITION;
            let Some(pos) = picker.selected().checked_sub(u32::from(stale)) else {
                return;
            };
            let id = match pos {
                0 => None,
                n => {
                    let Some(id) = servers.ids.get(n as usize - 1).cloned() else {
                        return;
                    };
                    Some(id)
                }
            };
            target.replace(id);
            if stale {
                ed.syncing.set(true);
                servers.select(picker, target.borrow().as_deref());
                ed.syncing.set(false);
            }
            ed.changed();
        });
        for (key, e) in [
            ("domain", &domain),
            ("cidr", &cidr),
            ("app", &app),
            ("launch_group", &launch_group),
            ("ports", &ports),
        ] {
            e.set_text(text(&v[key]));
            let weak = Rc::downgrade(self);
            e.connect_changed(move |_| {
                if let Some(ed) = weak.upgrade() {
                    ed.changed()
                }
            });
        }
        for d in [&net, &action] {
            let weak = Rc::downgrade(self);
            d.connect_selected_notify(move |_| {
                if let Some(ed) = weak.upgrade() {
                    ed.changed()
                }
            });
        }
        let weak = Rc::downgrade(self);
        exact.connect_toggled(move |_| {
            if let Some(ed) = weak.upgrade() {
                ed.changed()
            }
        });
        let actions = row();
        group.append(&actions);
        for (name, offset) in [
            (t("Выше", "Up"), -1isize),
            (t("Ниже", "Down"), 1),
            (t("Убрать", "Remove"), 0),
        ] {
            let weak = Rc::downgrade(self);
            let item = group.downgrade();
            button(&actions, name).connect_clicked(move |_| {
                let (Some(ed), Some(item)) = (weak.upgrade(), item.upgrade()) else {
                    return;
                };
                let mut rows = ed.rows.borrow_mut();
                let Some(i) = rows.iter().position(|r| r.group == item) else {
                    return;
                };
                if offset == 0 {
                    rows.remove(i);
                    ed.fields.remove(&item);
                } else {
                    let Some(j) = i.checked_add_signed(offset).filter(|j| *j < rows.len()) else {
                        return;
                    };
                    rows.swap(i, j);
                    let previous = j.checked_sub(1).map(|p| &rows[p].group);
                    ed.fields.reorder_child_after(&item, previous);
                }
                drop(rows);
                ed.changed();
            });
        }
        if v.is_null() {
            domain.grab_focus();
        }
        self.rows.borrow_mut().push(Rule {
            group,
            expander,
            title,
            domain,
            exact,
            cidr,
            app,
            launch_group,
            ports,
            network: net,
            action,
            server_group,
            server,
            binding,
        });
    }
    fn replace_rows(self: &Rc<Self>, policy: &Value) {
        if let Some(root) = self.fields.root() {
            if gtk::prelude::RootExt::focus(&root)
                .is_some_and(|field| field.is_ancestor(&self.fields))
            {
                self.fallback.grab_focus();
            }
        }
        for r in self.rows.borrow_mut().drain(..) {
            self.fields.remove(&r.group);
        }
        self.fallback
            .set_selected(index(&ACTIONS, &policy["fallback"]) as u32);
        for r in list(&policy["rules"]) {
            self.add(r);
        }
        self.number();
        show(&self.output, "");
    }
    fn load(self: &Rc<Self>, s: &Value) {
        self.replace_rows(&s["policy"]);
        self.revision.set(s["revision"].as_u64());
        self.temporary_catalog.set(s["temporary_catalog"].as_u64());
        self.base_policy.replace(s["policy"].clone());
        self.dirty.set(false);
    }
}

pub fn build(ui: &Rc<Ui>, page: &Column) {
    let policy = card(page, t("Порядок правил", "Rule order"));
    label(
        &policy,
        t(
            "Срабатывает первое подходящее правило. Прогноз учитывает несохранённые изменения.",
            "First match wins. The preview includes unsaved changes.",
        ),
    );
    let support = label(&policy, "");
    let group_support = label(&policy, "");
    group_support.add_css_class("warning");
    let actions = row();
    policy.append(&actions);
    let help = gtk::Expander::new(Some(t(
        "Как работают правила и группы",
        "How rules and groups work",
    )));
    let details = column(8);
    inset(&details, 8);
    help.set_child(Some(&details));
    policy.append(&help);
    label(
        &details,
        t(
            "Прямые маршруты и выбор сервера для правила доступны только в локальном прокси. Можно назначить до восьми дополнительных серверов без XHTTP. «Основной сервер» следует за выбором в VPN.",
            "Direct routes and per-rule server assignments require the local proxy. You can assign up to eight additional servers without XHTTP. Main server follows your selection in VPN.",
        ),
    );
    label(&details, t(
        "Правила приложений и групп запуска доступны в локальном прокси и в туннеле с контролем трафика. Регистр букв в имени группы важен. Для совпадения должны выполняться все условия правила.",
        "App and launch group rules work with the local proxy and the tunnel with traffic control. Group names are case-sensitive. All conditions in a rule must match.",
    ));
    label(&details, "flowctl run NAME -- /absolute/program [args...]").set_selectable(true);
    label(&details, t(
        "Команда создаёт сеанс POSIX для приложения и его потомков. В туннеле с контролем используйте ту же команду без переменных прокси. В режиме локального прокси переменные действуют только для этого запуска. Программы, которые игнорируют прокси или покидают сеанс, не изолированы.",
        "The command starts the app and its descendants in a POSIX session. With traffic control, use the same command without proxy variables. In local proxy mode, proxy variables apply only to this launch. Apps that ignore the proxy or leave the session are not isolated.",
    ));
    let fields = column(16);
    policy.append(&fields);
    let add = button(&policy, t("Добавить правило", "Add rule"));
    let fallback = choice(
        &policy,
        t("Если нет совпадений", "If nothing matches"),
        &action_names(),
    );
    let hint = label(&policy, "");
    let tunnel_scope = label(&policy, "");
    let warning = label(&policy, "");
    warning.add_css_class("error");
    let apply = button(&policy, t("Сохранить правила", "Save rules"));
    apply.add_css_class("suggested-action");
    let reload = button(&policy, t("Отменить правки", "Discard edits"));
    let preview = card(page, t("Прогноз маршрута", "Route preview"));
    label(&preview,t(
        "Прогноз — расчёт по черновику без сетевого запроса. Он не подтверждает маршрут или действие лимитов. Локальный прокси получает либо домен, либо IP. При нехватке данных он блокирует передачу. В туннеле блокировка домена касается соединения. DNS-запрос может дойти до защищённого резолвера.",
        "The preview simulates draft rules offline. It cannot confirm routing or limit enforcement. The local proxy receives either a domain or an IP. Insufficient information blocks a transfer. In tunnel mode a domain rule blocks the connection; the protected resolver may still receive a DNS query.",
    ));
    let host = entry(&preview, t("Домен", "Domain"));
    let ip = entry(&preview, t("IP-адрес", "IP address"));
    let app = entry(&preview, t("Путь к приложению", "Application path"));
    let preview_app = app.clone();
    let launch_group = group_entry(
        &preview,
        t(
            "Группа запуска для прогноза (необязательно)",
            "Preview launch group (optional)",
        ),
    );
    label(
        &preview,
        t(
            "Введите имя группы с учётом регистра. Оставьте поле пустым, если группа неизвестна.",
            "Enter the case-sensitive group name. Leave it blank if the group is unknown.",
        ),
    );
    let port = entry(&preview, t("Порт", "Port"));
    let net = choice(
        &preview,
        t("Протокол", "Protocol"),
        &[t("Неизвестен", "Unknown"), "TCP", "UDP"],
    );
    net.set_selected(1);
    let destination = label(&preview, "");
    for entry in [&host, &ip] {
        let host = host.downgrade();
        let ip = ip.downgrade();
        let destination = destination.clone();
        entry.connect_changed(move|_|{
            let (Some(host),Some(ip))=(host.upgrade(),ip.upgrade()) else{return};
            let both=!host.text().trim().is_empty() && !ip.text().trim().is_empty();
            show(&destination,if both{
                t("Прокси получит один адрес. Сравните результаты для домена и IP. Оба поля вместе доступны только в расчёте.",
                  "The proxy receives one address. Compare the domain and IP results. Only the simulation uses both fields together.")
            }else{""});
        });
    }
    let plan = button(&preview, t("Показать прогноз", "Preview route"));
    let output = label(&preview, "");
    output.add_css_class("heading");
    let ed = Rc::new(Editor {
        fields,
        rows: RefCell::default(),
        fallback,
        revision: Cell::new(None),
        temporary_catalog: Cell::new(None),
        output,
        dirty: Cell::new(false),
        servers: RefCell::new(Servers::new(&Value::Null)),
        syncing: Cell::new(false),
        warning,
        issue: Cell::new(None),
        base_policy: RefCell::new(Value::Null),
    });
    transfer::build(ui, &ed, &actions);
    let weak = Rc::downgrade(&ed);
    ed.fallback.connect_selected_notify(move |_| {
        if let Some(ed) = weak.upgrade() {
            ed.changed()
        }
    });
    let weak = Rc::downgrade(&ed);
    add.connect_clicked(move |_| {
        if let Some(ed) = weak.upgrade() {
            ed.add(&Value::Null);
            ed.changed();
        }
    });
    let editor = ed.clone();
    ui.click(&reload, move |ui| editor.load(&ui.snapshot.borrow()));
    let editor = ed.clone();
    ui.click(&apply, move |ui| {
        let current = ui.snapshot.borrow();
        if current["locked"] == true || editor.revision.get() != current["revision"].as_u64()
            || editor.temporary_catalog.get() != current["temporary_catalog"].as_u64()
        {
            show(&ui.notice, messages::error("rules_transfer_conflict"));
            return;
        }
        drop(current);
        if let Some(code) = editor.issue.get() {
            show(&ui.notice, messages::error(code));
            return;
        }
        if !editor.validate_conditions(ui, false) {
            return;
        }
        ui.request(json!({"op":"apply","policy":editor.policy(),"expected_revision":editor.revision.get()}));
    });
    for entry in [&host, &app, &ip, &port, &launch_group] {
        let output = ed.output.clone();
        entry.connect_changed(move |_| show(&output, ""));
    }
    let output = ed.output.clone();
    net.connect_selected_notify(move |_| show(&output, ""));
    let editor = ed.clone();
    ui.click(&plan, move |ui| {
        if let Some(code) = editor.issue.get() {
            show(&editor.output, messages::error(code));
            return;
        }
        if !editor.validate_conditions(ui, false) {
            return;
        }
        let supported = ui.snapshot.borrow()["capabilities"]["launch_groups"] == true;
        if let Some(code) = group_error(&launch_group.text(), supported) {
            show(&editor.output, messages::error(code));
            launch_group.grab_focus();
            return;
        }
        if !valid_app(&app) {
            show(&editor.output, messages::error("invalid_app_path"));
            app.grab_focus();
            return;
        }
        let mut query = json!({});
        optional(&mut query, "domain", &host);
        optional(&mut query, "ip", &ip);
        optional(&mut query, "app", &app);
        optional(&mut query, "launch_group", &launch_group);
        if !port.text().trim().is_empty() {
            let Some(n) = port.text().trim().parse::<u16>().ok().filter(|n| *n > 0) else {
                show(
                    &editor.output,
                    t(
                        "Укажите порт от 1 до 65535.",
                        "Enter a port from 1 to 65535.",
                    ),
                );
                return;
            };
            query["port"] = n.into();
        }
        network(&mut query, &net);
        show(&editor.output, "");
        ui.request(json!({"op":"plan","policy":editor.policy(),"query":query}));
    });
    let owner = Rc::downgrade(ui);
    let groups_available = Cell::new(false);
    ui.watch(move |s, op, busy| {
        let usable = s["policy"]["rules"].is_array() && s["revision"].is_u64();
        let groups = s["capabilities"]["launch_groups"] == true;
        if groups_available.replace(groups) != groups {
            show(&ed.output, "");
        }
        show(&group_support, if usable && !groups {
            messages::error("launch_groups_unavailable")
        } else { "" });
        if usable {
            ed.sync_servers(s);
        } else {
            show(&ed.output, "");
        }
        let changed = ed.revision.get() != s["revision"].as_u64();
        let scope_changed = ed.temporary_catalog.get() != s["temporary_catalog"].as_u64();
        // A service change between validation and reply must not silently
        // broaden a rule by dropping its group from the editor.
        let lost_group = usable && (op == "apply" || !groups && !ed.dirty.get() && *ed.base_policy.borrow() != s["policy"])
            && ed.rows.borrow().iter().enumerate().any(|(i, row)| {
                let name = row.launch_group.text();
                !name.is_empty() && text(&s["policy"]["rules"][i]["launch_group"]) != name.as_str()
            });
        if lost_group {
            ed.dirty.set(true);
            show(&ed.output, "");
            if op == "apply" {
                if let Some(ui) = owner.upgrade() {
                    show(&ui.notice, messages::error("launch_group_not_saved"));
                }
            }
        } else if usable && (op == "apply" || !ed.dirty.get() && (scope_changed || *ed.base_policy.borrow() != s["policy"])) {
            ed.load(s);
        } else if usable && changed {
            show(&ed.output, "");
            // Profile or limit edits alone do not conflict with a policy draft.
            if !scope_changed && *ed.base_policy.borrow() == s["policy"] {
                ed.revision.set(s["revision"].as_u64());
            }
        }
        if op == "rule_target" {
            if let Some(ui)=owner.upgrade(){
                if let Some(index)=ui.rule_target.take(){
                    if !usable || ed.dirty.get() || *ed.base_policy.borrow()!=s["policy"] {
                        show(&ui.notice,t("В редакторе есть правки. Сохраните или отмените их, чтобы перейти к действующему правилу.",
                            "Save or discard your draft before opening the active rule."));
                    }else if let Some(r)=ed.rows.borrow().get(index){
                        r.expander.set_expanded(true);
                        r.action.grab_focus();
                        show(&ui.notice,&format!("{} {}",t("Правило","Rule"),index+1));
                    }
                }
            }
        }
        if op == "app_draft" {
            if let Some(ui) = owner.upgrade() {
                if let Some(path) = ui.app_draft.take() {
                    preview_app.set_text(&path);
                    let existing = ed.rows.borrow().iter().position(|r| r.app.text().as_str() == path.as_str());
                    let index = existing.unwrap_or_else(|| {
                        ed.add(&Value::Null);
                        ed.rows.borrow().len() - 1
                    });
                    let rows = ed.rows.borrow();
                    let rule = &rows[index];
                    rule.expander.set_expanded(true);
                    if existing.is_none() {
                        rule.app.set_text(&path);
                        rule.network.set_selected(1);
                        show(&ui.notice, t("Черновик добавлен в конец списка. Проверьте порядок и сохраните после отключения.", "Draft appended. Check its priority and save after disconnecting."));
                    } else {
                        show(&ui.notice, t("Открыто первое правило с этим путём.", "Opened the first rule for this path."));
                    }
                    rule.action.grab_focus();
                }
            }
        }
        let conflict = ed.revision.get() != s["revision"].as_u64()
            || ed.temporary_catalog.get() != s["temporary_catalog"].as_u64();
        show(
            &hint,
            if conflict && usable {
                t("Настройки изменились. Отмените правки, чтобы загрузить новую версию.", "Settings changed. Discard edits to reload.")
            } else if s["locked"] == true {
                messages::error("wallet_locked")
            } else if !editable(s) {
                t("Отключитесь для сохранения.", "Disconnect before saving.")
            } else if s["temporary_policy"] == true {
                t("Правила для временного списка действуют до следующего импорта, возврата к сохранённым профилям или перезапуска службы. Сохранённые правила останутся прежними.",
                  "Temporary rules last until the next import, return to saved profiles or service restart. Saved rules stay unchanged.")
            } else {
                ""
            },
        );
        show(
            &support,
            if s["capabilities"]["apps"] == false {
                t("Служба не может определить владельца соединения. Правила приложений недоступны.", "The service cannot identify connection owners. App rules are unavailable.")
            } else {
                ""
            },
        );
        show(&tunnel_scope, if vpn::managed_supported(s) || s["managed"] == true {
            t("В туннеле с контролем нужны «Прокси» по умолчанию и «Основной сервер» в правилах. Прямые маршруты и блокировка служебного DNS недоступны. Обычный туннель также не поддерживает правила приложений, групп и лимиты.",
              "Traffic control requires Proxy as the default and Main server in proxy rules. Direct routes and blocking internal DNS are unavailable. A standard tunnel also excludes app rules, group rules and limits.")
        } else { "" });
        for r in ed.rows.borrow().iter() {
            r.app.set_sensitive(s["capabilities"]["apps"] == true);
        }
        policy.set_sensitive(usable && !busy);
        preview.set_sensitive(usable && !busy);
        apply.set_sensitive(editable(s) && s["locked"] != true && !conflict);
        if op == "plan" {
            let explain=|d:&Value| match text(&d["kind"]) {
                "matched" | "default" if ACTIONS.contains(&text(&d["action"])) => {
                    let source = d["index"].as_u64().map(|n| format!("{} {}", t("Правило", "Rule"), n + 1)).unwrap_or_else(|| t("По умолчанию", "Default").into());
                    let action=match text(&d["action"]){
                        "proxy"=>t("через прокси","proxy"),
                        "direct"=>t("правило разрешает прямое соединение","rule permits a direct connection"),
                        _=>t("блокировка","block"),
                    };
                    let mut result = format!("{source} → {action}");
                    if d["action"] == "proxy" {
                        result.push_str(&format!(" · {}", server_name(s, &d["server"])));
                    }
                    result
                }
                "uncertain" if !list(&d["missing"]).is_empty() => format!(
                    "{}: {}",
                    t("Прокси заблокирует соединение. Не хватает данных", "The proxy would block the connection. Missing information"),
                    list(&d["missing"])
                        .iter()
                        .map(|v| match text(v) {
                            "app" => t("приложение", "app"),
                            "launch_group" => t("группа запуска", "launch group"),
                            "domain" => t("домен", "domain"),
                            "network" => t("протокол", "protocol"),
                            "port" => t("порт", "port"),
                            "ip" => "IP",
                            _ => "—",
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                _=>t("Решение неизвестно. Прокси заблокирует соединение.","Unknown decision. The proxy would block the connection.").into(),
            };
            let mut rows=Vec::new();
            let examples=&s["examples"];
            let separate = examples["domain_only"].is_object() && examples["ip_only"].is_object();
            if !separate {
                rows.push(format!("{}: {}",t("Прогноз","Preview"),explain(&s["decision"])));
            }
            for (key,name) in [
                ("domain_only",t("Прокси получил домен","Proxy received a domain")),
                ("ip_only",t("Прокси получил IP","Proxy received an IP")),
            ]{
                if examples[key].is_object() {rows.push(format!("{name}: {}",explain(&examples[key])));}
            }
            if separate {
                rows.push(format!("{}: {}", t("Расчёт с обоими полями", "Simulation with both fields"), explain(&s["decision"])));
            }
            for (key,name) in [
                ("subdomain",text(&examples["subdomain_name"])),
                ("other_app",t("Другое приложение при тех же условиях","Another app under the same conditions")),
            ]{
                if examples[key].is_object() {rows.push(format!("{name}: {}",explain(&examples[key])));}
            }
            if let Some(reason) = s["preview"]["tunnel_error"].as_str() {
                rows.push(format!("{}: {}",t("Обычный туннель","Standard tunnel"),messages::error(reason)));
            }
            if vpn::managed_supported(s) {
                let issue = s["preview"]["managed_error"].as_str().or_else(||
                    (!vpn::managed_policy_supported(&ed.policy())).then_some("managed_unsupported_rule"));
                if let Some(reason) = issue {
                    let code = if reason == "tunnel_unsupported_rule" { "managed_unsupported_rule" } else { reason };
                    rows.push(format!("{}: {}",t("Туннель с контролем","Tunnel with traffic control"),messages::error(code)));
                }
            }
            show(&ed.output,&rows.join("\n"));
        }
    });
}

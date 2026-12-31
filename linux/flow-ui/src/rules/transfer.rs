use super::*;
use flow_policy::{
    transfer::{Binding, Document, LIMIT as MAX_BYTES},
    Action, Policy,
};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;

fn read_document(path: &Path) -> Result<Document> {
    let bytes = crate::read_local_file(path, MAX_BYTES).map_err(|code| match code {
        "invalid_file" | "invalid_size" => "invalid_rules_file",
        _ => "rules_read_failed",
    })?;
    Document::parse(&bytes).map_err(|_| "invalid_rules_file")
}

fn write_document(path: &Path, document: &Document) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(document).map_err(|_| "invalid_rules_file")?;
    if bytes.len() > MAX_BYTES {
        return Err("invalid_rules_file");
    }
    // The chooser's overwrite prompt is not a guarantee against a racing writer.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => "rules_file_exists",
            _ => "rules_write_failed",
        })?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "rules_write_failed")
}

#[cfg(test)]
thread_local! {
    static TEST_FILE: RefCell<Option<(bool, PathBuf)>> = const { RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn choose_test_file(export: bool, path: &Path) {
    TEST_FILE.with(|slot| {
        assert!(slot.replace(Some((export, path.to_owned()))).is_none());
    });
}

#[cfg(test)]
async fn choose(_: &Ui, export: bool) -> Result<Option<PathBuf>> {
    TEST_FILE.with(|slot| {
        let (expected, path) = slot.take().expect("unexpected file chooser");
        assert_eq!(expected, export);
        Ok(Some(path))
    })
}

#[cfg(not(test))]
async fn choose(ui: &Ui, export: bool) -> Result<Option<PathBuf>> {
    let (title, action, accept) = if export {
        (
            t("Экспорт правил", "Export rules"),
            gtk::FileChooserAction::Save,
            t("Создать", "Create"),
        )
    } else {
        (
            t("Импорт правил", "Import rules"),
            gtk::FileChooserAction::Open,
            t("Открыть", "Open"),
        )
    };
    let chooser = gtk::FileChooserNative::new(
        Some(title),
        Some(&ui.window),
        action,
        Some(accept),
        Some(t("Отмена", "Cancel")),
    );
    let filter = gtk::FileFilter::new();
    filter.set_name(Some("JSON"));
    filter.add_pattern("*.json");
    filter.add_pattern("*.JSON");
    chooser.add_filter(&filter);
    if export {
        chooser.set_current_name("Flow-rules.json");
    }
    if chooser.run_future().await != gtk::ResponseType::Accept {
        return Ok(None);
    }
    chooser
        .file()
        .filter(|file| file.is_native())
        .and_then(|file| file.path())
        .map(Some)
        .ok_or("rules_local_file")
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Proxy => t("Прокси", "Proxy"),
        Action::Direct => t("Напрямую", "Direct"),
        Action::Block => t("Блокировать", "Block"),
    }
}

fn summary(document: &Document) -> String {
    let mut lines = Vec::new();
    for (i, rule) in document.rules.iter().enumerate() {
        let mut conditions = Vec::new();
        for (name, value) in [
            (
                if rule.exact {
                    t("Точный домен", "Exact domain")
                } else {
                    t("Домен и поддомены", "Domain and subdomains")
                },
                &rule.domain,
            ),
            ("CIDR", &rule.cidr),
            (t("Приложение", "App"), &rule.app),
            (t("Группа запуска", "Launch group"), &rule.launch_group),
            (t("Порты", "Ports"), &rule.ports),
            (t("Протокол", "Protocol"), &rule.network),
        ] {
            if let Some(value) = value {
                conditions.push(format!("{name}: {value}"));
            }
        }
        if conditions.is_empty() {
            conditions.push(t("Все соединения", "All connections").to_owned());
        }
        let mut action = action_name(rule.action).to_owned();
        if rule.action == Action::Proxy {
            action.push_str(" · ");
            action.push_str(
                rule.server
                    .as_deref()
                    .unwrap_or(t("Основной сервер", "Main server")),
            );
        }
        lines.push(format!("{}. {} → {action}", i + 1, conditions.join(" · ")));
    }
    lines.push(format!(
        "{}: {}",
        t("По умолчанию", "Default"),
        action_name(document.fallback)
    ));
    lines.join("\n\n")
}

enum Input {
    App(gtk::Entry),
    Group(gtk::Entry),
    Server(gtk::DropDown),
}

struct Mapping {
    fields: Vec<(String, Input)>,
    ids: Vec<String>,
}

impl Mapping {
    fn new(parent: &Column, document: &Document, servers: &Servers) -> Result<Self> {
        let mut fields = Vec::new();
        let model = gtk::StringList::new(&[t("Выберите сервер…", "Choose a server…")]);
        let references = document.references();
        let has_servers = references.iter().any(|id| id.starts_with("server-"));
        if has_servers {
            for i in 1..servers.model.n_items() {
                let name = servers.model.string(i).ok_or("rules_transfer_conflict")?;
                model.append(&name);
            }
        }
        if !references.is_empty() {
            label(
                parent,
                t(
                    "Назначения на этом компьютере",
                    "Assignments on this computer",
                ),
            )
            .add_css_class("heading");
        }
        for id in references {
            let input = if id.starts_with("app-") {
                Input::App(entry(
                    parent,
                    &format!(
                        "{id} · {}",
                        t("Абсолютный путь к программе", "Absolute executable path")
                    ),
                ))
            } else if id.starts_with("group-") {
                Input::Group(group_entry(
                    parent,
                    &format!("{id} · {}", t("Группа запуска", "Launch group")),
                ))
            } else if id.starts_with("server-") {
                let picker = gtk::DropDown::new(Some(model.clone()), None::<gtk::Expression>);
                picker.set_enable_search(true);
                picker.set_selected(0);
                field(
                    parent,
                    &format!("{id} · {}", t("Сервер", "Server")),
                    &picker,
                );
                Input::Server(picker)
            } else {
                return Err("invalid_rules_file");
            };
            fields.push((id, input));
        }
        Ok(Self {
            fields,
            ids: if has_servers {
                servers.ids.clone()
            } else {
                Vec::new()
            },
        })
    }

    fn bindings(&self, s: &Value) -> Result<Vec<Binding>> {
        let caps = &s["capabilities"];
        let mut bindings = Vec::new();
        for (id, input) in &self.fields {
            let value = match input {
                Input::App(e) => {
                    if caps["apps"] != true {
                        return Err("rules_apps_unavailable");
                    }
                    let path = e.text();
                    if !crate::network::valid_executable(&path) {
                        e.grab_focus();
                        return Err("invalid_app_path");
                    }
                    path.to_string()
                }
                Input::Group(e) => {
                    let name = e.text();
                    if name.is_empty() {
                        e.grab_focus();
                        return Err("invalid_launch_group");
                    }
                    if let Some(code) = group_error(&name, caps["launch_groups"] == true) {
                        e.grab_focus();
                        return Err(code);
                    }
                    name.to_string()
                }
                Input::Server(picker) => {
                    let Some(server) = picker
                        .selected()
                        .checked_sub(1)
                        .and_then(|i| self.ids.get(i as usize))
                    else {
                        picker.grab_focus();
                        return Err("rules_choose_server");
                    };
                    server.clone()
                }
            };
            bindings.push(Binding {
                id: id.clone(),
                value,
            });
        }
        Ok(bindings)
    }

    async fn check_apps(&self, content: &Column, bindings: &[Binding]) -> Result<()> {
        let paths: Vec<_> = bindings
            .iter()
            .enumerate()
            .filter(|(_, binding)| binding.id.starts_with("app-"))
            .map(|(i, binding)| (i, binding.value.clone()))
            .collect();
        if paths.is_empty() {
            return Ok(());
        }
        content.set_sensitive(false);
        let invalid = gio::spawn_blocking(move || {
            paths.into_iter().find_map(|(i, path)| {
                let executable = flow_protocol::executable(&path).is_ok_and(|p| p == path);
                (!executable).then_some(i)
            })
        })
        .await;
        content.set_sensitive(true);
        if let Some(i) = invalid.map_err(|_| "invalid_app_path")? {
            if let Input::App(e) = &self.fields[i].1 {
                e.grab_focus();
            }
            return Err("invalid_app_path");
        }
        Ok(())
    }
}

// Keep the exact revision seen before opening the chooser. The editor can
// otherwise advance its revision during polling when only profiles change.
struct Baseline {
    revision: u64,
    draft: Value,
    selected: Value,
    profiles: Value,
}

impl Baseline {
    fn capture(ui: &Ui, ed: &Editor) -> Result<Self> {
        let s = ui.snapshot.borrow();
        let revision = ed.revision.get().ok_or("rules_transfer_conflict")?;
        if s["revision"].as_u64() != Some(revision)
            || *ed.base_policy.borrow() != s["policy"]
            || ed.temporary_catalog.get() != s["temporary_catalog"].as_u64()
        {
            return Err("rules_transfer_conflict");
        }
        Ok(Self {
            revision,
            draft: ed.policy(),
            selected: s["selected"].clone(),
            profiles: s["profiles"].clone(),
        })
    }

    fn check(&self, ui: &Ui, ed: &Editor) -> Result<()> {
        let s = ui.snapshot.borrow();
        if !ui.window.is_visible()
            || ui.stack.visible_child_name().as_deref() != Some("rules")
            || ui.pending.get()
            || s["revision"].as_u64() != Some(self.revision)
            || ed.revision.get() != Some(self.revision)
            || ed.temporary_catalog.get() != s["temporary_catalog"].as_u64()
            || *ed.base_policy.borrow() != s["policy"]
            || self.draft != ed.policy()
            || self.selected != s["selected"]
            || self.profiles != s["profiles"]
        {
            return Err("rules_transfer_conflict");
        }
        Ok(())
    }
}

fn check_servers(policy: &Policy, s: &Value) -> Result<()> {
    let profiles = list(&s["profiles"]);
    let main = s["selected"]
        .as_u64()
        .and_then(|n| profiles.get(n as usize))
        .and_then(|p| p["id"].as_str());
    let targets: HashSet<_> = profiles
        .iter()
        .filter(|p| p["rule_target"] == true)
        .filter_map(|p| p["id"].as_str())
        .collect();
    let mut extras = HashSet::new();
    for id in policy.rules.iter().filter_map(|r| r.server.as_deref()) {
        if !targets.contains(id) {
            return Err("rule_server_missing");
        }
        if Some(id) != main {
            extras.insert(id);
        }
    }
    if extras.len() > num(&s["capabilities"]["rule_servers"]) as usize {
        return Err("too_many_rule_servers");
    }
    Ok(())
}

fn preview(ui: &Ui, document: &Document, import: bool) -> (gtk::Dialog, Column, Label) {
    let dialog = gtk::Dialog::builder()
        .transient_for(&ui.window)
        .modal(true)
        .destroy_with_parent(true)
        .title(if import {
            t("Импорт правил", "Import rules")
        } else {
            t("Экспорт черновика", "Export draft")
        })
        .default_width(580)
        .default_height(560)
        .build();
    dialog.add_button(t("Отмена", "Cancel"), gtk::ResponseType::Cancel);
    dialog.add_button(
        if import {
            t("Заменить черновик", "Replace draft")
        } else {
            t("Выбрать файл…", "Choose file…")
        },
        gtk::ResponseType::Accept,
    );
    dialog.set_default_response(gtk::ResponseType::Cancel);
    let body = column(12);
    inset(&body, 16);
    dialog.content_area().append(&body);
    label(
        &body,
        if import {
            t("После подтверждения эти правила заменят все правки в окне. Для применения нажмите «Сохранить правила» в редакторе.", "Confirming replaces all edits in this window. To apply the draft, choose Save rules in the editor.")
        } else {
            t("Домены и IP-адреса останутся в файле открытым текстом. Вместо приложений, групп и серверов файл содержит условные имена. Выберите новое имя файла.", "Domains and IP addresses remain in plain text. The file uses placeholders for apps, groups and servers. Choose a new filename.")
        },
    );
    if document.fallback == Action::Direct
        || document.rules.iter().any(|r| r.action == Action::Direct)
    {
        label(
            &body,
            t(
                "Прямые соединения обходят VPN. Сайты могут увидеть ваш IP-адрес.",
                "Direct connections bypass the VPN. Sites may see your IP address.",
            ),
        )
        .add_css_class("warning");
    }
    let content = column(12);
    let scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&content)
        .build();
    body.set_vexpand(true);
    body.append(&scroll);
    label(&content, &summary(document)).set_selectable(true);
    let error = label(&body, "");
    error.add_css_class("error");
    (dialog, content, error)
}

async fn import(ui: &Ui, ed: &Rc<Editor>) -> Result<()> {
    let baseline = Baseline::capture(ui, ed)?;
    let Some(path) = choose(ui, false).await? else {
        return Ok(());
    };
    let document = gio::spawn_blocking(move || read_document(&path))
        .await
        .map_err(|_| "rules_read_failed")??;
    baseline.check(ui, ed)?;
    let (dialog, content, error) = preview(ui, &document, true);
    let mapping = Mapping::new(&content, &document, &ed.servers.borrow())?;
    // Cancel can arrive during the filesystem check, between run_future calls.
    dialog.connect_response(|dialog, response| {
        if response != gtk::ResponseType::Accept {
            gtk::prelude::RootExt::set_focus(dialog, None::<&gtk::Widget>);
            dialog.set_visible(false);
        }
    });
    while dialog.run_future().await == gtk::ResponseType::Accept {
        let resolve = async {
            baseline.check(ui, ed)?;
            let bindings = mapping.bindings(&ui.snapshot.borrow())?;
            if let Some(cancel) = dialog.widget_for_response(gtk::ResponseType::Cancel) {
                cancel.grab_focus();
            }
            dialog.set_response_sensitive(gtk::ResponseType::Accept, false);
            let checked = mapping.check_apps(&content, &bindings).await;
            if !dialog.is_visible() || !dialog.is_mapped() {
                return Err("rules_transfer_conflict");
            }
            dialog.set_response_sensitive(gtk::ResponseType::Accept, true);
            checked?;
            baseline.check(ui, ed)?;
            let s = ui.snapshot.borrow();
            let current = mapping.bindings(&s)?;
            if bindings.len() != current.len()
                || bindings
                    .iter()
                    .zip(&current)
                    .any(|(before, after)| before.id != after.id || before.value != after.value)
            {
                return Err("invalid_rule_bindings");
            }
            let policy = document
                .resolve(&current)
                .map_err(|_| "invalid_rule_bindings")?;
            check_servers(&policy, &s)?;
            serde_json::to_value(policy).map_err(|_| "invalid_rules_file")
        };
        let resolved = resolve.await;
        if !dialog.is_visible() || !dialog.is_mapped() || !ui.window.is_visible() {
            break;
        }
        match resolved {
            Ok(policy) => {
                ed.replace_rows(&policy);
                ed.dirty.set(true);
                show(
                    &ui.notice,
                    t(
                        "Черновик заменён. Проверьте правила и нажмите «Сохранить правила».",
                        "Draft replaced. Review the rules and choose Save rules.",
                    ),
                );
                break;
            }
            Err(code) => {
                show(&error, messages::error(code));
                if code == "rules_transfer_conflict" {
                    dialog.set_response_sensitive(gtk::ResponseType::Accept, false);
                }
            }
        }
    }
    dialog.close();
    Ok(())
}

async fn export(ui: &Ui, ed: &Editor) -> Result<()> {
    if ed.rows.borrow().is_empty() {
        return Err("rules_no_rows");
    }
    if !ed.validate_conditions(ui, true) {
        return Ok(());
    }
    let policy: Policy = serde_json::from_value(ed.policy()).map_err(|_| "invalid_policy")?;
    let document = Document::from_policy(&policy).map_err(|_| "invalid_policy")?;
    let (dialog, _, _) = preview(ui, &document, false);
    let response = dialog.run_future().await;
    dialog.close();
    if response != gtk::ResponseType::Accept {
        return Ok(());
    }
    let Some(path) = choose(ui, true).await? else {
        return Ok(());
    };
    gio::spawn_blocking(move || write_document(&path, &document))
        .await
        .map_err(|_| "rules_write_failed")??;
    show(&ui.notice, t("Файл правил создан.", "Rules file created."));
    Ok(())
}

pub(super) fn build(ui: &Rc<Ui>, ed: &Rc<Editor>, parent: &Column) {
    for (title, importing) in [
        (t("Импорт правил…", "Import rules…"), true),
        (t("Экспорт…", "Export…"), false),
    ] {
        let editor = ed.clone();
        let actions = parent.downgrade();
        ui.click(&button(parent, title), move |ui| {
            let Some(actions) = actions.upgrade() else {
                return;
            };
            // Lock both buttons before yielding to the GTK main context.
            if !actions.is_sensitive() {
                return;
            }
            actions.set_sensitive(false);
            let ui = ui.clone();
            let ed = editor.clone();
            glib::MainContext::default().spawn_local(async move {
                let result = if importing {
                    import(&ui, &ed).await
                } else {
                    export(&ui, &ed).await
                };
                actions.set_sensitive(true);
                if let Err(code) = result {
                    show(&ui.notice, messages::error(code));
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn example() -> Policy {
        serde_json::from_value(json!({
            "fallback":"direct",
            "rules":[{"action":"proxy","domain":"example.org","exact":true,
                "ports":"443","network":"tcp","app":"/opt/local-tool",
                "launch_group":"PrivateGroup","server":"local-id"},
                {"action":"block","cidr":"192.0.2.0/24"}]
        }))
        .unwrap()
    }

    #[test]
    fn preview_shows_conditions_without_local_bindings() {
        let document = Document::from_policy(&example()).unwrap();
        let preview = summary(&document);
        for field in [
            "example.org",
            "443",
            "tcp",
            "192.0.2.0/24",
            "app-1",
            "group-1",
            "server-1",
            action_name(Action::Direct),
        ] {
            assert!(preview.contains(field));
        }
        for local in ["/opt/local-tool", "PrivateGroup", "local-id"] {
            assert!(!preview.contains(local));
        }
        assert!(document.resolve(&[]).is_err());
    }

    #[test]
    fn only_current_eligible_servers_can_be_bound() {
        let mut s = json!({"selected":0,"profiles":[{"id":"other","rule_target":true}],
            "capabilities":{"rule_servers":1}});
        let policy = example();
        assert_eq!(check_servers(&policy, &s), Err("rule_server_missing"));
        s["profiles"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"local-id","rule_target":false}));
        assert_eq!(check_servers(&policy, &s), Err("rule_server_missing"));
        s["profiles"][1]["rule_target"] = true.into();
        assert_eq!(check_servers(&policy, &s), Ok(()));
        s["capabilities"]["rule_servers"] = json!(0);
        assert_eq!(check_servers(&policy, &s), Err("too_many_rule_servers"));
        s["selected"] = json!(1);
        assert_eq!(check_servers(&policy, &s), Ok(()));
    }

    #[test]
    fn private_file_round_trip_and_no_overwrite() {
        let document = Document::from_policy(&example()).unwrap();
        let path = std::env::temp_dir().join(format!("flow-{}.json", glib::uuid_string_random()));
        write_document(&path, &document).unwrap();
        let mode = path.metadata().unwrap().permissions().mode();
        let mut other = document.clone();
        other.fallback = Action::Block;
        let second = write_document(&path, &other);
        let imported = read_document(&path);
        std::fs::remove_file(path).unwrap();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(second, Err("rules_file_exists"));
        assert_eq!(summary(&imported.unwrap()), summary(&document));
    }
}

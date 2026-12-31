//! Optional session-bus launcher. No part of `flow --panel` depends on it.
use futures_lite::StreamExt;
use std::{
    num::NonZeroUsize,
    process::{Command, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use zbus::{
    block_on,
    connection::Builder,
    fdo::DBusProxy,
    message::Type,
    names::{BusName, OwnedUniqueName},
    Connection, MatchRule, MessageStream, Proxy,
};

const SERVICE: &str = "io.flowvpn.Flow.Tray";
const ICON: &str = "io.flowvpn.Flow";
const ITEM: &str = "org.kde.StatusNotifierItem";
const PATH: &str = "/StatusNotifierItem";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
const RETRY: Duration = Duration::from_secs(15);
const COOLDOWN: Duration = Duration::from_secs(2);

type Title = Arc<Mutex<String>>;
type Pixmaps = Vec<(i32, i32, Vec<u8>)>;

struct Item {
    title: Title,
    activate: mpsc::SyncSender<()>,
}

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    #[zbus(property)]
    fn category(&self) -> &str {
        "ApplicationStatus"
    }

    #[zbus(property)]
    fn id(&self) -> &str {
        ICON
    }

    #[zbus(property)]
    fn title(&self) -> String {
        self.title.lock().unwrap().clone()
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        // SNI visibility, independent of VPN state.
        "Active"
    }

    #[zbus(property)]
    fn icon_name(&self) -> &str {
        ICON
    }

    #[zbus(property)]
    fn tool_tip(&self) -> (String, Pixmaps, String, String) {
        (ICON.into(), vec![], self.title(), String::new())
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    fn activate(&self, x: i32, y: i32) {
        let _ = (x, y);
        let _ = self.activate.try_send(());
    }
}

fn panel() -> Command {
    let mut command = Command::new("/usr/bin/flow");
    command
        .arg("--panel")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn launch_panels(requests: mpsc::Receiver<()>) {
    // Rendezvous channel: clicks while the child runs or cools down are discarded.
    while requests.recv().is_ok() {
        let start = Instant::now();
        if let Ok(mut child) = panel().spawn() {
            if child.wait().is_err() {
                return;
            }
        }
        thread::sleep(COOLDOWN.saturating_sub(start.elapsed()));
    }
}

fn connect(item: Item) -> zbus::Result<Connection> {
    // Builder always sets DO_NOT_QUEUE. Neither replace nor be replaced.
    block_on(
        Builder::session()
            .method_timeout(Duration::from_secs(3))
            .serve_at(PATH, item)
            .name(SERVICE)
            .allow_name_replacements(false)
            .replace_existing_names(false)
            .build(),
    )
}

fn register(
    bus: &Connection,
    previous: Option<&OwnedUniqueName>,
) -> zbus::Result<Option<OwnedUniqueName>> {
    // GetNameOwner never auto-starts a watcher. Pin both calls to this exact
    // process so a replacement must pass the host check in its own right.
    block_on(async {
        let owner = DBusProxy::new(bus)
            .await?
            .get_name_owner(BusName::from_static_str(WATCHER)?)
            .await?;
        let watcher = Proxy::new(bus, owner.as_str(), WATCHER_PATH, WATCHER).await?;
        if !watcher
            .get_property::<bool>("IsStatusNotifierHostRegistered")
            .await?
        {
            return Ok(None);
        }
        if previous != Some(&owner) {
            watcher
                .call::<_, _, ()>("RegisterStatusNotifierItem", &(SERVICE,))
                .await?;
        }
        drop(watcher);
        Ok(Some(owner))
    })
}

enum Event {
    HostChanged,
    Status(Option<String>),
}

fn host_changes(bus: &Connection, wake: mpsc::SyncSender<Event>) -> zbus::Result<()> {
    // A replacement host may arrive before the previous host disappears.
    // In that case the property never transitions through false.
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(WATCHER)
        .path(WATCHER_PATH)
        .interface(WATCHER)
        .build()?;
    let mut messages = block_on(MessageStream::for_match_rule(
        rule,
        bus,
        NonZeroUsize::new(8),
    ))?;
    thread::spawn(move || {
        while let Some(Ok(message)) = block_on(messages.next()) {
            if matches!(
                message.header().member().map(|m| m.as_str()),
                Some("StatusNotifierHostRegistered" | "StatusNotifierHostUnregistered")
            ) {
                let _ = wake.try_send(Event::HostChanged);
            }
        }
    });
    Ok(())
}

fn set_title(bus: &Connection, title: &Title, next: String) {
    {
        let mut current = title.lock().unwrap();
        if *current == next {
            return;
        }
        *current = next;
    }
    for signal in ["NewTitle", "NewToolTip"] {
        let _ = block_on(bus.emit_signal(None::<&str>, PATH, ITEM, signal, &()));
    }
}

fn status_worker(permits: mpsc::Receiver<()>, wake: mpsc::SyncSender<Event>) {
    let mut sequence = 0;
    while permits.recv().is_ok() {
        let reply = flow_protocol::call(
            serde_json::json!({"op":"subscribe_status","after":sequence,"indicator":true}),
        );
        let text = reply.ok().and_then(|status| {
            sequence = status["sequence"].as_u64()?;
            // Reuse the CLI phase allowlist; never export the raw reply.
            Some(super::waybar(&status)["text"].as_str()?.to_owned())
        });
        if text.is_none() {
            sequence = 0;
        }
        if wake.send(Event::Status(text)).is_err() {
            break;
        }
    }
}

pub fn run() -> Result<(), String> {
    if flow_protocol::uid() == 0 {
        return Err("unprivileged_user_required".into());
    }
    if !std::path::Path::new("/usr/bin/flow").is_file() {
        return Err("desktop_client_unavailable".into());
    }
    let title = Arc::new(Mutex::new("Flow".into()));
    let (activate, clicks) = mpsc::sync_channel(0);
    let bus = match connect(Item {
        title: title.clone(),
        activate,
    }) {
        Ok(bus) => bus,
        Err(zbus::Error::NameTaken) => return Ok(()),
        Err(_) => return Err("tray_session_unavailable".into()),
    };
    thread::spawn(move || launch_panels(clicks));
    let (wake, updates) = mpsc::sync_channel(2);
    host_changes(&bus, wake.clone()).map_err(|_| "tray_watch_failed")?;
    let (permit, requests) = mpsc::sync_channel(1);
    thread::spawn(move || status_worker(requests, wake));

    let mut owner = None;
    let mut pending = false;
    let mut retry_at = Instant::now();
    while !bus.is_closed() {
        owner = register(&bus, owner.as_ref()).ok().flatten();
        if owner.is_none() {
            set_title(&bus, &title, "Flow".into());
        } else if !pending && Instant::now() >= retry_at {
            permit.send(()).map_err(|_| "tray_status_failed")?;
            pending = true;
        }
        match updates.recv_timeout(RETRY) {
            Ok(Event::HostChanged) => owner = None,
            Ok(Event::Status(text)) => {
                pending = false;
                if text.is_none() {
                    retry_at = Instant::now() + RETRY;
                }
                if owner.is_some() {
                    set_title(&bus, &title, text.unwrap_or_else(|| "Flow".into()));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err("tray_session_closed".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn test_item() -> (Item, mpsc::Receiver<()>) {
        let (activate, clicks) = mpsc::sync_channel(1);
        (
            Item {
                title: Arc::new(Mutex::new("Flow".into())),
                activate,
            },
            clicks,
        )
    }

    #[test]
    fn activation_is_bounded_and_coordinates_never_become_arguments() {
        let (item, clicks) = test_item();
        item.activate(i32::MIN, i32::MAX);
        item.activate(0, 0);
        assert_eq!(clicks.try_iter().count(), 1);
        let command = panel();
        assert_eq!(command.get_program(), "/usr/bin/flow");
        assert_eq!(command.get_args().collect::<Vec<_>>(), ["--panel"]);
    }

    #[test]
    fn sni_visibility_is_independent_of_phase() {
        let (item, _) = test_item();
        *item.title.lock().unwrap() = "Flow · offline".into();
        assert_eq!(item.status(), "Active");
        assert_eq!(item.icon_name(), "io.flowvpn.Flow");
        assert_eq!(item.tool_tip().2, "Flow · offline");
        assert!(!item.item_is_menu());
    }

    #[derive(Clone, Default)]
    struct Fake {
        host: Arc<AtomicBool>,
        registrations: Arc<Mutex<Vec<String>>>,
    }

    #[zbus::interface(name = "org.kde.StatusNotifierWatcher")]
    impl Fake {
        #[zbus(property)]
        fn is_status_notifier_host_registered(&self) -> bool {
            self.host.load(Ordering::SeqCst)
        }

        fn register_status_notifier_item(&self, service: String) {
            self.registrations.lock().unwrap().push(service);
        }
    }

    fn watcher(fake: &Fake) -> Connection {
        block_on(
            Builder::session()
                .serve_at(WATCHER_PATH, fake.clone())
                .name(WATCHER)
                .build(),
        )
        .unwrap()
    }

    #[test]
    #[ignore = "only inside a dedicated dbus-run-session"]
    fn private_session() {
        assert_eq!(std::env::var("FLOW_TRAY_PRIVATE_TEST").as_deref(), Ok("1"));
        let (item, clicks) = test_item();
        let bus = connect(item).unwrap();
        assert!(matches!(
            connect(test_item().0),
            Err(zbus::Error::NameTaken)
        ));
        assert!(register(&bus, None).is_err());
        let fake = Fake::default();
        let first = watcher(&fake);
        assert!(register(&bus, None).unwrap().is_none());
        assert!(fake.registrations.lock().unwrap().is_empty());

        fake.host.store(true, Ordering::SeqCst);
        let owner = register(&bus, None).unwrap().unwrap();
        register(&bus, Some(&owner)).unwrap();
        assert_eq!(*fake.registrations.lock().unwrap(), [SERVICE]);
        block_on(async {
            let proxy = Proxy::new(&first, SERVICE, PATH, ITEM).await.unwrap();
            assert_eq!(
                proxy.get_property::<String>("IconName").await.unwrap(),
                ICON
            );
            proxy
                .call::<_, _, ()>("Activate", &(42_i32, -1_i32))
                .await
                .unwrap();
        });
        clicks.try_recv().unwrap();

        let (send, events) = mpsc::sync_channel(1);
        host_changes(&bus, send).unwrap();
        block_on(first.emit_signal(
            None::<&str>,
            WATCHER_PATH,
            WATCHER,
            "StatusNotifierHostRegistered",
            &(),
        ))
        .unwrap();
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(3)),
            Ok(Event::HostChanged)
        ));
        register(&bus, None).unwrap();
        assert!(block_on(first.release_name(WATCHER)).unwrap());
        let _second = watcher(&fake);
        let replacement = register(&bus, Some(&owner)).unwrap().unwrap();
        assert_ne!(replacement, owner);
        assert_eq!(*fake.registrations.lock().unwrap(), [SERVICE; 3]);
    }
}

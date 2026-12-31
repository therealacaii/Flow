use super::*;
use std::{env, fs, os::unix::fs::MetadataExt};

const WARMUP: usize = 5;
const SAMPLES: usize = 101;

fn command_matches(cmd: &[u8], name: &[u8], display: Option<&[u8]>) -> bool {
    fn basename(path: &[u8]) -> &[u8] {
        path.rsplit(|&b| b == b'/').next().unwrap()
    }
    let mut args = cmd.split(|&b| b == 0);
    let mut program = basename(args.next().unwrap());
    // binfmt_misc can expose the interpreter before the guest executable.
    // -0 overrides guest argv[0]; the following path is still the executable.
    if program.starts_with(b"qemu-") {
        let mut guest = args.next();
        if guest == Some(b"-0".as_slice()) {
            args.next();
            guest = args.next();
        }
        let Some(path) = guest else { return false };
        program = basename(path);
        // binfmt_misc's preserve-argv[0] flag can insert the guest name again.
        if args
            .clone()
            .next()
            .is_some_and(|arg| basename(arg) == program)
        {
            args.next();
        }
    }
    program == name && display.is_none_or(|d| args.next() == Some(d))
}

#[test]
fn private_display_commands() {
    for cmd in [
        b"Xvfb\0:99\0".as_slice(),
        b"/usr/bin/qemu-x86_64\0/usr/bin/Xvfb\0:99\0-screen\0",
        b"/usr/bin/qemu-x86_64\0/usr/bin/Xvfb\0Xvfb\0:99\0",
        b"qemu-aarch64-static\0-0\0Xvfb\0/usr/bin/Xvfb\0:99\0",
    ] {
        assert!(command_matches(cmd, b"Xvfb", Some(b":99")));
        assert!(!command_matches(cmd, b"Xvfb", Some(b":98")));
    }
    assert!(command_matches(
        b"qemu-x86_64\0/usr/bin/dbus-run-session\0--\0",
        b"dbus-run-session",
        None
    ));
    assert!(!command_matches(b"sh\0Xvfb\0:99\0", b"Xvfb", Some(b":99")));
    assert!(!command_matches(
        b"qemu-x86_64\0-0\0Xvfb\0sh\0:99\0",
        b"Xvfb",
        Some(b":99")
    ));
}

fn private_session() {
    let uid = flow_protocol::uid();
    assert!(Path::new("/.dockerenv").is_file() && uid != 0);
    assert!(fs::read_dir("/sys/class/net")
        .unwrap()
        .all(|entry| entry.unwrap().file_name() == "lo"));
    assert_eq!(env::var("GDK_BACKEND").unwrap(), "x11");
    assert_eq!(env::var("GSK_RENDERER").unwrap(), "cairo");
    assert_eq!(env::var("GSETTINGS_BACKEND").unwrap(), "memory");
    assert_eq!(env::var("GTK_A11Y").unwrap(), "none");
    let display = env::var("DISPLAY").unwrap();
    display.strip_prefix(':').unwrap().parse::<u32>().unwrap();
    let bus = env::var("DBUS_SESSION_BUS_ADDRESS").unwrap();
    assert!(bus.starts_with("unix:") && !bus.contains(';'));
    let commands: Vec<_> = fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|p| p.metadata().is_ok_and(|m| m.uid() == uid))
        .filter_map(|p| fs::read(p.join("cmdline")).ok())
        .collect();
    assert!(commands
        .iter()
        .any(|cmd| command_matches(cmd, b"Xvfb", Some(display.as_bytes()))));
    assert!(commands
        .iter()
        .any(|cmd| command_matches(cmd, b"dbus-run-session", None)));

    // build() starts a status request. A non-socket makes dial() fail with
    // PermissionDenied before either connect() or systemd activation.
    let dir = flow_protocol::runtime_dir().unwrap();
    assert!(!dir.exists(), "use a fresh private XDG_RUNTIME_DIR");
    flow_protocol::private_dir(&dir).unwrap();
    fs::File::create_new(dir.join("control.sock")).unwrap();
}

fn memory() -> Value {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let kib = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    json!({"rss_kib": kib("VmRSS:"), "process_hwm_kib": kib("VmHWM:")})
}

fn measure(ui: &Ui, picker: &gtk::DropDown, count: u32) -> Value {
    let before = memory();
    let names = picker
        .model()
        .unwrap()
        .downcast::<gtk::StringList>()
        .unwrap();
    let mut snapshot = managed_fixture();
    snapshot["profiles"] = Value::Array(
        (0..count)
            .map(|i| json!({"id":format!("id-{i}"),"name":format!("Server {i:04}"),"kind":"socks"}))
            .collect(),
    );
    ui.snapshot.replace(snapshot);
    let vpn = ui.stack.visible_child().unwrap();
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut current = 0;
    for i in 0..=WARMUP + SAMPLES {
        // Change the final name to force a full comparison and StringList splice.
        let last = format!("Server {}", i % 2);
        {
            let mut s = ui.snapshot.borrow_mut();
            s["profiles"][count as usize - 1]["name"] = json!(last);
            s["revision"] = json!(2 * i + 1);
            ui.clock.record(&s, vpn::Stamp::now());
        }
        let start = Instant::now();
        ui.refresh("status");
        let refresh = start.elapsed().as_nanos();
        assert_eq!(names.n_items(), count);
        assert_eq!(
            names.string(count - 1).unwrap().as_str(),
            format!("{count}. {last} · socks")
        );
        assert!(picker.is_mapped() && picker.is_sensitive());
        assert_eq!(picker.selected(), current);

        let target = count - 1 - current;
        let start = Instant::now();
        picker.set_selected(target);
        let pick = start.elapsed().as_nanos();
        assert_eq!(picker.selected(), target);

        // Simulate the already decoded select reply, without sending a command.
        {
            let mut s = ui.snapshot.borrow_mut();
            s["selected"] = json!(target);
            s["revision"] = json!(2 * i + 2);
            ui.clock.record(&s, vpn::Stamp::now());
        }
        let start = Instant::now();
        ui.refresh("select");
        let apply = start.elapsed().as_nanos();
        assert_eq!(picker.selected(), target);
        let expected = if target == 0 { "Server 0000" } else { &last };
        assert!(children::<Label>(&vpn).iter().any(|label| {
            label.is_mapped() && label.text().as_str() == format!("{expected} · socks")
        }));
        current = target;

        // Separate iterations by a GTK paint, outside all timed intervals.
        let painted = Rc::new(Cell::new(false));
        let done = painted.clone();
        let clock = picker.frame_clock().unwrap();
        let handler = clock.connect_after_paint(move |_| done.set(true));
        picker.queue_draw();
        until(|| painted.get());
        clock.disconnect(handler);
        if i > WARMUP {
            samples.push(json!({
                "target": target, "refresh_ns": refresh, "pick_ns": pick, "apply_ns": apply
            }));
        }
    }
    assert_eq!(samples.len(), SAMPLES);
    json!({"profiles":count, "before":before, "after":memory(), "samples":samples})
}

#[test]
#[ignore = "requires FLOW_GTK_PERF_JSON, offline Docker, private dbus-run-session and Xvfb"]
fn profile_lists() {
    let output = env::var_os("FLOW_GTK_PERF_JSON").expect("set FLOW_GTK_PERF_JSON");
    assert!(Path::new(&output).is_absolute());
    private_session();
    adw::init().unwrap();
    let app = adw::Application::builder()
        .application_id("io.flowvpn.Flow.Performance")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let ui = build(&app, false, false);
    until(|| !ui.polling.get());
    ui.polling.set(true); // Suppress periodic status requests during the benchmark.
    let vpn = page(&ui, "vpn");
    let picker: gtk::DropDown = labeled(&vpn, t("Сервер", "Server"));
    until(|| picker.is_mapped() && picker.width() > 0);
    let runs: Vec<_> = [100, 1000, 4096]
        .into_iter()
        .map(|count| measure(&ui, &picker, count))
        .collect();
    ui.window.close();
    let report = json!({
        "arch":env::consts::ARCH, "debug_assertions":cfg!(debug_assertions),
        "language":t("ru","en"), "display":"Xvfb / X11 / cairo",
        "warmup_pairs_after_initial_fill":WARMUP, "samples_per_size":SAMPLES,
        "clock":"Instant, synchronous wall time on GTK thread",
        "refresh_ns":"Ui::refresh(status), full workspace, changed last profile",
        "pick_ns":"GtkDropDown::set_selected, alternating last and first",
        "apply_ns":"Ui::refresh(select), full workspace after simulated confirmation",
        "excludes":"fixture updates, input dispatch, button, IPC, frame wait and presentation",
        "frame_presentation_measured":false,
        "memory":"Linux /proc/self/status, one process in ascending size order including fixtures and samples; HWM cumulative",
        "runs":runs
    });
    serde_json::to_writer_pretty(fs::File::create_new(output).unwrap(), &report).unwrap();
}

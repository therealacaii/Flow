use flow_protocol::{call, MAX_IMPORT};
use serde_json::{json, Value};
use std::io::{self, IsTerminal, Read};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitCode};

mod tray;

const HELP: &str = "\
Flow for Linux · flowctl [--json] COMMAND
  status | doctor | waybar
  tray                            Show the optional SNI launcher in this session
  import [--remember]             Read server URIs or a list from stdin
  subscribe [--remember]          Read a single HTTPS subscription URL from stdin
  unlock                          Load saved profiles from Secret Service
  select NUMBER                   Server numbers start at 1
  connect [proxy [PORT]]          SOCKS5 / HTTP CONNECT on 127.0.0.1 (default 1080)
  run GROUP -- /absolute/program [ARG ...]
      Start a new process session. In proxy mode Flow sets ALL_PROXY and
      HTTPS_PROXY. In a managed tunnel it removes proxy variables instead.
  connect tunnel --confirm        Change system routes, DNS and firewall via polkit
      Both tunnel modes allow direct traffic until the firewall is in place.
  connect tunnel --managed --confirm
      Experimental single-user system tunnel. Rejects unidentified flows and
      other users' traffic. Shares app, group and global budgets with the proxy.
      Requires local console access. Excludes the tunnel's own DNS service.
  disconnect [--confirm]          Use --confirm to remove a held system guard
  recover --confirm               Release a held system session after a failure
  cancel                          Cancel a pending start
  monitor on|off
  archive-apps on --confirm | archive-apps off
      Save app paths and proxy payload volumes locally for up to 30 days.
  history 15m|1h|24h|today|7d|30d [INTERFACE|--apps [PATH]]
  history range START END [INTERFACE|--apps [PATH]]
      Use Unix seconds on minute boundaries within the last 30 days.
      END is exclusive. Today starts at local midnight. Use --json for comparison.
  limit DOWN_BPS QUOTA_BYTES [UNTIL_UNIX] [--upload UP_BPS] [--period day|month]
  app-limit EXE DOWN_BPS QUOTA_BYTES [UNTIL_UNIX] [--upload UP_BPS] [--period day|month]
  group-limit GROUP DOWN_BPS QUOTA_BYTES [UNTIL_UNIX] [--upload UP_BPS] [--period day|month]
  limits                          Per-app budgets. Calendar days/months in UTC.
  group-limits                    Budgets shared by all launches with the same group name
  Rates are bytes per second. Zero disables a field. Use 0 0 to clear all limits.
  An omitted upload rate or period is kept when editing an existing limit.
  policy                          Print the active routing policy
  apply REVISION                  Read a replacement policy as JSON from stdin
  plan                            Read {\"query\":{...},\"policy\":{...}} from stdin
  explain                         Compare the plan with related offline examples
  routes export                   Print portable JSON, including domains and IPs
  routes inspect                  Read portable JSON; print preview and bindings to fill in
  routes resolve                  Validate completed bindings without changing anything
  routes replace REV --confirm    Replace saved rules from the completed preview on stdin
  diagnose HOST                   Check HTTPS through the active session
  watch [--format waybar]         Stream status changes as JSON lines
  --version
Never pass a profile, subscription URL or credentials as command arguments.";

fn input() -> Result<String, String> {
    let mut s = String::new();
    if io::stdin().is_terminal() {
        return Err("redirect_stdin_to_avoid_echo".into());
    }
    io::stdin()
        .take((MAX_IMPORT + 1) as u64)
        .read_to_string(&mut s)
        .map_err(|_| "invalid_input")?;
    if s.trim().is_empty() || s.len() > MAX_IMPORT {
        return Err("invalid_input".into());
    }
    Ok(s)
}

fn number(s: &str) -> Result<u64, String> {
    s.parse().map_err(|_| "invalid_number".into())
}

fn limits(app: Option<&str>, args: &[&str]) -> Result<Value, String> {
    let [rate, quota, rest @ ..] = args else {
        return Err("invalid_limit".into());
    };
    let mut rest = rest;
    let mut request = json!({"op":"limit","rate":number(rate)?,"quota":number(quota)?,"expires":0});
    if let Some(path) = app {
        request["op"] = "app_limit".into();
        request["app"] = path.into();
    }
    if rest.first().is_some_and(|s| !s.starts_with("--")) {
        request["expires"] = number(rest[0])?.into();
        rest = &rest[1..];
    }
    while let [flag, arg, tail @ ..] = rest {
        match *flag {
            "--upload" if request["upload_rate"].is_null() => {
                request["upload_rate"] = number(arg)?.into()
            }
            "--period" if request["period"].is_null() && matches!(*arg, "day" | "month") => {
                request["period"] = (*arg).into()
            }
            _ => return Err("invalid_limit".into()),
        }
        rest = tail;
    }
    if !rest.is_empty() {
        return Err("invalid_limit".into());
    }
    Ok(request)
}

fn history(args: &[&str]) -> Result<Value, String> {
    let (seconds, end, filter) = match args {
        ["range", start, end, rest @ ..] => {
            let (start, end) = (number(start)?, number(end)?);
            let seconds = end.checked_sub(start).ok_or("invalid_period")?;
            if !start.is_multiple_of(60)
                || !end.is_multiple_of(60)
                || !(60..=2592000).contains(&seconds)
            {
                return Err("invalid_period".into());
            }
            (seconds, Some(end), rest)
        }
        ["today", rest @ ..] => {
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "invalid_period")?
                .as_secs();
            let (start, end) = flow_protocol::history_today(at)?;
            (end - start, Some(end), rest)
        }
        [period, rest @ ..] => {
            let seconds = match *period {
                "15m" => 900,
                "1h" => 3600,
                "24h" => 86400,
                "7d" => 604800,
                "30d" => 2592000,
                _ => return Err("invalid_period".into()),
            };
            (seconds, None, rest)
        }
        _ => return Err("invalid_period".into()),
    };
    let mut request = match filter {
        ["--apps"] | ["--apps", _] => {
            json!({"op":"history","seconds":seconds,"payload":true,"app":filter.get(1)})
        }
        [] | [_] => json!({"op":"history","seconds":seconds,"interface":filter.first()}),
        _ => return Err("invalid_command".into()),
    };
    if let Some(end) = end {
        request["end"] = end.into();
    }
    Ok(request)
}

fn command(args: &[&str]) -> Result<Value, String> {
    let value = match args {
        [] | ["status"] | ["waybar"] | ["policy"] | ["limits"] | ["group-limits"] => {
            json!({"op":"status"})
        }
        [op @ ("doctor" | "unlock")] => json!({"op":op}),
        [op @ ("import" | "subscribe")] | [op @ ("import" | "subscribe"), "--remember"] => {
            json!({"op":op,"text":input()?,"remember":args.len()==2})
        }
        ["select", index] => {
            json!({"op":"select","index":number(index)?.checked_sub(1).ok_or("invalid_index")?})
        }
        ["connect"] | ["connect", "proxy"] => json!({"op":"connect","mode":"proxy","port":1080}),
        ["connect", "proxy", port] => json!({"op":"connect","mode":"proxy","port":number(port)?}),
        ["connect", "tunnel", "--confirm"] | ["connect", "tunnel", "--managed", "--confirm"] => {
            let s = call(json!({"op":"doctor"}))?;
            let mut req =
                json!({"op":"connect","mode":"tunnel","port":0,"expected_revision":s["revision"]});
            if args.len() == 4 {
                if !flow_protocol::supports_managed(&s) {
                    return Err("managed_unavailable".into());
                }
                req["managed"] = true.into();
            }
            req
        }
        ["cancel"] => {
            let s = call(json!({"op":"status"}))?;
            if s["phase"] != "starting" {
                return Err("no_pending_start".into());
            }
            json!({"op":"cancel","session":s["session"]})
        }
        ["disconnect"] | ["disconnect", "--confirm"] | ["recover", "--confirm"] => {
            let s = call(json!({"op":"status"}))?;
            if matches!(s["phase"].as_str(), Some("blocked" | "unverified")) && args.len() != 2 {
                return Err("confirm_release_required".into());
            }
            if args[0] == "recover"
                && !matches!(s["phase"].as_str(), Some("blocked" | "unverified"))
            {
                return Err("no_held_session".into());
            }
            json!({"op":"disconnect","session":s["session"]})
        }
        ["monitor", v @ ("on" | "off")] => json!({"op":"monitor","enabled":*v=="on"}),
        ["archive-apps", "on", "--confirm"] => json!({"op":"archive_apps","enabled":true}),
        ["archive-apps", "off"] => json!({"op":"archive_apps","enabled":false}),
        ["history", rest @ ..] => history(rest)?,
        ["limit", options @ ..] => limits(None, options)?,
        ["app-limit", app, options @ ..] => limits(Some(app), options)?,
        ["group-limit", group, options @ ..] => {
            if !flow_policy::valid_launch_group(group) {
                return Err("invalid_launch_group".into());
            }
            let mut request = limits(None, options)?;
            request["op"] = "group_limit".into();
            request["group"] = (*group).into();
            request
        }
        ["apply", rev] => {
            let policy: Value = serde_json::from_str(&input()?).map_err(|_| "invalid_policy")?;
            json!({"op":"apply","expected_revision":number(rev)?,"policy":policy})
        }
        ["plan" | "explain"] => {
            let mut value: Value = serde_json::from_str(&input()?).map_err(|_| "invalid_plan")?;
            value
                .as_object_mut()
                .ok_or("invalid_plan")?
                .insert("op".into(), json!("plan"));
            value
        }
        ["diagnose", host] => json!({"op":"diagnose","host":host}),
        _ => return Err("invalid_command: flowctl --help".into()),
    };
    Ok(value)
}

fn doctor() -> Value {
    let probe = call(json!({"op":"doctor"}));
    json!({"arch":std::env::consts::ARCH,"os":std::env::consts::OS,"ipc":flow_protocol::MAJOR,
        "systemd":Path::new("/run/systemd/system").is_dir(),"tun_device":Path::new("/dev/net/tun").exists(),
        "cgroup_v2":Path::new("/sys/fs/cgroup/cgroup.controllers").is_file(),
        "wayland":std::env::var_os("WAYLAND_DISPLAY").is_some(),"x11":std::env::var_os("DISPLAY").is_some(),
        "service":probe.as_ref().map(|s|&s["capabilities"]).ok(),"error":probe.err()})
}

fn waybar(value: &Value) -> Value {
    let phase = value["phase"]
        .as_str()
        .filter(|s| {
            matches!(
                *s,
                "offline"
                    | "starting"
                    | "proxy"
                    | "tunnel"
                    | "blocked"
                    | "unverified"
                    | "stopping"
                    | "failed"
            )
        })
        .unwrap_or("unknown");
    json!({"text":format!("Flow · {phase}"),"class":phase,"tooltip":"Flow VPN"})
}

fn routes(args: &[&str]) -> Result<Value, String> {
    use flow_policy::transfer::{Document, Import};
    match args {
        ["export"] => {
            let snapshot = call(json!({"op":"status"}))?;
            if snapshot["recovery_only"] == true {
                return Err("settings_unavailable".into());
            }
            let policy =
                serde_json::from_value(snapshot["policy"].clone()).map_err(|_| "invalid_policy")?;
            let doc = Document::from_policy(&policy)?;
            Ok(json!(doc))
        }
        ["inspect"] => {
            let doc = Document::parse(input()?.as_bytes())?;
            let bindings = doc
                .references()
                .into_iter()
                .map(|id| json!({"id":id,"value":null}))
                .collect::<Vec<_>>();
            Ok(json!({"document":doc,"bindings":bindings}))
        }
        ["resolve"] | ["replace", _, "--confirm"] => {
            let import: Import =
                serde_json::from_str(&input()?).map_err(|_| "invalid_route_document")?;
            let policy = import.document.resolve(&import.bindings)?;
            for binding in import.bindings.iter().filter(|b| b.id.starts_with("app-")) {
                if flow_protocol::executable(&binding.value).as_deref().ok() != Some(&binding.value)
                {
                    return Err("invalid_app_path".into());
                }
            }
            if args[0] == "resolve" {
                return Ok(json!(policy));
            }
            let result =
                call(json!({"op":"apply","expected_revision":number(args[1])?,"policy":policy}))?;
            Ok(
                json!({"revision":result["revision"],"rules":policy.rules.len(),
                "temporary_policy":result["temporary_policy"] == true}),
            )
        }
        _ => Err("invalid_command: flowctl --help".into()),
    }
}

fn managed_session(s: &Value) -> bool {
    s["mode"] == "tunnel"
        && s["managed"] == true
        && matches!(s["phase"].as_str(), Some("tunnel" | "unverified"))
        && s["generation"].as_u64().is_some_and(|id| id != 0)
}

// Never pass a program, environment or argv to the daemon or system broker.
// The unprivileged CLI supervises its own child in a new POSIX session.
fn launch(
    expected: Option<(u64, u64)>,
    group: &str,
    program: &str,
    argv: &[&str],
) -> Result<(), String> {
    if flow_protocol::uid() == 0 {
        return Err("unprivileged_user_required".into());
    }
    if !flow_policy::valid_launch_group(group) {
        return Err("invalid_launch_group".into());
    }
    if !Path::new(program).is_absolute() || !Path::new(program).is_file() {
        return Err("absolute_program_required".into());
    }
    let s = call(json!({"op":"status"}))?;
    let managed = managed_session(&s);
    if (s["phase"] != "proxy" && !managed) || s["capabilities"]["launch_groups"] != true {
        return Err("local_proxy_required".into());
    }
    let active = (
        s["session"].as_u64().ok_or("stale_session")?,
        s["generation"].as_u64().ok_or("stale_session")?,
    );
    if let Some(expected) = expected {
        if expected != active {
            return Err("stale_session".into());
        }
    } else {
        // --fork is needed when the calling shell already made us its group
        // leader. setsid --wait propagates the supervised command's exit code.
        let _ = Command::new("/usr/bin/setsid")
            .args([
                "--fork",
                "--wait",
                "--",
                "/usr/bin/flowctl",
                "__run-session",
                &active.0.to_string(),
                &active.1.to_string(),
                group,
                "--",
                program,
            ])
            .args(argv)
            .exec();
        return Err("launch_unavailable".into());
    }
    let marker =
        flow_protocol::launch_marker(std::process::id()).map_err(|_| "launch_unavailable")?;
    let _guard =
        std::os::unix::net::UnixDatagram::bind_addr(&marker).map_err(|_| "launch_unavailable")?;
    let ready = call(
        json!({"op":"enter_group","name":group,"session":s["session"],
        "generation":s["generation"]}),
    )?;
    let authorized = if managed {
        managed_session(&ready)
    } else {
        ready["phase"] == "proxy"
    };
    if !authorized || ready["session"] != s["session"] || ready["generation"] != s["generation"] {
        return Err("stale_session".into());
    }
    let mut command = Command::new(program);
    command.args(argv);
    for key in [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        command.env_remove(key);
    }
    if !managed {
        let port = ready["port"]
            .as_u64()
            .filter(|p| (1024..=65535).contains(p))
            .ok_or("invalid_port")?;
        let socks = format!("socks5h://127.0.0.1:{port}");
        let connect = format!("http://127.0.0.1:{port}");
        command
            .env("ALL_PROXY", &socks)
            .env("all_proxy", &socks)
            .env("HTTPS_PROXY", &connect)
            .env("https_proxy", &connect);
    }
    let outcome = command.status().map_err(|_| "launch_failed")?;
    std::process::exit(
        outcome
            .code()
            .unwrap_or_else(|| 128 + outcome.signal().unwrap_or(1)),
    )
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut args: Vec<_> = argv.iter().map(String::as_str).collect();
    let json = args.first() == Some(&"--json") || args.as_slice() == ["status", "--json"];
    if args.first() == Some(&"--json") {
        args.remove(0);
    } else if json {
        args.pop();
    }
    match args.as_slice() {
        ["tray"] if !json => return tray::run(),
        ["routes", options @ ..] => {
            let value = routes(options)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&value).map_err(|_| "invalid_result")?
            );
            return Ok(());
        }
        ["run", group, "--", program, argv @ ..] if !json => {
            return launch(None, group, program, argv)
        }
        ["__run-session", session, generation, group, "--", program, argv @ ..] if !json => {
            return launch(
                Some((number(session)?, number(generation)?)),
                group,
                program,
                argv,
            )
        }
        ["--help"] | ["-h"] | ["help"] => {
            println!("{HELP}");
            return Ok(());
        }
        ["--version"] => {
            println!(
                "flowctl {} (IPC {}.{})",
                flow_protocol::PACKAGE_VERSION,
                flow_protocol::MAJOR,
                flow_protocol::MINOR
            );
            return Ok(());
        }
        ["doctor"] => {
            println!("{}", doctor());
            return Ok(());
        }
        ["watch"] | ["watch", "--format", "waybar"] => {
            let mut sequence = 0;
            let mut last = None;
            let mut compact = false;
            loop {
                let mut request = json!({"op":"subscribe_status","after":sequence});
                if compact {
                    request["indicator"] = true.into();
                }
                let s = call(request)?;
                compact |= args.len() == 3 && s["capabilities"]["indicator"] == true;
                let current = s["sequence"].as_u64().ok_or("bad_sequence")?;
                if current != sequence {
                    let output = if args.len() == 3 { waybar(&s) } else { s };
                    if last.as_ref() != Some(&output) {
                        use std::io::Write;
                        if writeln!(io::stdout().lock(), "{output}").is_err() {
                            return Ok(());
                        }
                        last = Some(output);
                    }
                    sequence = current;
                }
            }
        }
        _ => {}
    }
    let mut request = command(&args)?;
    match request["op"].as_str() {
        Some("history")
            if (request.get("end").is_some() || request["seconds"] == 604800)
                && !flow_protocol::supports_history_range(&call(json!({"op":"status"}))?) =>
        {
            return Err("history_range_unavailable".into());
        }
        Some("select" | "connect" | "archive_apps") if request["expected_revision"].is_null() => {
            let current = call(json!({"op":"status"}))?;
            request["expected_revision"] = current["revision"].clone();
        }
        Some("limit" | "app_limit" | "group_limit") => {
            let current = call(json!({"op":"status"}))?;
            if let Some(path) = request["app"].as_str() {
                // Keep an exact stored key editable (including removal after
                // uninstall); resolve aliases before looking up a new limit.
                if current["app_limits"].get(path).is_none() {
                    request["app"] = flow_protocol::executable(path)
                        .map_err(|_| "invalid_app_path")?
                        .into();
                }
            }
            let limit = if let Some(name) = request["group"].as_str() {
                if current["capabilities"]["group_limits"] != true {
                    return Err("group_limits_unavailable".into());
                }
                &current["group_limits"][name]
            } else if let Some(app) = request["app"].as_str() {
                &current["app_limits"][app]
            } else {
                &current["limit"]
            };
            request["expected_limit"] = json!({"rate":limit["rate"].as_u64().unwrap_or_default(),
                "quota":limit["quota"].as_u64().unwrap_or_default(),
                "expires":limit["expires"].as_u64().unwrap_or_default()});
            if current["capabilities"]["upload_rate"] == true {
                let upload = limit["upload_rate"].as_u64().unwrap_or_default();
                let period = limit["period"].as_str().unwrap_or("day");
                request["expected_limit"]["upload_rate"] = upload.into();
                request["expected_limit"]["period"] = period.into();
                let clear = request["rate"] == 0
                    && request["quota"] == 0
                    && request["upload_rate"].as_u64().unwrap_or(0) == 0;
                if request["upload_rate"].is_null() {
                    request["upload_rate"] = if clear { 0 } else { upload }.into();
                }
                if request["period"].is_null() {
                    request["period"] = if clear { "day" } else { period }.into();
                }
            } else if !request["upload_rate"].is_null() || !request["period"].is_null() {
                return Err("incompatible_service".into());
            }
        }
        _ => {}
    }
    let require_managed = request["op"] == "connect" && request["managed"] == true;
    let history_bounds = if request["op"] == "history" {
        request["end"].as_u64().zip(request["seconds"].as_u64())
    } else {
        None
    };
    let value = call(request)?;
    if let Some((end, seconds)) = history_bounds {
        if !flow_protocol::supports_history_range(&value)
            || value["history_end"] != end
            || value["history_start"]
                .as_u64()
                .and_then(|start| end.checked_sub(start))
                != Some(seconds)
        {
            return Err("history_range_unconfirmed".into());
        }
    }
    if require_managed
        && (!flow_protocol::supports_managed(&value)
            || value["managed"] != true
            || value["mode"] != "tunnel")
    {
        return Err("managed_unconfirmed".into());
    }
    let phase = value["phase"].as_str().unwrap_or("unknown");
    if args.first() == Some(&"waybar") {
        println!("{}", waybar(&value));
    } else if json {
        println!("{value}");
    } else if matches!(args.first(), Some(&"explain" | &"plan")) {
        println!(
            "{:#}",
            json!({"decision":value["decision"],"examples":value["examples"],"preview":value["preview"]})
        );
    } else if matches!(
        args.first(),
        Some(
            &"policy"
                | &"history"
                | &"diagnose"
                | &"limits"
                | &"app-limit"
                | &"group-limit"
                | &"group-limits"
        )
    ) {
        let key = match args[0] {
            "diagnose" => "diagnostic",
            "limits" | "app-limit" => "app_limits",
            "group-limit" | "group-limits" => "group_limits",
            other => other,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&value[key]).map_err(|_| "invalid_result")?
        );
    } else {
        println!(
            "Flow: {phase}  ·  revision {}  ·  session {}",
            value["revision"], value["session"]
        );
        if value["temporary_policy"] == true {
            println!("Temporary list: rule changes last until the next import, unlock or daemon restart.");
        }
        if phase == "starting" && value["mode"] == "tunnel" {
            println!("Traffic may go directly to the network until the firewall is in place.");
        }
        if value["managed"] == true {
            println!("Managed system tunnel · single user · admitted TCP/UDP payload · service DNS excluded");
        }
        if let Some(e) = value["error"].as_str() {
            eprintln!("Flow: {e}");
        }
        if phase == "proxy" {
            println!(
                "SOCKS5 / HTTP CONNECT: 127.0.0.1:{} (configured applications only)",
                value["port"]
            );
        }
        if let Some(profiles) = value["profiles"].as_array() {
            for (i, p) in profiles.iter().enumerate() {
                println!(
                    "{} {}. {} [{}]",
                    if i as u64 == value["selected"].as_u64().unwrap_or(u64::MAX) {
                        "*"
                    } else {
                        " "
                    },
                    i + 1,
                    p["name"].as_str().unwrap_or("?"),
                    p["kind"].as_str().unwrap_or("?")
                );
            }
        }
        if value["locked"] == true {
            println!("Unlock saved profiles: flowctl unlock");
        }
        let limit = &value["limit"];
        if limit.is_object() {
            let upload = limit["upload_rate"].as_u64().unwrap_or_default();
            if limit["quota"] != 0 || limit["rate"] != 0 || upload != 0 {
                println!(
                    "Local proxy: {} B/s down, {} B/s up, {} of {} B reserved this {} (UTC). Zero means unlimited.",
                    limit["rate"], upload,limit["used"], limit["quota"],limit["period"].as_str().unwrap_or("day")
                );
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("flowctl: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_periods_and_filters_keep_legacy_requests_unchanged() {
        for (period, seconds) in [
            ("15m", 900),
            ("1h", 3600),
            ("24h", 86400),
            ("7d", 604800),
            ("30d", 2592000),
        ] {
            assert_eq!(
                command(&["history", period]).unwrap(),
                json!({"op":"history","seconds":seconds,"interface":null})
            );
        }
        assert_eq!(
            command(&["history", "range", "60", "180", "--apps", "/bin/test"]).unwrap(),
            json!({"op":"history","seconds":120,"end":180,"payload":true,"app":"/bin/test"})
        );
        assert_eq!(
            command(&["history", "range", "60", "120", "eth0"]).unwrap(),
            json!({"op":"history","seconds":60,"end":120,"interface":"eth0"})
        );
        for (start, end) in [
            ("60", "60"),
            ("180", "120"),
            ("61", "121"),
            ("0", "2592060"),
            ("0", "18446744073709551616"),
        ] {
            assert!(command(&["history", "range", start, end]).is_err());
        }
        assert!(command(&["history", "range", "60", "120", "eth0", "--apps"]).is_err());
    }

    #[test]
    fn history_range_requires_a_versioned_capability() {
        let mut s = json!({"ipc":{"major":1,"minor":5},"capabilities":{"history_range":true}});
        assert!(flow_protocol::supports_history_range(&s));
        s["ipc"]["major"] = json!(2);
        assert!(!flow_protocol::supports_history_range(&s));
        s["ipc"] = json!({"major":1,"minor":4});
        assert!(!flow_protocol::supports_history_range(&s));
        s["ipc"]["minor"] = json!(5);
        s["capabilities"] = json!({});
        assert!(!flow_protocol::supports_history_range(&s));
        assert!(flow_protocol::history_today(u64::MAX).is_err());
    }

    #[test]
    fn managed_tunnel_requires_a_versioned_capability() {
        let mut s = json!({"ipc":{"major":1,"minor":3},"capabilities":{"managed_tunnel":true,"managed_error":null}});
        assert!(!flow_protocol::supports_managed(&s));
        s["ipc"]["minor"] = json!(4);
        assert!(flow_protocol::supports_managed(&s));
        s["capabilities"]
            .as_object_mut()
            .unwrap()
            .remove("managed_error");
        assert!(!flow_protocol::supports_managed(&s));
    }
    #[test]
    fn waybar_excludes_session_and_private_profile_metadata() {
        let payload = waybar(
            &json!({"phase":"proxy","profiles":[{"name":"hidden"}],"session":1234,"applications":{"private":{}}}),
        );
        assert_eq!(
            payload,
            json!({"class":"proxy","text":"Flow · proxy","tooltip":"Flow VPN"})
        );
        assert_eq!(waybar(&json!({"phase":"<tag>"}))["class"], "unknown");
    }
    #[test]
    fn per_direction_limits_with_calendar_period() {
        assert_eq!(
            command(&[
                "group-limit",
                "work_1",
                "70",
                "1250",
                "--period",
                "month",
                "--upload",
                "30"
            ])
            .unwrap(),
            json!({"op":"group_limit","group":"work_1","rate":70,"quota":1250,"period":"month","expires":0,"upload_rate":30})
        );
        assert!(command(&["group-limit", "/tmp/work", "0", "800"]).is_err());
        let r = command(&[
            "app-limit",
            "/bin/app",
            "100",
            "2000",
            "3000",
            "--period",
            "month",
            "--upload",
            "400",
        ])
        .unwrap();
        assert_eq!(
            r,
            json!({"op":"app_limit","app":"/bin/app","rate":100,"upload_rate":400,"quota":2000,"expires":3000,"period":"month"})
        );
        assert!(command(&["limit", "1", "2", "--period", "week"]).is_err());
        assert!(command(&["limit", "1", "2", "--upload", "7", "--upload", "8"]).is_err());
        assert!(command(&["limit", "1", "2", "--upload"]).is_err());
    }
    #[test]
    fn no_accidental_system_route_or_secret_arguments() {
        assert!(command(&["connect", "tunnel"]).is_err());
        assert!(command(&["import", "https://example.test/a"]).is_err());
        assert_eq!(command(&["connect"]).unwrap()["mode"], "proxy");
        assert_eq!(command(&["select", "3"]).unwrap()["index"], 2);
        assert!(command(&["select", "0"]).is_err());
    }
}

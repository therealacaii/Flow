use super::*;
use uuid::Uuid;

pub(super) type Options = BTreeMap<String, String>;

impl Server {
    pub(super) fn build(self, index: usize) -> Checked<Profile> {
        let Self {
            scheme,
            label,
            address,
            port,
            user,
            pass,
            mut opts,
            native,
        } = self;
        let server = host(&address)?;
        check(port != 0)?;
        let kind = match scheme.as_str() {
            "socks" | "socks4" | "socks4a" | "socks5" => "socks",
            "http" | "https" => "http",
            "ss" => "shadowsocks",
            "hy2" | "hysteria2" => "hysteria2",
            "vmess" | "vless" | "trojan" | "anytls" | "tuic" => &scheme,
            _ => return Err(BAD),
        };
        let mut out = json!({"type":kind,"server":server,"server_port":port});
        for s in user.iter().chain(pass.iter()).chain(opts.values()) {
            check(s.len() <= 32768 && !s.contains(char::is_control))?;
        }
        let auth = user.as_deref().unwrap_or_default();
        check(user.is_none() || !auth.is_empty())?;
        check(user.is_some() || pass.is_none())?;
        let pw = pass.as_deref().unwrap_or_default();
        match kind {
            "socks" | "http" => {
                if kind == "socks" {
                    let version = scheme
                        .strip_prefix("socks")
                        .filter(|v| !v.is_empty())
                        .unwrap_or("5");
                    check(version == "5" || pass.is_none())?;
                    out["version"] = json!(version);
                }
                if user.is_some() {
                    out["username"] = json!(auth);
                    if pass.is_some() {
                        out["password"] = json!(pw);
                    }
                }
            }
            "shadowsocks" => {
                check(
                    !pw.is_empty()
                        && matches!(
                            auth,
                            "aes-128-gcm"
                                | "aes-192-gcm"
                                | "aes-256-gcm"
                                | "chacha20-ietf-poly1305"
                                | "xchacha20-ietf-poly1305"
                                | "2022-blake3-aes-128-gcm"
                                | "2022-blake3-aes-256-gcm"
                                | "2022-blake3-chacha20-poly1305"
                        ),
                )?;
                if auth.starts_with("2022-") {
                    let size = if auth.contains("128") { 16 } else { 32 };
                    check(
                        pw.split(':')
                            .all(|s| b64::STANDARD.decode(s).is_ok_and(|key| key.len() == size)),
                    )?;
                }
                out["method"] = json!(auth);
                out["password"] = json!(pw);
                check(matches!(
                    opts.remove("outline").as_deref(),
                    None | Some("1")
                ))?;
            }
            "tuic" | "vless" | "vmess" => {
                check(auth.len() == 36)?;
                out["uuid"] = json!(Uuid::parse_str(auth).map_err(|_| BAD)?.to_string());
                if kind == "tuic" {
                    check(!pw.is_empty())?;
                    out["password"] = json!(pw);
                    if let Some(cc) = opts.remove("congestion_control") {
                        check(matches!(cc.as_str(), "bbr" | "cubic" | "new_reno"))?;
                        out["congestion_control"] = json!(cc);
                    }
                    if let Some(mode) = opts.remove("udp_relay_mode") {
                        check(matches!(mode.as_str(), "quic" | "native"))?;
                        out["udp_relay_mode"] = json!(mode);
                    }
                } else {
                    check(pass.is_none())?;
                }
            }
            "trojan" | "anytls" => {
                check(!auth.is_empty() && pass.is_none())?;
                out["password"] = json!(auth);
            }
            "hysteria2" => {
                if user.is_some() {
                    out["password"] = if pass.is_some() {
                        json!(format!("{auth}:{pw}"))
                    } else {
                        json!(auth)
                    };
                }
                if let Some(obfs) = opts.remove("obfs") {
                    let key = opts.remove("obfs-password").ok_or(BAD)?;
                    check(obfs == "salamander" && !key.is_empty())?;
                    out["obfs"] = json!({"type":obfs,"password":key});
                }
            }
            _ => return Err(BAD),
        }
        let mut xray = None;
        if matches!(kind, "vless" | "vmess" | "trojan") {
            xray = transport::v2ray(kind, &mut opts, &mut out, native)?;
        } else if matches!(
            scheme.as_str(),
            "https" | "hysteria2" | "hy2" | "tuic" | "anytls"
        ) {
            out["tls"] = tls(&mut opts, kind, false, false, false)?;
        }
        check(opts.is_empty())?;
        let visible = |c: &char| {
            !c.is_control()
                && !matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        };
        let mut name: String = label.trim().chars().filter(visible).collect();
        let marker = name
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let domain = server.trim_end_matches('.');
        if matches!(
            marker.as_str(),
            "app not supported" | "приложение не поддерживается"
        ) {
            check(
                !matches!(domain, "localhost" | "invalid" | "::" | "::1" | "0.0.0.0")
                    && !domain.ends_with(".localhost")
                    && !domain.ends_with(".invalid")
                    && !domain.starts_with("127."),
            )?;
        }
        if name.trim().is_empty()
            || name.contains("://")
            || name.to_ascii_lowercase().contains(&server)
            || ["/password", "/uuid", "/obfs/password"]
                .iter()
                .filter_map(|path| out.pointer(path)?.as_str())
                .any(|s| !s.is_empty() && name.contains(s))
            || (kind == "hysteria2" && !pw.is_empty() && name.contains(pw))
        {
            name = format!("{} {index}", kind.to_ascii_uppercase());
        }
        name = name.trim().chars().take(160).collect();
        Ok(Profile {
            name,
            kind: kind.into(),
            server,
            port,
            outbound: out,
            xray,
        })
    }
}

pub(super) fn tls(
    q: &mut Options,
    kind: &str,
    reality: bool,
    xhttp: bool,
    default_fp: bool,
) -> Checked<Value> {
    let mut tls = json!({"enabled":true});
    if let Some(sni) = q.remove("sni") {
        tls["server_name"] = json!(host(&sni)?);
    }
    if let Some(alpn) = q.remove("alpn") {
        let protocols: Vec<_> = alpn.split(',').collect();
        check(
            !(xhttp && reality)
                && protocols.iter().all(|s| {
                    (1..=255).contains(&s.len())
                        && s.bytes().all(|b| b.is_ascii_graphic())
                        && !(xhttp && *s == "h3")
                }),
        )?;
        tls["alpn"] = json!(protocols);
    }
    let mut flags = ["allowInsecure", "insecure", "allow_insecure"]
        .into_iter()
        .filter_map(|k| q.remove(k));
    check(matches!(flags.next().as_deref(), None | Some("0" | "false")) && flags.next().is_none())?;
    let fp = q.remove("fp");
    check(!reality || fp.is_some() || xhttp)?;
    if let Some(fp) = fp
        .as_deref()
        .or((default_fp || reality).then_some("chrome"))
    {
        check(
            !matches!(kind, "tuic" | "hysteria2")
                && matches!(
                    fp,
                    "chrome"
                        | "firefox"
                        | "edge"
                        | "safari"
                        | "ios"
                        | "android"
                        | "360"
                        | "qq"
                        | "random"
                        | "randomized"
                ),
        )?;
        tls["utls"] = json!({"enabled":true,"fingerprint":fp});
    }
    if reality {
        let key = q.remove("pbk").ok_or(BAD)?;
        check(
            b64::URL_SAFE_NO_PAD
                .decode(&key)
                .is_ok_and(|v| v.len() == 32),
        )?;
        let sid = q.remove("sid").unwrap_or_default();
        check(
            sid.len() <= 16
                && sid.len().is_multiple_of(2)
                && sid.bytes().all(|b| b.is_ascii_hexdigit()),
        )?;
        tls["reality"] =
            json!({"enabled":true,"public_key":key,"short_id":sid.to_ascii_lowercase()});
        if let Some(path) = q.remove("spx").filter(|s| !s.is_empty()) {
            check(
                xhttp
                    && path.starts_with('/')
                    && !path.starts_with("//")
                    && !path.contains(['#', '\\'])
                    && path.len() <= 1024
                    && !path.contains(char::is_whitespace),
            )?;
            tls["reality"]["spider_x"] = json!(path);
        }
        check(q.remove("pqv").unwrap_or_default().is_empty())?;
    }
    Ok(tls)
}

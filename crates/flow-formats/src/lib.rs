//! Offline server import. All formats pass through the same outbound builder.
use base64::{engine::general_purpose as b64, Engine};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use std::collections::BTreeMap;

mod config;
mod records;
mod transport;

// Credentials are present in both JSON values. Never derive Debug or serialize
// the whole profile for a UI response.
#[derive(Clone)]
pub struct Profile {
    pub name: String,
    pub kind: String,
    pub server: String,
    pub port: u16,
    /// Untagged normalized outbound. For XHTTP use `xray` instead of sending
    /// this intermediate representation to sing-box.
    pub outbound: Value,
    pub xray: Option<Value>,
}

type Checked<T> = Result<T, &'static str>;
const BAD: &str = "Invalid or unsupported server settings";
const LIMIT: &str = "Import exceeds 2 MiB or 4096 servers";
fn check(ok: bool) -> Checked<()> {
    ok.then_some(()).ok_or(BAD)
}

/// Parses the entire list atomically. No resolver, network or filesystem access.
pub fn parse(input: &str) -> Result<Vec<Profile>, String> {
    if input.len() > 2 * 1024 * 1024 {
        return Err(LIMIT.into());
    }
    let trim = |c: char| c.is_whitespace() || c == '\u{feff}';
    let mut body = input.trim_matches(trim);
    let decoded;
    if !body.starts_with(['[', '{']) && !body.contains("://") {
        decoded = decode(&body.split_whitespace().collect::<String>())?;
        body = decoded.trim_matches(trim);
    }
    let mut profiles = Vec::new();
    let mut add = |item: Checked<Server>| -> Checked<()> {
        if profiles.len() >= 4096 {
            return Err(LIMIT);
        }
        profiles.push(item?.build(profiles.len() + 1)?);
        Ok(())
    };
    if body.starts_with(['[', '{']) {
        let root = records::strict_json(body)?;
        match root {
            Value::Array(items) => {
                for item in items {
                    add(records::record(item))?;
                }
            }
            Value::Object(mut obj) if obj.contains_key("outbounds") => {
                check(obj.len() == 1)?;
                let Some(Value::Array(items)) = obj.remove("outbounds") else {
                    return Err(BAD.into());
                };
                for item in items {
                    check(item.is_object())?;
                    add(records::record(item))?;
                }
            }
            item => add(records::record(item))?,
        }
    } else {
        for line in body
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            add(link(line))?;
        }
    }
    check(!profiles.is_empty())?;
    Ok(profiles)
}

fn decode(encoded: &str) -> Checked<String> {
    let engine = match (encoded.contains(['-', '_']), encoded.ends_with('=')) {
        (true, true) => b64::URL_SAFE,
        (true, false) => b64::URL_SAFE_NO_PAD,
        (false, true) => b64::STANDARD,
        (false, false) => b64::STANDARD_NO_PAD,
    };
    String::from_utf8(engine.decode(encoded).map_err(|_| BAD)?).map_err(|_| BAD)
}

fn unescape(s: &str) -> Checked<String> {
    for (i, _) in s.match_indices('%') {
        check(
            s.as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|b| b.iter().all(u8::is_ascii_hexdigit)),
        )?;
    }
    let s = percent_decode_str(s).decode_utf8().map_err(|_| BAD)?;
    check(!s.contains(char::is_control))?;
    Ok(s.into_owned())
}

fn host(raw: &str) -> Checked<String> {
    if raw.contains(':') {
        let ip = raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw);
        return ip
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| BAD);
    }
    let domain = raw.strip_suffix('.').unwrap_or(raw);
    check(
        domain.len() <= 253
            && domain.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }),
    )?;
    if domain.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        check(raw.parse::<std::net::Ipv4Addr>().is_ok())?;
    }
    Ok(raw.to_ascii_lowercase())
}

fn number(s: &str) -> Checked<u16> {
    check(s.bytes().all(|c| c.is_ascii_digit()))?;
    s.parse().map_err(|_| BAD)
}

fn endpoint(raw: &str, default: Option<u16>) -> Checked<(String, u16)> {
    let (name, port) = if raw.ends_with(']') || !raw.contains(':') {
        (raw, default.ok_or(BAD)?)
    } else {
        let (name, port) = raw.rsplit_once(':').ok_or(BAD)?;
        check(!name.contains(':') || (name.starts_with('[') && name.ends_with(']')))?;
        (name, number(port)?)
    };
    check(port != 0)?;
    Ok((host(name)?, port))
}

#[derive(Default)]
struct Server {
    scheme: String,
    label: String,
    address: String,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
    opts: BTreeMap<String, String>,
    // Native configs without uTLS must keep the original TLS stack.
    native: bool,
}

fn link(line: &str) -> Checked<Server> {
    check(line.len() <= 32768 && !line.contains(char::is_control))?;
    let (scheme, raw) = line.split_once("://").ok_or(BAD)?;
    let scheme = scheme.to_ascii_lowercase();
    let (raw, label) = raw
        .split_once('#')
        .map_or((raw, None), |(s, f)| (s, Some(f)));
    let label = label.map(unescape).transpose()?;
    if scheme == "vmess" && !raw.contains('@') {
        return records::vmess(&decode(raw)?, label);
    }
    let mut item = Server {
        scheme,
        label: label.unwrap_or_default(),
        ..Default::default()
    };
    let scheme = item.scheme.as_str();
    let packed =
        !raw.contains('@') && matches!(scheme, "ss" | "socks" | "socks5" | "socks4" | "socks4a");
    let decoded;
    let address = if packed && !raw.contains(':') {
        decoded = decode(raw)?;
        let (auth, address) = decoded.rsplit_once('@').ok_or(BAD)?;
        let (user, pass) = auth.split_once(':').ok_or(BAD)?;
        item.user = Some(user.into());
        item.pass = Some(pass.into());
        address
    } else {
        let authority = if let Some((auth, query)) = raw.split_once('?') {
            for field in query.split('&') {
                let (k, v) = field.split_once('=').ok_or(BAD)?;
                check(!k.is_empty() && item.opts.insert(unescape(k)?, unescape(v)?).is_none())?;
            }
            auth
        } else {
            raw
        };
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        check(!authority.contains(['/', '\\']) && !authority.contains(char::is_whitespace))?;
        if let Some((auth, address)) = authority.split_once('@') {
            let (user, pass) = if let Some((u, p)) = auth.split_once(':') {
                (unescape(u)?, Some(unescape(p)?))
            } else if matches!(scheme, "ss" | "socks") {
                let info = decode(&unescape(auth)?)?;
                let (u, p) = info.split_once(':').ok_or(BAD)?;
                (u.to_owned(), Some(p.to_owned()))
            } else {
                (unescape(auth)?, None)
            };
            item.user = Some(user);
            item.pass = pass;
            address
        } else {
            authority
        }
    };
    (item.address, item.port) = endpoint(
        address,
        match scheme {
            "http" => Some(80),
            "https" | "hy2" | "hysteria2" | "anytls" => Some(443),
            _ => None,
        },
    )?;
    Ok(item)
}

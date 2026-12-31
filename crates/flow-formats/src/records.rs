use super::*;
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Map;

// serde_json::Value alone would silently retain the last occurrence of a key.
// Only unsigned integers, booleans, strings, arrays and objects are in scope.
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> Visitor<'de> for Read {
            type Value = Strict;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a server field")
            }
            fn visit_bool<E: Error>(self, b: bool) -> Result<Strict, E> {
                Ok(Strict(Value::Bool(b)))
            }
            fn visit_u64<E: Error>(self, n: u64) -> Result<Strict, E> {
                Ok(Strict(Value::from(n)))
            }
            fn visit_str<E: Error>(self, s: &str) -> Result<Strict, E> {
                Ok(Strict(Value::from(s)))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut values = Vec::new();
                while let Some(Strict(value)) = seq.next_element()? {
                    if values.len() >= 4096 {
                        return Err(A::Error::custom(LIMIT));
                    }
                    values.push(value);
                }
                Ok(Strict(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut fields = Map::new();
                while let Some((key, Strict(value))) = map.next_entry::<String, Strict>()? {
                    if fields.len() >= 64 || fields.insert(key, value).is_some() {
                        return Err(A::Error::custom(BAD));
                    }
                }
                Ok(Strict(Value::Object(fields)))
            }
        }
        d.deserialize_any(Read)
    }
}
pub(super) fn strict_json(s: &str) -> Checked<Value> {
    serde_json::from_str::<Strict>(s)
        .map(|v| v.0)
        .map_err(|_| BAD)
}

// Consume recognized fields and verify that nothing else was supplied at
// each level, including nested TLS, transport and authentication objects.
struct Fields(Map<String, Value>);
impl Fields {
    fn new(v: Value) -> Checked<Self> {
        if let Value::Object(m) = v {
            Ok(Self(m))
        } else {
            Err(BAD)
        }
    }
    fn done(self) -> Checked<()> {
        check(self.0.is_empty())
    }
    fn discard_account_metadata(&mut self) -> Checked<()> {
        if let Some(level) = self.0.remove("level") {
            check(level.as_u64().is_some_and(|n| u32::try_from(n).is_ok()))?;
        }
        if let Some(email) = self.0.remove("email") {
            check(email.as_str().is_some_and(|s| s.len() <= 1024))?;
        }
        Ok(())
    }
    fn text(&mut self, k: &str) -> Checked<Option<String>> {
        match self.0.remove(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            _ => Err(BAD),
        }
    }
    fn required(&mut self, k: &str) -> Checked<String> {
        self.text(k)?.ok_or(BAD)
    }
    fn port(&mut self, k: &str) -> Checked<u16> {
        self.0
            .remove(k)
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(BAD)
    }
    fn child(&mut self, k: &str) -> Checked<Option<Self>> {
        self.0.remove(k).map(Self::new).transpose()
    }
    fn single(&mut self, k: &str) -> Checked<Self> {
        let Some(Value::Array(mut a)) = self.0.remove(k) else {
            return Err(BAD);
        };
        check(a.len() == 1)?;
        Self::new(a.pop().ok_or(BAD)?)
    }
    fn rename(&mut self, q: &mut config::Options, pairs: &[(&str, &str)]) -> Checked<()> {
        for &(src, dst) in pairs {
            if let Some(v) = self.text(src)? {
                check(q.insert(dst.into(), v).is_none())?;
            }
        }
        Ok(())
    }
    fn list(&mut self, k: &str, q: &mut config::Options) -> Checked<()> {
        if let Some(v) = self.0.remove(k) {
            let a = v.as_array().ok_or(BAD)?;
            check(!a.is_empty())?;
            let list = a
                .iter()
                .map(|x| {
                    x.as_str()
                        .filter(|s| !s.is_empty() && !s.contains(','))
                        .ok_or(BAD)
                })
                .collect::<Checked<Vec<_>>>()?;
            check(q.insert(k.into(), list.join(",")).is_none())?;
        }
        Ok(())
    }
    fn extra(&mut self, q: &mut config::Options) -> Checked<()> {
        if let Some(v) = self.0.remove("extra") {
            check(v.is_object())?;
            q.insert("extra".into(), v.to_string());
        }
        Ok(())
    }
    fn header(&mut self, q: &mut config::Options) -> Checked<()> {
        if let Some(mut headers) = self.child("headers")? {
            check(q.insert("host".into(), headers.required("Host")?).is_none())?;
            headers.done()?;
        }
        Ok(())
    }
}

pub(super) fn record(item: Value) -> Checked<Server> {
    if let Value::String(uri) = item {
        return link(&uri);
    }
    let mut m = Fields::new(item)?;
    let label = m.text("tag")?.unwrap_or_default();
    let mut server = if m.0.contains_key("protocol") {
        xray(m)?
    } else {
        native(m)?
    };
    server.label = label;
    Ok(server)
}

pub(super) fn vmess(raw: &str, label: Option<String>) -> Checked<Server> {
    let mut m = Fields::new(strict_json(raw)?)?;
    for k in ["v", "port", "aid"] {
        if let Some(n) = m.0.get(k).and_then(Value::as_u64) {
            m.0.insert(k.into(), json!(n.to_string()));
        }
    }
    check(matches!(m.text("v")?.as_deref(), None | Some("2")))?;
    check(matches!(m.text("aid")?.as_deref(), None | Some("" | "0")))?;
    check(matches!(
        m.text("type")?.as_deref(),
        None | Some("" | "none")
    ))?;
    let mut s = Server {
        scheme: "vmess".into(),
        label: label.or(m.text("ps")?).unwrap_or_default(),
        address: m.required("add")?,
        port: number(&m.required("port")?)?,
        user: Some(m.required("id")?),
        ..Default::default()
    };
    let q = &mut s.opts;
    m.rename(
        q,
        &[
            ("net", "type"),
            ("scy", "encryption"),
            ("tls", "security"),
            ("sni", "sni"),
            ("alpn", "alpn"),
            ("fp", "fp"),
            ("allowInsecure", "allowInsecure"),
            ("host", "host"),
            ("path", "path"),
            ("mode", "mode"),
            ("extra", "extra"),
        ],
    )?;
    q.retain(|_, v| !v.is_empty());
    if q.get("type").is_some_and(|s| s == "grpc") {
        if let Some(path) = q.remove("path") {
            q.insert("serviceName".into(), path);
        }
    }
    m.done()?;
    Ok(s)
}

fn native(mut m: Fields) -> Checked<Server> {
    let kind = m.required("type")?;
    let mut s = Server {
        scheme: kind.clone(),
        address: m.required("server")?,
        port: m.port("server_port")?,
        native: true,
        ..Default::default()
    };
    let q = &mut s.opts;
    match kind.as_str() {
        "socks" | "http" => {
            if kind == "socks" {
                let v = m.text("version")?.unwrap_or_else(|| "5".into());
                check(matches!(v.as_str(), "4" | "4a" | "5"))?;
                s.scheme = format!("socks{v}");
            }
            s.user = m.text("username")?;
            s.pass = m.text("password")?;
        }
        "shadowsocks" => {
            s.scheme = "ss".into();
            s.user = m.text("method")?;
            s.pass = m.text("password")?;
        }
        "vmess" | "vless" => {
            s.user = m.text("uuid")?;
            if kind == "vmess" {
                if m.0.contains_key("alter_id") {
                    check(m.port("alter_id")? == 0)?;
                }
                m.rename(q, &[("security", "encryption")])?;
            } else {
                m.rename(q, &[("flow", "flow")])?;
            }
            m.rename(q, &[("packet_encoding", "packetEncoding")])?;
        }
        "tuic" => {
            s.user = m.text("uuid")?;
            s.pass = m.text("password")?;
            m.rename(
                q,
                &[
                    ("congestion_control", "congestion_control"),
                    ("udp_relay_mode", "udp_relay_mode"),
                ],
            )?;
        }
        "hysteria2" => {
            s.user = m.text("password")?;
            if let Some(mut obfs) = m.child("obfs")? {
                q.insert("obfs".into(), obfs.required("type")?);
                q.insert("obfs-password".into(), obfs.required("password")?);
                obfs.done()?;
            }
        }
        "trojan" | "anytls" => s.user = m.text("password")?,
        _ => return Err(BAD),
    }
    let v2 = matches!(kind.as_str(), "vmess" | "vless" | "trojan");
    if let Some(mut tls) = m.child("tls")? {
        check(!matches!(kind.as_str(), "socks" | "shadowsocks"))?;
        check(tls.0.remove("enabled") == Some(json!(true)))?;
        if let Some(v) = tls.0.remove("insecure") {
            check(v == false)?;
        }
        tls.rename(q, &[("server_name", "sni")])?;
        tls.list("alpn", q)?;
        if let Some(mut u) = tls.child("utls")? {
            check(u.0.remove("enabled") == Some(json!(true)))?;
            q.insert("fp".into(), u.required("fingerprint")?);
            u.done()?;
        }
        if let Some(mut r) = tls.child("reality")? {
            check(v2 && r.0.remove("enabled") == Some(json!(true)))?;
            q.insert("security".into(), "reality".into());
            r.rename(
                q,
                &[
                    ("public_key", "pbk"),
                    ("short_id", "sid"),
                    ("spider_x", "spx"),
                ],
            )?;
            r.done()?;
        } else if v2 {
            q.insert("security".into(), "tls".into());
        } else if kind == "http" {
            s.scheme = "https".into();
        }
        tls.done()?;
    } else {
        check(!matches!(
            kind.as_str(),
            "trojan" | "anytls" | "hysteria2" | "tuic"
        ))?;
    }
    if let Some(mut t) = m.child("transport")? {
        check(v2)?;
        let net = t.required("type")?;
        match net.as_str() {
            "ws" => {
                t.header(q)?;
                if t.0.contains_key("max_early_data") {
                    let size = t.port("max_early_data")?;
                    check(t.required("early_data_header_name")? == "Sec-WebSocket-Protocol")?;
                    q.insert("ed".into(), size.to_string());
                }
            }
            "http" => t.list("host", q)?,
            "httpupgrade" => t.rename(q, &[("host", "host")])?,
            "grpc" => t.rename(q, &[("service_name", "serviceName")])?,
            "xhttp" => {
                t.rename(q, &[("host", "host"), ("mode", "mode")])?;
                t.extra(q)?;
            }
            _ => return Err(BAD),
        }
        t.rename(q, &[("path", "path")])?;
        q.insert("type".into(), net);
        t.done()?;
    }
    m.done()?;
    Ok(s)
}

fn xray(mut m: Fields) -> Checked<Server> {
    let kind = m.required("protocol")?;
    let vnext = matches!(kind.as_str(), "vmess" | "vless");
    let mut settings = m.child("settings")?.ok_or(BAD)?;
    let key = if vnext { "vnext" } else { "servers" };
    let mut server = if settings.0.contains_key(key) {
        let server = settings.single(key)?;
        settings.done()?;
        server
    } else {
        // Normalize flat Xray settings before validating the user. Reject
        // ambiguous mixtures with legacy arrays or extra destinations.
        check(!settings.0.contains_key("users"))?;
        settings.discard_account_metadata()?;
        let fields: &[&str] = match kind.as_str() {
            "vless" => &["id", "flow", "encryption"],
            "vmess" => &["id", "security"],
            "http" | "socks" => &["user", "pass"],
            _ => &[],
        };
        let mut user = Map::new();
        for &field in fields {
            if let Some(value) = settings.0.remove(field) {
                check(value.is_string())?;
                user.insert(field.to_owned(), value);
            }
        }
        if !user.is_empty() {
            settings.0.insert("users".into(), json!([user]));
        }
        settings
    };
    let mut s = Server {
        scheme: kind.clone(),
        address: server.required("address")?,
        port: server.port("port")?,
        native: true,
        ..Default::default()
    };
    let q = &mut s.opts;
    match kind.as_str() {
        "vmess" | "vless" => {
            let mut u = server.single("users")?;
            u.discard_account_metadata()?;
            s.user = u.text("id")?;
            if kind == "vmess" {
                if u.0.contains_key("alterId") {
                    check(u.port("alterId")? == 0)?;
                }
                u.rename(q, &[("security", "encryption")])?;
            } else {
                u.rename(q, &[("encryption", "encryption"), ("flow", "flow")])?;
            }
            u.done()?;
        }
        "trojan" => s.user = server.text("password")?,
        "http" | "socks" => {
            if server.0.contains_key("users") {
                let mut user = server.single("users")?;
                user.discard_account_metadata()?;
                s.user = Some(user.required("user")?);
                s.pass = user.text("pass")?;
                user.done()?;
            }
        }
        "shadowsocks" => {
            s.scheme = "ss".into();
            s.user = server.text("method")?;
            s.pass = server.text("password")?;
        }
        _ => return Err(BAD),
    }
    server.done()?;
    let mut stream = m
        .child("streamSettings")?
        .unwrap_or_else(|| Fields(Map::new()));
    m.done()?;
    let net = stream.text("network")?.unwrap_or_else(|| "tcp".into());
    let security = stream.text("security")?.unwrap_or_else(|| "none".into());
    if vnext || kind == "trojan" {
        q.insert("type".into(), net.clone());
        q.insert("security".into(), security.clone());
    } else {
        check(net == "tcp")?;
        if kind == "http" && security == "tls" {
            s.scheme = "https".into();
        } else {
            check(security == "none")?;
        }
    }
    if matches!(security.as_str(), "tls" | "reality") {
        if let Some(mut tls) = stream.child(&format!("{security}Settings"))? {
            tls.rename(q, &[("serverName", "sni"), ("fingerprint", "fp")])?;
            if security == "reality" {
                tls.rename(
                    q,
                    &[
                        ("password", "pbk"),
                        ("publicKey", "pbk"),
                        ("shortId", "sid"),
                        ("spiderX", "spx"),
                    ],
                )?;
            } else {
                if let Some(v) = tls.0.remove("allowInsecure") {
                    check(v == false)?;
                }
                tls.list("alpn", q)?;
            }
            tls.done()?;
        }
    }
    if let Some(mut t) = stream.child(&format!("{net}Settings"))? {
        if net == "ws" {
            t.header(q)?;
        }
        if net == "xhttp" {
            t.extra(q)?;
        }
        t.rename(
            q,
            &[
                ("path", "path"),
                ("host", "host"),
                ("mode", "mode"),
                ("serviceName", "serviceName"),
            ],
        )?;
        t.done()?;
    }
    stream.done()?;
    Ok(s)
}

use super::{
    config::{tls, Options},
    *,
};

pub(super) fn v2ray(
    kind: &str,
    q: &mut Options,
    out: &mut Value,
    native: bool,
) -> Checked<Option<Value>> {
    let net = q
        .remove("type")
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let xhttp = matches!(net.as_str(), "xhttp" | "splithttp");
    if kind == "vmess" {
        let cipher = q.remove("encryption").unwrap_or_else(|| "auto".into());
        check(
            matches!(
                cipher.as_str(),
                "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305"
            ) || (!xhttp && cipher == "aes-128-ctr"),
        )?;
        out["security"] = json!(cipher);
    } else if kind == "vless" {
        check(matches!(
            q.remove("encryption").as_deref(),
            None | Some("none")
        ))?;
    }
    if let Some(packet) = q.remove("packetEncoding") {
        // For VLESS, omitting packet_encoding enables XUDP. An explicit
        // "none" selects the original length-delimited UDP transport.
        let native = kind == "vless" && !xhttp && matches!(packet.as_str(), "none" | "");
        check(
            kind != "trojan" && (packet == "xudp" || (!xhttp && packet == "packetaddr") || native),
        )?;
        if !xhttp {
            out["packet_encoding"] = if native { json!("") } else { json!(packet) };
        }
    }
    let security = q.remove("security");
    let security = security
        .as_deref()
        .unwrap_or(if kind == "trojan" { "tls" } else { "none" });
    if let Some(flow) = q.remove("flow").filter(|s| !s.is_empty()) {
        check(
            kind == "vless"
                && flow == "xtls-rprx-vision"
                && matches!(net.as_str(), "tcp" | "raw")
                && security != "none",
        )?;
        out["flow"] = json!(flow);
    }
    match security {
        "tls" | "reality" => {
            out["tls"] = tls(
                q,
                kind,
                security == "reality",
                xhttp,
                !native && kind != "trojan",
            )?
        }
        "none" if kind != "trojan" => (),
        _ => return Err(BAD),
    }
    match net.as_str() {
        "tcp" | "raw" => check(matches!(
            q.remove("headerType").as_deref(),
            None | Some("none")
        ))?,
        "grpc" => {
            check(matches!(q.remove("mode").as_deref(), None | Some("gun")))?;
            out["transport"] = json!({"type":"grpc"});
            if let Some(service) = q.remove("serviceName") {
                out["transport"]["service_name"] = json!(service);
            }
        }
        "ws" | "http" | "h2" | "httpupgrade" | "xhttp" | "splithttp" => {
            let mut path = q.remove("path").unwrap_or_default();
            let authority = q.remove("host").unwrap_or_default();
            check(
                path.is_empty()
                    || (path.starts_with('/') && !path.contains('#') && path.len() <= 4096),
            )?;
            if xhttp {
                check(matches!(
                    q.remove("headerType").as_deref(),
                    None | Some("" | "none")
                ))?;
                if path.is_empty() {
                    path.push('/');
                }
                if !authority.is_empty() {
                    endpoint(&authority, Some(443))?;
                }
                let mode = q
                    .remove("mode")
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "auto".into());
                check(matches!(
                    mode.as_str(),
                    "auto" | "packet-up" | "stream-up" | "stream-one"
                ))?;
                let mut http = json!({"type":"xhttp","path":path,"host":authority.to_ascii_lowercase(),"mode":mode});
                if let Some(extra) = q.remove("extra").filter(|s| !s.is_empty()) {
                    check(extra.len() <= 4096)?;
                    http["extra"] = records::strict_json(&extra)?;
                }
                out["transport"] = http;
                return Ok(Some(xray(out, kind, security)?));
            }
            let mut t = json!({"type":if net=="h2" {"http"} else {&net}});
            if net == "ws" {
                let mut early = q.remove("ed");
                if let Some((base, query)) = path.split_once('?') {
                    let mut rest = Vec::new();
                    for part in query.split('&') {
                        let (key, value) = part.split_once('=').unwrap_or((part, ""));
                        if unescape(key)? == "ed" {
                            check(!native && early.is_none())?;
                            early = Some(value.into());
                        } else {
                            rest.push(part);
                        }
                    }
                    path = if rest.is_empty() {
                        base.to_owned()
                    } else {
                        format!("{base}?{}", rest.join("&"))
                    };
                }
                if let Some(early) = early {
                    let size = number(&early)?;
                    if size > 0 {
                        t["max_early_data"] = json!(size);
                        t["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
                    }
                }
                if !authority.is_empty() {
                    endpoint(&authority, Some(443))?;
                    t["headers"] = json!({"Host":authority});
                }
            } else if !authority.is_empty() {
                t["host"] = if net == "httpupgrade" {
                    json!(host(&authority)?)
                } else {
                    json!(authority
                        .split(',')
                        .map(host)
                        .collect::<Checked<Vec<_>>>()?)
                };
            }
            if !path.is_empty() {
                t["path"] = json!(path);
            }
            out["transport"] = t;
        }
        _ => return Err(BAD),
    }
    Ok(None)
}

fn tuning(key: &str, value: &Value) -> Checked<()> {
    match key {
        "noGRPCHeader" | "noSSEHeader" | "xPaddingObfsMode" => check(value.is_boolean()),
        "xPaddingBytes"
        | "scMaxEachPostBytes"
        | "scMinPostsIntervalMs"
        | "scStreamUpServerSecs" => {
            let min = u64::from(key == "xPaddingBytes");
            let range = match value {
                Value::Number(n) => n.as_u64().ok_or(BAD)?.to_string(),
                Value::String(s) => s.clone(),
                _ => return Err(BAD),
            };
            let mut last = min;
            for (i, s) in range.split('-').enumerate() {
                check(i < 2 && s.bytes().all(|c| c.is_ascii_digit()))?;
                let n = s.parse::<u64>().map_err(|_| BAD)?;
                check((last..=10_000_000).contains(&n))?;
                last = n;
            }
            Ok(())
        }
        _ => Err(BAD),
    }
}

// Only construct a remote outbound; listeners, routing and process settings
// belong exclusively to the service.
fn xray(out: &Value, kind: &str, security: &str) -> Checked<Value> {
    let mut settings = json!({"address":out["server"],"port":out["server_port"]});
    if kind == "trojan" {
        settings["password"] = out["password"].clone();
    } else {
        settings["id"] = out["uuid"].clone();
        if kind == "vmess" {
            settings["security"] = out["security"].clone();
        } else {
            settings["encryption"] = json!("none");
        }
    }
    let t = &out["transport"];
    let mut http = json!({"host":t["host"],"mode":t["mode"],"path":t["path"]});
    if let Some(extra) = t.get("extra") {
        for (k, v) in extra.as_object().ok_or(BAD)? {
            tuning(k, v)?;
            http[k] = v.clone();
        }
    }
    let tls = &out["tls"];
    if (security == "none" || tls["alpn"] == json!(["http/1.1"]))
        && (t["mode"] == "auto" || t["mode"] == "packet-up")
    {
        http["xmux"] = json!({"cMaxReuseTimes":1});
    }
    let mut stream = json!({"network":"xhttp","security":security,"xhttpSettings":http});
    if security != "none" {
        let mut cfg = json!({"serverName":tls.get("server_name").unwrap_or(&out["server"])});
        if let Some(fp) = tls["utls"].get("fingerprint") {
            cfg["fingerprint"] = fp.clone();
        }
        if security == "reality" {
            let reality = &tls["reality"];
            cfg["password"] = reality["public_key"].clone();
            cfg["shortId"] = reality["short_id"].clone();
            if let Some(path) = reality.get("spider_x") {
                cfg["spiderX"] = path.clone();
            }
            stream["realitySettings"] = cfg;
        } else {
            if let Some(alpn) = tls.get("alpn") {
                cfg["alpn"] = alpn.clone();
            }
            stream["tlsSettings"] = cfg;
        }
    }
    Ok(json!({"tag":"proxy","protocol":kind,"settings":settings,"streamSettings":stream}))
}

use base64::{engine::general_purpose as b64, Engine};
use flow_formats::parse;
use serde_json::{json, Value};

const LINKS: &str = include_str!("profiles.json");
const ID: &str = "11111111-2222-4333-8444-555555555555";

#[test]
fn vless_native_udp_requires_an_explicit_choice() {
    let url = format!("vless://{ID}@192.0.2.2:14443?encryption=none");
    let default = parse(&url).unwrap();
    assert!(default[0].outbound.get("packet_encoding").is_none());
    let native = parse(&format!("{url}&packetEncoding=none")).unwrap();
    assert_eq!(native[0].outbound["packet_encoding"], "");
    let again = parse(&native[0].outbound.to_string()).unwrap();
    assert_eq!(again[0].outbound, native[0].outbound);
    assert!(parse(&format!("{url}&packetEncoding=invalid")).is_err());
}

#[test]
fn swift_fixture_equivalents() {
    let rows = parse(LINKS).unwrap();
    assert_eq!(rows.len(), 14);
    assert_eq!(rows[0].server, "::1");
    assert_eq!(rows[0].name, "Тест SOCKS");
    assert_eq!(rows[0].outbound["password"], "p@ss");
    assert_eq!(rows[1].name, "HTTP 2");
    assert_eq!(rows[2].outbound["tls"]["enabled"], true);
    assert_eq!(rows[3].outbound["password"], "test/p@ss");
    assert_eq!(rows[4].outbound["flow"], "xtls-rprx-vision");
    assert_eq!(rows[5].outbound["transport"]["path"], "/stream?keep=yes");
    assert_eq!(rows[5].outbound["transport"]["max_early_data"], 2048);
    assert_eq!(rows[6].outbound["transport"]["service_name"], "test");
    assert_eq!(rows[7].outbound["password"], "synthetic#secret");
    assert_eq!(rows[8].outbound["password"], "user:dummy");
    assert_eq!(rows[9].outbound["congestion_control"], "bbr");
    assert_eq!(rows[10].port, 443);
    assert!(rows[..11].iter().all(|p| p.xray.is_none()));
    assert_eq!(
        rows[11].xray.as_ref().unwrap()["streamSettings"]["realitySettings"]["spiderX"],
        "/probe"
    );
    assert_eq!(
        rows[12].xray.as_ref().unwrap()["streamSettings"]["xhttpSettings"]["xPaddingBytes"],
        "100-300"
    );
    assert_eq!(
        rows[13].xray.as_ref().unwrap()["settings"]["password"],
        "synthetic-password"
    );
    for row in rows {
        assert!(row.outbound.get("tag").is_none());
        let native = parse(&json!({"outbounds":[row.outbound]}).to_string()).unwrap();
        assert_eq!(native[0].outbound, row.outbound);
        assert_eq!(native[0].xray, row.xray);
        if let Some(x) = row.xray {
            assert_eq!(x["tag"], "proxy");
            assert_eq!(x["settings"]["address"], row.server);
            assert_eq!(x["settings"]["port"], row.port);
            assert!(x["settings"].get("servers").is_none());
            assert!(x["settings"].get("vnext").is_none());
            assert!(x["streamSettings"].get("sockopt").is_none());
            assert!(x.get("inbounds").is_none());
        }
    }
}

#[test]
fn packed_inputs() {
    let ss = b64::STANDARD.encode("aes-256-gcm:pa@ss/word@edge.example:443");
    let vm=b64::URL_SAFE_NO_PAD.encode(json!({"v":2,"ps":"Тест","add":"EDGE.example","port":"443","id":ID,"aid":0,"net":"ws","tls":"tls","path":"/test"}).to_string());
    let body = format!("# list\r\nss://{ss}\r\nvmess://{vm}\n");
    let mut wrapped = b64::STANDARD.encode(body);
    wrapped.insert(30, '\n');
    let rows = parse(&wrapped).unwrap();
    assert_eq!(rows[0].outbound["password"], "pa@ss/word");
    assert_eq!(rows[1].name, "Тест");
    assert_eq!(rows[1].server, "edge.example");
    assert_eq!(rows[1].outbound["transport"]["path"], "/test");
}

#[test]
fn xray_import_rebuilds_transport() {
    let mut x = json!({"tag":"Example","protocol":"vless","settings":{"vnext":[{"address":"edge.example","port":443,"users":[{"id":ID,"encryption":"none"}]}]},
        "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"front.example","alpn":["http/1.1"]},"xhttpSettings":{"path":"/vpn","mode":"packet-up"}}});
    let rows = parse(&x.to_string()).unwrap();
    let out = rows[0].xray.as_ref().unwrap();
    assert_eq!(rows[0].name, "Example");
    assert_eq!(out["tag"], "proxy");
    let mut flat = x.clone();
    flat["settings"] = json!({"address":"edge.example","port":443,"id":ID,"encryption":"none"});
    assert_eq!(out["settings"], flat["settings"]);
    assert_eq!(
        parse(&flat.to_string()).unwrap()[0].xray.as_ref(),
        Some(out)
    );
    flat["settings"]["email"] = json!("fixture@example.invalid");
    flat["settings"]["level"] = json!(2);
    assert_eq!(
        parse(&flat.to_string()).unwrap()[0].xray.as_ref(),
        Some(out)
    );
    flat["settings"]["level"] = json!(true);
    assert!(parse(&flat.to_string()).is_err());
    flat["settings"]["level"] = json!(2);
    flat["settings"]["vnext"] = x["settings"]["vnext"].clone();
    assert!(parse(&flat.to_string()).is_err());
    assert_eq!(
        out["streamSettings"]["xhttpSettings"]["xmux"]["cMaxReuseTimes"],
        1
    );
    for (field, val) in [
        ("sockopt", json!({"dialerProxy":"external"})),
        ("tlsSettings", json!({"allowInsecure":true})),
        ("xhttpSettings", json!({"extra":{"downloadSettings":{}}})),
    ] {
        let saved = x["streamSettings"][field].take();
        x["streamSettings"][field] = val;
        assert!(parse(&x.to_string()).is_err());
        if saved == Value::Null {
            x["streamSettings"].as_object_mut().unwrap().remove(field);
        } else {
            x["streamSettings"][field] = saved;
        }
    }
}

#[test]
fn fail_closed_with_no_input_in_errors() {
    for bad in [
        "https://edge.example/subscription?token=synthetic",
        "http://edge.example:",
        "http://bad..example",
        "socks5://[::1]:0",
        "http://edge.example:99999",
        "socks5://%FF:x@localhost:1080",
        "ss://aes-256-gcm:dummy@edge.example:443?plugin=exec",
        "trojan://dummy@edge.example:443?security=none",
        "https://edge.example?insecure=1",
        "anytls://dummy@edge.example?allowInsecure=true",
        "hy2://dummy@edge.example?allow_insecure=true",
        "https://edge.example?sni=a.example&%73ni=b.example",
        "trojan://dummy@edge.example:443?type=ws&host=edge.example%0d%0aHost:bad",
        "trojan://dummy@edge.example:443?type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%7D%7D",
        "trojan://dummy@edge.example:443?type=xhttp&extra=%7B%22xPaddingBytes%22%3A%22100-1%22%7D",
        "trojan://dummy@edge.example:443?type=xhttp&mode=other",
        "socks5://edge.example:1080?detour=external",
    ] {
        let body = format!("https://demo:synthetic@edge.example\n{bad}");
        let err = parse(&body).err().unwrap();
        assert!(!err.contains("synthetic") && !err.contains("example"));
        assert!(parse(&b64::URL_SAFE_NO_PAD.encode(body)).is_err());
    }
    for bad in [
        r#"{"type":"direct","server":"edge.example","server_port":80}"#,
        r#"{"type":"http","server":"edge.example","server_port":80,"tls":{"enabled":false}}"#,
        r#"{"type":"http","server":"edge.example","server_port":80,"tls":{"enabled":true,"insecure":true,"insecure":false}}"#,
        r#"{"type":"http","server":"edge.example","server_port":80,"tls":{"enabled":true,"certificate_path":"file"}}"#,
        r#"{"type":"http","server":"edge.example","server_port":80,"detour":"test"}"#,
        r#"{"outbounds":[{"type":"socks","server":"edge.example","server_port":80}],"route":{}}"#,
        r#"["http://edge.example","unknown://bad"]"#,
    ] {
        assert!(parse(bad).is_err());
    }
}

#[test]
fn limits_apply_before_any_deduplication() {
    assert!(parse("").is_err());
    assert!(parse("[]").is_err());
    assert!(parse(&" ".repeat(2 * 1024 * 1024 + 1)).is_err());
    let row = "socks5://edge.example:1080\n";
    assert_eq!(parse(&row.repeat(4096)).unwrap().len(), 4096);
    assert!(parse(&row.repeat(4097)).is_err());
}

#[test]
fn aliases_never_fall_back_to_credentials_or_address() {
    for label in ["", "#EDGE.example:443", "#test%20dummy", "#%E2%80%AE"] {
        let rows = parse(&format!("trojan://dummy@edge.example:443{label}")).unwrap();
        assert_eq!(rows[0].name, "TROJAN 1");
    }
}

use flow_policy::{
    ffi::flow_routes_validate_v1,
    transfer::{Binding, Document, LIMIT},
    Policy,
};
use serde_json::{json, Value};

const SAMPLE: &[u8] = include_bytes!("../../../contracts/policy/portable-v1.json");

#[test]
fn mac_and_linux_rebind_all_local_conditions_without_leaking_names() {
    let doc = Document::parse(SAMPLE).unwrap();
    assert_eq!(
        unsafe { flow_routes_validate_v1(SAMPLE.as_ptr(), SAMPLE.len()) },
        0
    );
    assert_eq!(doc.references(), ["app-1", "server-1"]);
    assert!(doc.resolve(&[]).is_err());
    let mut bindings = vec![
        Binding {
            id: "app-1".into(),
            value: "/opt/PrivateApp".into(),
        },
        Binding {
            id: "server-1".into(),
            value: "vault-secret-id".into(),
        },
    ];
    let p = doc.resolve(&bindings).unwrap();
    assert_eq!(p.rules[0].app, p.rules[1].app);
    assert_eq!(p.rules[1].server.as_deref(), Some("vault-secret-id"));
    let exported = serde_json::to_string(&Document::from_policy(&p).unwrap()).unwrap();
    assert!(!exported.contains("PrivateApp") && !exported.contains("vault-secret"));
    assert_eq!(
        serde_json::from_str::<Value>(&exported).unwrap(),
        serde_json::from_slice::<Value>(SAMPLE).unwrap()
    );
    bindings[1].id = "app-1".into();
    assert!(doc.resolve(&bindings).is_err());
    let p: Policy =
        serde_json::from_value(json!({"rules":[{"action":"block","launch_group":"MyGroup"}]}))
            .unwrap();
    let export = Document::from_policy(&p).unwrap();
    assert_eq!(export.references(), ["group-1"]);
    assert!(!serde_json::to_string(&export).unwrap().contains("MyGroup"));
}

#[test]
fn no_embedded_bindings_unsafe_fields_or_silent_scope_changes() {
    let base: Value = serde_json::from_slice(SAMPLE).unwrap();
    for (field, raw) in [
        ("id", "rule-2"),
        ("app", "/usr/bin/app"),
        ("server", "any"),
        ("url", "https://example.test/"),
        ("domain", "https://token@host.test"),
        ("launch_group", "group-0"),
        ("ports", "80-5"),
    ] {
        let mut doc = base.clone();
        doc["rules"][0][field] = json!(raw);
        let bytes = serde_json::to_vec(&doc).unwrap();
        assert!(Document::parse(&bytes).is_err());
        assert!(unsafe { flow_routes_validate_v1(bytes.as_ptr(), bytes.len()) } < 0);
    }
    let evil =
        String::from_utf8_lossy(SAMPLE).replace("\"version\": 1", "\"version\": 1,\"version\":1");
    assert!(Document::parse(evil.as_bytes()).is_err());
    assert!(Document::parse(&vec![0; LIMIT + 1]).is_err());
    assert!(Document::parse(
        br#"{"format":"flow-routes","version":1,"rules":[],"fallback":"direct"}"#
    )
    .is_err());
}

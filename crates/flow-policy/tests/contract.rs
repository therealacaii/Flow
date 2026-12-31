use flow_policy::{ffi::flow_policy_preview_v1, Action, Kind, Policy, Query};
use serde::Deserialize;
use serde_json::{json, Value};
use std::ptr;

const CONTRACT: &str = include_str!("../../../contracts/policy/v1.json");

#[test]
fn decisions_through_rust_and_c() {
    let data: Value = serde_json::from_str(CONTRACT).unwrap();
    for v in data["vectors"].as_array().unwrap() {
        let policy: Policy = serde_json::from_value(v["policy"].clone()).unwrap();
        let query = serde_json::from_value(v["query"].clone()).unwrap();
        let decision = policy.evaluate(&query).unwrap();
        assert_eq!(json!(decision), v["expected"]);
        let input = json!({"policy": v["policy"], "query": v["query"]}).to_string();
        let mut output = [0; 256];
        let count = call(input.as_bytes(), &mut output);
        assert!(count > 0);
        let result: Value = serde_json::from_slice(&output[..count as usize]).unwrap();
        assert_eq!(result, v["expected"]);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Matrix {
    policy: Policy,
    domain: Vec<Option<String>>,
    app: Vec<Option<String>>,
    ip: Vec<Option<String>>,
    port: Vec<Option<u16>>,
    network: Vec<Option<String>>,
    first_mismatch: [usize; 5],
}

#[test]
fn partial_metadata_matrix() {
    let data: Value = serde_json::from_str(CONTRACT).unwrap();
    let m: Matrix = serde_json::from_value(data["matrix"].clone()).unwrap();
    let fields = ["domain", "app", "ip", "port", "network"];
    let sizes = [
        m.domain.len(),
        m.app.len(),
        m.ip.len(),
        m.port.len(),
        m.network.len(),
    ];
    assert_eq!(sizes.iter().product::<usize>(), 1152);
    for mut n in 0..1152 {
        let indices = sizes.map(|size| {
            let i = n % size;
            n /= size;
            i
        });
        let [d, a, i, p, t] = indices;
        let query = Query {
            domain: m.domain[d].clone(),
            app: m.app[a].clone(),
            ip: m.ip[i].clone(),
            port: m.port[p],
            network: m.network[t].clone(),
            launch_group: None,
        };
        let result = m.policy.evaluate(&query).unwrap();
        let mismatch = indices
            .iter()
            .zip(m.first_mismatch)
            .any(|(&i, limit)| i >= limit);
        let missing: Vec<_> = fields
            .into_iter()
            .zip(indices)
            .filter_map(|(name, i)| (!mismatch && i == 0).then_some(name))
            .collect();
        let expected = if mismatch {
            (Kind::Default, None, Some(Action::Proxy))
        } else if missing.is_empty() {
            (Kind::Matched, Some(0), Some(Action::Block))
        } else {
            (Kind::Uncertain, Some(0), None)
        };
        assert_eq!(
            (result.kind, result.index, result.action),
            expected,
            "{indices:?}"
        );
        assert_eq!(result.missing, missing, "{indices:?}");
    }
}

#[test]
fn plan_uses_explicit_and_and_escapes_bundle_regex() {
    let policy: Policy = serde_json::from_value(json!({"rules":[
        {"app":"/Apps/A+(b).app","domain":"TEST.example","cidr":"192.0.2.17/24",
         "ports":"80-81","network":"tcp","action":"direct"},
        {"domain":"deny.test","exact":true,"action":"block"},
        {"ports":"443","action":"proxy"}
    ]}))
    .unwrap();
    assert_eq!(
        json!(policy.sing_box_rules().unwrap()),
        json!([
            {"type":"logical","mode":"and","rules":[
                {"domain_suffix":["test.example"]},
                {"process_path_regex":[r"^/Apps/A\+\(b\)\.app/"]},
                {"ip_cidr":["192.0.2.0/24"]},
                {"port_range":["80:81"]},
                {"network":["tcp"]}
            ],"action":"route","outbound":"direct"},
            {"domain":["deny.test"],"action":"reject"},
            {"port":[443],"action":"route","outbound":"proxy"}
        ])
    );
}

#[test]
fn groups_require_proof_and_all_other_fields() {
    let rule = json!({"launch_group":"work","domain":"example.test","action":"direct"});
    let p: Policy = serde_json::from_value(json!({"rules":[rule],"fallback":"block"})).unwrap();
    let mut q = Query {
        domain: Some("example.test".into()),
        ..Query::default()
    };
    let d = p.evaluate(&q).unwrap();
    assert_eq!(d.action, None);
    assert_eq!(d.missing, ["launch_group"]);
    for (name, expected) in [
        ("", Action::Block),
        ("Work", Action::Block),
        ("work", Action::Direct),
    ] {
        q.launch_group = Some(name.into());
        assert_eq!(p.evaluate(&q).unwrap().action, Some(expected));
    }
    q.domain = Some("other.example".into());
    assert_eq!(p.evaluate(&q).unwrap().action, Some(Action::Block));
    assert!(p.sing_box_rules().is_err());
    for invalid in [
        "/tmp/tool",
        " name",
        "-u",
        "..",
        "",
        "two words",
        &"a".repeat(49),
    ] {
        assert!(!flow_policy::valid_launch_group(invalid));
    }
}

#[test]
fn selected_server_requires_all_conditions_and_a_catalog() {
    let rule = json!({"domain":"example.test","app":"/opt/app","action":"proxy","server":"A-1"});
    let mut policy: Policy =
        serde_json::from_value(json!({"rules":[rule],"fallback":"direct"})).unwrap();
    let program = policy.compile().unwrap();
    let mut q = Query {
        domain: Some("example.test".into()),
        ..Query::default()
    };
    let uncertain = program.evaluate(&q).unwrap();
    assert_eq!(
        (uncertain.kind, uncertain.action, uncertain.server),
        (Kind::Uncertain, None, None)
    );
    q.app = Some("/opt/app".into());
    let matched = program.evaluate(&q).unwrap();
    assert_eq!(matched.server.as_deref(), Some("A-1"));
    assert!(policy.sing_box_rules().is_err());
    policy.rules[0].action = Action::Direct;
    assert!(policy.validate().is_err());
    policy.rules[0].action = Action::Proxy;
    policy.rules[0].server = Some("https://example.test/".into());
    assert!(policy.validate().is_err());
}

#[test]
fn mapped_addresses_share_ipv4_routes() {
    for (cidr, expected) in [
        ("198.51.100.91/32", "198.51.100.91/32"),
        ("::ffff:198.51.100.1/120", "198.51.100.0/24"),
    ] {
        let policy: Policy = serde_json::from_value(
            json!({"rules":[{"cidr":cidr,"action":"block"}],"fallback":"direct"}),
        )
        .unwrap();
        assert_eq!(policy.sing_box_rules().unwrap()[0]["ip_cidr"][0], expected);
        for raw in ["::ffff:198.51.100.91", "::ffff:c633:645b", "198.51.100.91"] {
            let query = Query {
                ip: Some(raw.to_owned()),
                ..Query::default()
            };
            assert_eq!(policy.evaluate(&query).unwrap().action, Some(Action::Block));
        }
    }
}

#[test]
fn validates_even_unreachable_rules_and_redacts_values() {
    let good = json!({"domain":"test.example","action":"block"});
    let q = Query {
        domain: Some("test.example".into()),
        ..Query::default()
    };
    for mut invalid in [
        json!({}),
        json!({"domain":"https://secret@example.test"}),
        json!({"domain":"127.0.0.1"}),
        json!({"domain":"a..b"}),
        json!({"cidr":"::1/129"}),
        json!({"cidr":"::ffff:198.51.100.1/95"}),
        json!({"cidr":"192.0.2.1/01"}),
        json!({"app":"/a/../secret"}),
        json!({"app":"/a\0secret"}),
        json!({"ports":"0"}),
        json!({"ports":"99-80"}),
        json!({"ports":"65536"}),
        json!({"network":"secret"}),
        json!({"exact":true,"ports":"80"}),
    ] {
        invalid["action"] = json!("direct");
        let p: Policy = serde_json::from_value(json!({"rules":[good, invalid]})).unwrap();
        assert!(!p.validate().unwrap_err().contains("secret"));
        assert!(p.evaluate(&q).is_err());
        assert!(p.sing_box_rules().is_err());
    }
    let mut p: Policy = serde_json::from_value(json!({"rules":vec![good;256]})).unwrap();
    assert!(p.validate().is_ok());
    p.rules.push(p.rules[0].clone());
    assert!(p.validate().is_err());
}

fn call(input: &[u8], output: &mut [u8]) -> i32 {
    unsafe {
        flow_policy_preview_v1(
            input.as_ptr(),
            input.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    }
}

#[test]
fn abi_errors_leave_output_untouched() {
    let mut out = [42; 256];
    let valid = br#"{"policy":{"rules":[]},"query":{}}"#;
    assert_eq!(call(valid, &mut out[..1]), -3);
    assert_eq!(call(&[], &mut out), -1);
    assert_eq!(call(&vec![0; 1048577], &mut out), -1);
    assert_eq!(
        unsafe { flow_policy_preview_v1(ptr::null(), 1, out.as_mut_ptr(), 256) },
        -1
    );
    assert_eq!(
        unsafe { flow_policy_preview_v1(valid.as_ptr(), valid.len(), ptr::null_mut(), 256) },
        -1
    );
    for input in [
        &b"\xff"[..],
        br#"{"policy":{"rules":[]},"query":{"port":0}}"#,
        br#"{"policy":{"rules":[]},"query":{"ip":"secret"}}"#,
        br#"{"policy":{"rules":[]},"query":{"application":"secret"}}"#,
        br#"{"policy":{"rules":[],"rules":[]},"query":{}}"#,
        br#"{"policy":{"rules":[{"ports":"80","apps":"secret","action":"direct"}]},"query":{}}"#,
    ] {
        assert_eq!(call(input, &mut out), -2);
    }
    assert_eq!(out, [42; 256]);
}

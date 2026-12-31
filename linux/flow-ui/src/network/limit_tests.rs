use super::*;

fn status() -> Value {
    json!({
        "capabilities":{"limit_periods":["day","month"],"upload_rate":true,"apps":true},
        "limit":{"rate":2,"upload_rate":3,"quota":4,"period":"month","expires":100,"used":2},
        "app_limits":{}
    })
}

#[test]
fn period_and_upload_are_draft_fields_but_usage_is_not() {
    let mut s = status();
    let mut draft = LimitDraft::new(Limit::read(&s["limit"]));
    assert!(!draft.dirty());
    draft.monthly = false;
    assert!(draft.dirty());
    draft.monthly = true;
    draft.upload_rate = "9".into();
    assert!(draft.dirty());
    draft.monthly = false;
    s["limit"]["used"] = json!(3);
    assert_eq!(
        draft.request("", &s, false, 50).unwrap(),
        json!({
            "op":"limit","rate":2,"upload_rate":9,"quota":4,"period":"day","expires":100,
            "expected_limit":{"rate":2,"upload_rate":3,"quota":4,"period":"month","expires":100}
        })
    );
    for (key, changed) in [
        ("period", json!("day")),
        ("upload_rate", json!(6)),
        ("expires", json!(200)),
    ] {
        let mut other = s.clone();
        other["limit"][key] = changed;
        assert_eq!(draft.request("", &other, false, 50), Err("stale_limit"));
        assert_eq!(draft.request("", &other, true, 50), Err("stale_limit"));
    }
}

#[test]
fn legacy_request_omits_extensions_in_both_objects() {
    let mut s = json!({"limit":{"rate":2,"quota":4,"expires":0,"used":2}});
    let draft = LimitDraft::new(Limit::read(&s["limit"]));
    for caps in [
        json!({}),
        json!({"upload_rate":true}),
        json!({"limit_periods":["day","month"]}),
    ] {
        s["capabilities"] = caps;
        assert_eq!(
            draft.request("", &s, false, 5).unwrap(),
            json!({
                "op":"limit","rate":2,"quota":4,"expires":0,
                "expected_limit":{"rate":2,"quota":4,"expires":0}
            })
        );
    }
}

#[test]
fn expired_draft_requires_new_deadline_and_can_be_removed() {
    let mut s = status();
    let mut draft = LimitDraft::new(Limit::read(&s["limit"]));
    s["limit"] = json!({"rate":0,"upload_rate":0,"quota":0,"period":"day","expires":100});
    assert_eq!(draft.request("", &s, false, 101), Err("limit_expired"));
    let remove = draft.request("", &s, true, 101).unwrap();
    assert_eq!(remove["expected_limit"], s["limit"]);
    assert_eq!(remove["expires"], 0);
    draft.duration = 2;
    assert_eq!(draft.request("", &s, false, 101).unwrap()["expires"], 1001);
    s["limit"]["upload_rate"] = json!(10);
    assert_eq!(draft.request("", &s, true, 101), Err("stale_limit"));
}

#[test]
fn upload_only_app_and_removal_without_owner_support() {
    let mut s = status();
    let key = "/opt/example";
    let mut draft = LimitDraft::new(Limit::default());
    draft.duration = 3;
    draft.upload_rate = "9223372036854775808".into();
    assert_eq!(draft.request(key, &s, false, 5), Err("invalid_upload_rate"));
    draft.upload_rate = "12".into();
    draft.monthly = true;
    let request = draft.request(key, &s, false, 5).unwrap();
    assert_eq!(
        request,
        json!({
            "op":"app_limit","app":key,"rate":0,"upload_rate":12,"period":"month","quota":0,"expires":3605,
            "expected_limit":{"rate":0,"upload_rate":0,"quota":0,"period":"day","expires":0}
        })
    );
    s["app_limits"][key] = request.clone();
    s["capabilities"]["apps"] = json!(false);
    let draft = LimitDraft::new(Limit::read(&request));
    assert_eq!(
        draft.request(key, &s, false, 6),
        Err("app_owner_unavailable")
    );
    let clear = draft.request(key, &s, true, 6).unwrap();
    assert_eq!(clear["expected_limit"]["upload_rate"], 12);
    assert_eq!(clear["expected_limit"]["period"], "month");
    assert_eq!(Limit::read(&clear), Limit::default());
}

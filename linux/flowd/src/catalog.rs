//! A binding identifies one entry in one immutable import. An unrelated
//! import must not inherit a route just because it has the same display name.
use crate::{engine, Result};
use flow_formats::Profile;
use flow_policy::Policy;
use std::collections::BTreeMap;

pub const LIMIT: usize = 8;
pub type Targets = BTreeMap<String, Profile>;

pub fn id(catalog: u64, index: usize) -> String {
    format!("{catalog:016x}-{}", index + 1)
}

fn resolve<'a>(catalog: u64, profiles: &'a [Profile], key: &str) -> Result<&'a Profile> {
    let index = key
        .split_once('-')
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .and_then(|position| position.checked_sub(1))
        .filter(|&i| i < profiles.len())
        .ok_or("rule_server_missing")?;
    if catalog == 0 || key != id(catalog, index) {
        return Err("rule_server_missing");
    }
    let profile = &profiles[index];
    if profile.xray.is_some() {
        return Err("rule_server_unsupported");
    }
    Ok(profile)
}

pub fn bindings<'a>(
    catalog: u64,
    profiles: &'a [Profile],
    selected: usize,
    policy: &Policy,
) -> Result<BTreeMap<String, &'a Profile>> {
    let mut targets = BTreeMap::new();
    let main = id(catalog, selected);
    for key in policy.rules.iter().filter_map(|r| r.server.as_deref()) {
        if targets.contains_key(key) {
            continue;
        }
        targets.insert(key.to_owned(), resolve(catalog, profiles, key)?);
        if targets.len() > LIMIT + usize::from(targets.contains_key(&main)) {
            return Err("too_many_rule_servers");
        }
    }
    Ok(targets)
}

pub fn udp(primary: &Profile, targets: &BTreeMap<String, &Profile>) -> bool {
    engine::udp_supported(primary) && targets.values().all(|t| engine::udp_supported(t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn changing_import_cannot_redirect_a_saved_rule() {
        let profiles =
            flow_formats::parse("socks5://127.0.0.1:8080#Same\nsocks5://127.0.0.1:8081#Same")
                .unwrap();
        let mut policy: Policy = serde_json::from_value(
            json!({"rules":[{"ports":"443","action":"proxy","server":id(9,1)}]}),
        )
        .unwrap();
        assert_eq!(
            bindings(9, &profiles, 0, &policy).unwrap()[&id(9, 1)].port,
            8081
        );
        assert!(matches!(
            bindings(10, &profiles, 0, &policy),
            Err("rule_server_missing")
        ));
        assert!(bindings(9, &profiles[..1], 0, &policy).is_err());
        for v in ["0000000000000009-02", "0000000000000009-0", "0", "+1", ""] {
            policy.rules[0].server = Some(v.into());
            assert!(bindings(9, &profiles, 0, &policy).is_err());
        }
    }

    #[test]
    fn up_to_eight_exits_in_addition_to_the_selected_server() {
        let list = (0..10)
            .map(|i| format!("socks5://127.0.0.1:{}", 8000 + i))
            .collect::<Vec<_>>()
            .join("\n");
        let profiles = flow_formats::parse(&list).unwrap();
        let rules: Vec<_> = (0..9)
            .map(|i| json!({"ports":(443+i).to_string(),"server":id(9,i),"action":"proxy"}))
            .collect();
        let policy = serde_json::from_value(json!({"rules":rules})).unwrap();
        assert_eq!(bindings(9, &profiles, 0, &policy).unwrap().len(), 9);
        assert!(matches!(
            bindings(9, &profiles, 9, &policy),
            Err("too_many_rule_servers")
        ));
    }
}

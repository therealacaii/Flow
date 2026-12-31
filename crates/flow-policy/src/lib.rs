//! Portable routing preview. The caller supplies canonical process paths and
//! enabled rules in priority order. No filesystem, DNS or engine access.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod ffi;
#[cfg(target_os = "linux")]
mod linux;
pub mod transfer;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Proxy,
    Direct,
    Block,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub fallback: Action,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub domain: Option<String>,
    #[serde(default)]
    pub exact: bool,
    pub cidr: Option<String>,
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_group: Option<String>,
    pub ports: Option<String>,
    pub network: Option<String>,
    pub action: Action,
    /// Opaque catalog binding. Only the session owner resolves it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub app: Option<String>,
    /// Missing means unknown. An empty string explicitly means an unmanaged process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_group: Option<String>,
    pub network: Option<String>,
    pub port: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Matched,
    Default,
    Uncertain,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub kind: Kind,
    pub index: Option<usize>,
    pub action: Option<Action>,
    pub missing: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

type Checked<T> = Result<T, &'static str>;

fn domain(raw: &str) -> Checked<String> {
    if raw.len() > 256 || raw.chars().any(char::is_control) {
        return Err("invalid domain");
    }
    let text = raw.trim();
    let host = text.strip_suffix('.').unwrap_or(text);
    if host.len() > 253
        || host.parse::<IpAddr>().is_ok()
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err("invalid domain");
    }
    Ok(host.to_ascii_lowercase())
}

fn rule_domain(raw: &str) -> Checked<String> {
    if let Some(suffix) = raw.strip_prefix("*.") {
        let host = domain(suffix)?;
        if !host.contains('.') {
            return Err("invalid wildcard");
        }
        Ok(host)
    } else {
        domain(raw)
    }
}

fn path(raw: &str) -> Checked<&str> {
    if raw.len() > 4095
        || raw.trim() != raw
        || raw.chars().any(char::is_control)
        || !raw.starts_with('/')
        || raw[1..].split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err("invalid process path");
    }
    Ok(raw)
}

fn bundle(path: &str) -> bool {
    path.as_bytes()
        .last_chunk::<4>()
        .is_some_and(|s| s.eq_ignore_ascii_case(b".app"))
}

fn inside(path: &str, parent: &str) -> bool {
    path.strip_prefix(parent)
        .is_some_and(|s| s.starts_with('/'))
}

fn network(raw: &str) -> Checked<&str> {
    match raw {
        "tcp" | "udp" => Ok(raw),
        _ => Err("invalid network"),
    }
}

fn ports(raw: &str) -> Checked<(u16, u16)> {
    const ERROR: &str = "invalid port range";
    if raw.len() > 32 || raw.chars().any(char::is_control) {
        return Err(ERROR);
    }
    let number = |s: &str| s.trim().parse::<u16>().map_err(|_| ERROR);
    let mut parts = raw.split(['-', '–', ':']);
    let low = number(parts.next().ok_or(ERROR)?)?;
    let high = parts.next().map(number).transpose()?.unwrap_or(low);
    if low == 0 || high < low || parts.next().is_some() {
        return Err(ERROR);
    }
    Ok((low, high))
}

fn ip(raw: &str) -> Checked<IpAddr> {
    if raw.len() > 64 {
        return Err("invalid IP");
    }
    raw.parse().map_err(|_| "invalid IP")
}

struct Prefix {
    base: IpAddr,
    bits: u32,
}

impl Prefix {
    fn parse(raw: &str) -> Checked<Self> {
        const ERROR: &str = "invalid CIDR";
        if raw.len() > 64 {
            return Err(ERROR);
        }
        let (addr, width) = raw.split_once('/').ok_or(ERROR)?;
        let addr = ip(addr)?;
        let bits = width.parse::<u32>().map_err(|_| ERROR)?;
        if bits.to_string() != width || bits > if addr.is_ipv4() { 32 } else { 128 } {
            return Err(ERROR);
        }
        let canonical = addr.to_canonical();
        let bits = if canonical != addr {
            bits.checked_sub(96).ok_or(ERROR)?
        } else {
            bits
        };
        Ok(Self {
            base: Self::masked(canonical, bits),
            bits,
        })
    }

    fn masked(addr: IpAddr, bits: u32) -> IpAddr {
        match addr {
            IpAddr::V4(v) => {
                IpAddr::V4((u32::from(v) & u32::MAX.checked_shl(32 - bits).unwrap_or(0)).into())
            }
            IpAddr::V6(v) => {
                IpAddr::V6((u128::from(v) & u128::MAX.checked_shl(128 - bits).unwrap_or(0)).into())
            }
        }
    }

    fn contains(&self, addr: IpAddr) -> bool {
        self.base.is_ipv4() == addr.is_ipv4() && self.base == Self::masked(addr, self.bits)
    }
}

struct Conditions {
    domain: Option<String>,
    exact: bool,
    prefix: Option<Prefix>,
    app: Option<String>,
    launch_group: Option<String>,
    ports: Option<(u16, u16)>,
    network: Option<String>,
    action: Action,
    server: Option<String>,
}

pub fn valid_launch_group(name: &str) -> bool {
    (1..=48).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl Rule {
    fn conditions(&self) -> Checked<Conditions> {
        if self.domain.is_none()
            && self.cidr.is_none()
            && self.app.is_none()
            && self.launch_group.is_none()
            && self.ports.is_none()
            && self.network.is_none()
        {
            return Err("empty rule");
        }
        if self.exact && self.domain.is_none() {
            return Err("exact requires domain");
        }
        if self
            .launch_group
            .as_deref()
            .is_some_and(|s| !valid_launch_group(s))
        {
            return Err("invalid launch group");
        }
        if self.server.as_ref().is_some_and(|id| {
            self.action != Action::Proxy
                || id.is_empty()
                || id.len() > 64
                || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        }) {
            return Err("invalid server binding");
        }
        Ok(Conditions {
            domain: self.domain.as_deref().map(rule_domain).transpose()?,
            exact: self.exact,
            prefix: self.cidr.as_deref().map(Prefix::parse).transpose()?,
            app: self
                .app
                .as_deref()
                .map(path)
                .transpose()?
                .map(str::to_owned),
            ports: self.ports.as_deref().map(ports).transpose()?,
            network: self
                .network
                .as_deref()
                .map(network)
                .transpose()?
                .map(str::to_owned),
            action: self.action,
            server: self.server.clone(),
            launch_group: self.launch_group.clone(),
        })
    }
}

impl Conditions {
    // A known mismatch wins over any unknown field, even one seen earlier.
    fn missing(&self, q: &Query, host: Option<&str>, addr: Option<IpAddr>) -> Option<Vec<String>> {
        let mut missing = Vec::new();
        if let Some(d) = self.domain.as_deref() {
            if let Some(h) = host {
                let subdomain = h.strip_suffix(d).is_some_and(|s| s.ends_with('.'));
                if h != d && (self.exact || !subdomain) {
                    return None;
                }
            } else {
                missing.push("domain".into());
            }
        }
        if let Some(app) = self.app.as_deref() {
            match q.app.as_deref() {
                None => missing.push("app".into()),
                Some(p) if p == app || (bundle(app) && inside(p, app)) => (),
                Some(p) if bundle(p) && inside(app, p) => missing.push("process".into()),
                _ => return None,
            }
        }
        if let Some(group) = self.launch_group.as_deref() {
            match q.launch_group.as_deref() {
                None => missing.push("launch_group".into()),
                Some(value) if value == group => (),
                _ => return None,
            }
        }
        if let Some(prefix) = &self.prefix {
            match addr {
                None => missing.push("ip".into()),
                Some(a) if prefix.contains(a) => (),
                _ => return None,
            }
        }
        if let Some((lo, hi)) = self.ports {
            match q.port {
                None => missing.push("port".into()),
                Some(p) if (lo..=hi).contains(&p) => (),
                _ => return None,
            }
        }
        if let Some(n) = self.network.as_deref() {
            match q.network.as_deref() {
                None => missing.push("network".into()),
                Some(s) if s == n => (),
                _ => return None,
            }
        }
        Some(missing)
    }

    fn sing_box(self) -> Value {
        let mut clauses = vec![];
        if let Some(d) = self.domain {
            let key = if self.exact {
                "domain"
            } else {
                "domain_suffix"
            };
            clauses.push(json!({(key): [d]}));
        }
        if let Some(app) = self.app {
            if bundle(&app) {
                let mut pattern = String::from("^");
                for c in app.chars() {
                    if r"\.+*?()|[]{}^$".contains(c) {
                        pattern.push('\\');
                    }
                    pattern.push(c);
                }
                pattern.push('/');
                clauses.push(json!({"process_path_regex": [pattern]}));
            } else {
                clauses.push(json!({"process_path": [app]}));
            }
        }
        if let Some(p) = self.prefix {
            clauses.push(json!({"ip_cidr": [format!("{}/{}", p.base, p.bits)]}));
        }
        if let Some((lo, hi)) = self.ports {
            clauses.push(if lo == hi {
                json!({"port": [lo]})
            } else {
                json!({"port_range": [format!("{lo}:{hi}")]})
            });
        }
        if let Some(n) = self.network {
            clauses.push(json!({"network": [n]}));
        }
        let mut rule = if clauses.len() == 1 {
            clauses.remove(0)
        } else {
            json!({"type":"logical", "mode":"and", "rules":clauses})
        };
        if self.action == Action::Block {
            rule["action"] = json!("reject");
        } else {
            rule["action"] = json!("route");
            rule["outbound"] = json!(self.action);
        }
        rule
    }
}

/// Immutable per-session predicates. Validation and CIDR parsing happen once,
/// including for routes that are shadowed by an earlier predicate.
pub struct CompiledPolicy {
    rules: Vec<Conditions>,
    fallback: Action,
}

impl Policy {
    pub fn compile(&self) -> Result<CompiledPolicy, String> {
        if self.rules.len() > 256 {
            return Err("too many rules".into());
        }
        let rules = self
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| r.conditions().map_err(|e| format!("rule {i}: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(CompiledPolicy {
            rules,
            fallback: self.fallback,
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        self.compile().map(drop)
    }

    pub fn evaluate(&self, q: &Query) -> Result<Decision, String> {
        self.compile()?.evaluate(q)
    }

    pub fn sing_box_rules(&self) -> Result<Vec<Value>, String> {
        if self
            .rules
            .iter()
            .any(|r| r.server.is_some() || r.launch_group.is_some())
        {
            return Err("rule requires the local session owner".into());
        }
        Ok(self
            .compile()?
            .rules
            .into_iter()
            .map(Conditions::sing_box)
            .collect())
    }
}

impl CompiledPolicy {
    pub fn evaluate(&self, q: &Query) -> Result<Decision, String> {
        let host = q.domain.as_deref().map(domain).transpose()?;
        let addr =
            q.ip.as_deref()
                .map(ip)
                .transpose()?
                .map(|a| a.to_canonical());
        q.app.as_deref().map(path).transpose()?;
        if q.launch_group
            .as_deref()
            .is_some_and(|s| !s.is_empty() && !valid_launch_group(s))
        {
            return Err("invalid launch group".into());
        }
        q.network.as_deref().map(network).transpose()?;
        if q.port == Some(0) {
            return Err("invalid port".into());
        }
        for (i, c) in self.rules.iter().enumerate() {
            if let Some(missing) = c.missing(q, host.as_deref(), addr) {
                let matched = missing.is_empty();
                return Ok(Decision {
                    kind: if matched {
                        Kind::Matched
                    } else {
                        Kind::Uncertain
                    },
                    index: Some(i),
                    action: matched.then_some(c.action),
                    missing,
                    server: if matched { c.server.clone() } else { None },
                });
            }
        }
        Ok(Decision {
            kind: Kind::Default,
            index: None,
            action: Some(self.fallback),
            missing: vec![],
            server: None,
        })
    }
}

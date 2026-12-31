//! Portable route documents contain predicates and document-local references.
//! A binding is supplied by the recipient, never by the exported document.
use crate::{Action, Policy, Rule};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const LIMIT: usize = 256 * 1024;
const INVALID: &str = "invalid_route_document";
const UNBOUND: &str = "route_binding_required";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    format: String,
    version: u16,
    pub fallback: Action,
    pub rules: Vec<Row>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub id: String,
    pub action: Action,
    #[serde(default)]
    pub exact: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cidr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ports: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub id: String,
    pub value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub document: Document,
    pub bindings: Vec<Binding>,
}

fn reference(
    table: &mut BTreeMap<String, String>,
    prefix: &str,
    value: Option<&str>,
) -> Option<String> {
    let value = value?;
    let next = table.len() + 1;
    Some(
        table
            .entry(value.to_owned())
            .or_insert_with(|| format!("{prefix}-{next}"))
            .clone(),
    )
}

fn valid_ref(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix)
        .and_then(|n| n.parse::<usize>().ok())
        .is_some_and(|n| (1..=256).contains(&n) && id == format!("{prefix}{n}"))
}

impl Document {
    pub fn from_policy(policy: &Policy) -> Result<Self, String> {
        let mut apps = BTreeMap::new();
        let mut groups = BTreeMap::new();
        let mut servers = BTreeMap::new();
        let mut rules = Vec::new();
        for (i, c) in policy.compile()?.rules.into_iter().enumerate() {
            rules.push(Row {
                id: format!("rule-{}", i + 1),
                action: c.action,
                exact: c.exact,
                domain: c.domain,
                network: c.network,
                cidr: c.prefix.map(|p| format!("{}/{}", p.base, p.bits)),
                ports: c.ports.map(|(a, b)| {
                    if a == b {
                        a.to_string()
                    } else {
                        format!("{a}-{b}")
                    }
                }),
                app: reference(&mut apps, "app", c.app.as_deref()),
                launch_group: reference(&mut groups, "group", c.launch_group.as_deref()),
                server: reference(&mut servers, "server", c.server.as_deref()),
            });
        }
        let doc = Self {
            format: "flow-routes".into(),
            version: 1,
            fallback: policy.fallback,
            rules,
        };
        doc.validate()?;
        Ok(doc)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > LIMIT {
            return Err(INVALID.into());
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), String> {
        if self.format != "flow-routes"
            || self.version != 1
            || !(1..=256).contains(&self.rules.len())
        {
            return Err(INVALID.into());
        }
        for (i, row) in self.rules.iter().enumerate() {
            if row.id != format!("rule-{}", i + 1)
                || row.app.as_deref().is_some_and(|s| !valid_ref(s, "app-"))
                || row
                    .server
                    .as_deref()
                    .is_some_and(|s| !valid_ref(s, "server-"))
                || row
                    .launch_group
                    .as_deref()
                    .is_some_and(|s| !valid_ref(s, "group-"))
                || row
                    .domain
                    .as_deref()
                    .is_some_and(|d| crate::domain(d).as_deref() != Ok(d))
            {
                return Err(INVALID.into());
            }
            // Validate every condition, including unreachable ones, without
            // interpreting a document reference as a local path.
            let rule = row.materialize(|id| {
                Ok(if id.starts_with("app-") {
                    format!("/{id}")
                } else {
                    id.to_owned()
                })
            })?;
            rule.conditions().map_err(|_| INVALID)?;
        }
        Ok(())
    }

    pub fn references(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut refs = Vec::new();
        for row in &self.rules {
            for value in [&row.app, &row.launch_group, &row.server]
                .into_iter()
                .flatten()
            {
                if seen.insert(value) {
                    refs.push(value.clone());
                }
            }
        }
        refs
    }

    pub fn resolve(&self, bindings: &[Binding]) -> Result<Policy, String> {
        self.validate()?;
        if bindings.len() != self.references().len() {
            return Err(UNBOUND.into());
        }
        let mut map = BTreeMap::new();
        for binding in bindings {
            if binding.value.is_empty() || map.insert(&binding.id, &binding.value).is_some() {
                return Err(UNBOUND.into());
            }
        }
        let mut rules = Vec::with_capacity(self.rules.len());
        for row in &self.rules {
            rules.push(row.materialize(|id| {
                map.get(id)
                    .map(|s| (*s).clone())
                    .ok_or_else(|| UNBOUND.into())
            })?);
        }
        let policy = Policy {
            rules,
            fallback: self.fallback,
        };
        policy.validate().map_err(|_| UNBOUND)?;
        Ok(policy)
    }
}

impl Row {
    fn materialize(
        &self,
        lookup: impl Fn(&String) -> Result<String, String>,
    ) -> Result<Rule, String> {
        Ok(Rule {
            domain: self.domain.clone(),
            exact: self.exact,
            cidr: self.cidr.clone(),
            app: self.app.as_ref().map(&lookup).transpose()?,
            launch_group: self.launch_group.as_ref().map(&lookup).transpose()?,
            server: self.server.as_ref().map(&lookup).transpose()?,
            ports: self.ports.clone(),
            network: self.network.clone(),
            action: self.action,
        })
    }
}

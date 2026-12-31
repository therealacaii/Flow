//! Shared by the Linux daemon and the GTK editor. Evaluate each block in
//! isolation: an earlier allow must not hide a conflict with service DNS.
use super::{Action, Policy, Query, Rule};

impl Policy {
    pub fn supports_managed_tunnel(&self) -> bool {
        self.fallback == Action::Proxy
            && self.rules.iter().all(|rule| {
                rule.action != Action::Direct
                    && rule.server.is_none()
                    && !rule.blocks_tunnel_resolver()
            })
    }
}

impl Rule {
    pub fn blocks_tunnel_resolver(&self) -> bool {
        if self.action != Action::Block {
            return false;
        }
        let one = Policy {
            rules: vec![self.clone()],
            fallback: Action::Proxy,
        };
        let Ok(compiled) = one.compile() else {
            return true;
        };
        [
            ("172.30.254.2", 53, "udp", None),
            ("172.30.254.2", 53, "tcp", None),
            ("1.1.1.1", 443, "tcp", Some("cloudflare-dns.com")),
        ]
        .into_iter()
        .any(|(ip, port, network, domain)| {
            let mut query = Query {
                ip: Some(ip.into()),
                domain: domain.map(str::to_owned),
                network: Some(network.into()),
                port: Some(port),
                ..Default::default()
            };
            // Blocking an app's payload in general is valid. An explicit ban
            // on the resolver address or DNS port cannot be fulfilled by
            // the service-wide resolver, even if scoped to an app or group.
            if self.cidr.is_some()
                || (port == 53 && self.ports.is_some())
                || (port == 443 && self.domain.is_some())
            {
                query.app.clone_from(&self.app);
                query.launch_group.clone_from(&self.launch_group);
                if port == 53 {
                    query.domain.clone_from(&self.domain);
                }
            }
            compiled
                .evaluate(&query)
                .map_or(true, |d| d.action == Some(Action::Block))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scoped_blocks_must_not_silently_exempt_dns() {
        for network in ["udp", "tcp"] {
            for scope in [json!({"app":"/opt/app"}), json!({"launch_group":"work"})] {
                for (cidr, ports, compatible) in [
                    ("172.30.254.2/32", "53", false),
                    ("172.30.254.0/30", "52-55", false),
                    ("::ffff:172.30.254.2/128", "53", false),
                    ("172.30.254.2/32", "443", true),
                    ("198.51.100.43/32", "53", true),
                    ("1.1.1.1/32", "443", network != "tcp"),
                ] {
                    let mut rule = scope.clone();
                    rule["cidr"] = json!(cidr);
                    rule["ports"] = json!(ports);
                    rule["network"] = json!(network);
                    rule["action"] = json!("block");
                    let policy: Policy = serde_json::from_value(json!({"rules":[rule]})).unwrap();
                    assert_eq!(policy.supports_managed_tunnel(), compatible, "{rule}");
                }
            }
        }
    }
}

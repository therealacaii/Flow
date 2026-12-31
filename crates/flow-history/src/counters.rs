#[derive(Debug)]
pub(super) struct Counter {
    pub index: u32,
    pub name: String,
    pub rx: u64,
    pub tx: u64,
}

#[cfg(not(target_os = "linux"))]
pub(super) fn snapshot() -> Result<Vec<Counter>, String> {
    Err("Linux interface counters unavailable".into())
}

#[cfg(target_os = "linux")]
pub(super) fn snapshot() -> Result<Vec<Counter>, String> {
    linux::read().map_err(|e| e.to_string())
}

#[cfg(any(test, target_os = "linux"))]
mod linux {
    use super::Counter;
    use std::{
        collections::HashSet,
        io::{self, ErrorKind::InvalidData},
    };

    const MAX_LINKS: usize = 1024;
    const MAX_PROC_BYTES: usize = 512 * 1024;

    fn too_many() -> io::Error {
        io::Error::new(
            io::ErrorKind::FileTooLarge,
            "interface snapshot exceeds limit",
        )
    }

    enum Role {
        Port,
        Endpoint { peer: u32, cross_namespace: bool },
        Ignore,
    }

    // Keep ports of bridges/bonds, not their aggregate masters. Only use
    // unenslaved namespace endpoints when no physical ports are visible.
    // Resolve local peers after the entire dump, independently of row order.
    #[derive(Default)]
    struct Snapshot {
        indices: HashSet<u32>,
        names: HashSet<String>,
        ports: Vec<Counter>,
        endpoints: Vec<(Counter, u32, bool)>,
    }

    impl Snapshot {
        fn register(&mut self, index: u32, name: &str) -> io::Result<()> {
            if self.indices.len() >= MAX_LINKS {
                return Err(too_many());
            }
            if index == 0
                || index > i32::MAX as u32
                || !self.indices.insert(index)
                || !self.names.insert(name.to_owned())
            {
                return Err(invalid());
            }
            Ok(())
        }

        fn push(&mut self, counter: Counter, role: Role) -> io::Result<()> {
            self.register(counter.index, &counter.name)?;
            match role {
                Role::Port => self.ports.push(counter),
                Role::Endpoint {
                    peer,
                    cross_namespace,
                } => self.endpoints.push((counter, peer, cross_namespace)),
                Role::Ignore => {}
            }
            Ok(())
        }

        fn finish(mut self) -> io::Result<Vec<Counter>> {
            if self.ports.is_empty() {
                for (counter, peer, cross_namespace) in self.endpoints {
                    if cross_namespace || (peer != 0 && !self.indices.contains(&peer)) {
                        self.ports.push(counter);
                    }
                }
            }
            if self.ports.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no eligible network interface",
                ));
            }
            Ok(self.ports)
        }
    }

    fn invalid() -> io::Error {
        io::Error::new(InvalidData, "incomplete link snapshot")
    }

    fn field<const N: usize>(data: &[u8], offset: usize) -> io::Result<[u8; N]> {
        data.get(offset..offset + N)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(invalid)
    }

    fn skip(data: &[u8], size: usize) -> io::Result<&[u8]> {
        data.get((size + 3) & !3..).ok_or_else(invalid)
    }

    fn attr(mut data: &[u8], id: u16) -> io::Result<Option<&[u8]>> {
        let mut found = None;
        while !data.is_empty() {
            let size = u16::from_ne_bytes(field(data, 0)?) as usize;
            let kind = u16::from_ne_bytes(field(data, 2)?) & 0x3fff;
            let value = data.get(4..size).ok_or_else(invalid)?;
            if kind == id && found.replace(value).is_some() {
                return Err(invalid());
            }
            data = skip(data, size)?;
        }
        Ok(found)
    }

    fn name(bytes: &[u8]) -> io::Result<&str> {
        let s = std::str::from_utf8(bytes.strip_suffix(&[0]).unwrap_or(bytes))
            .map_err(|_| invalid())?;
        if s.is_empty()
            || matches!(s, "." | "..")
            || s.contains('/')
            || s.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        Ok(s)
    }

    fn interface_name(bytes: &[u8]) -> io::Result<&str> {
        let s = name(bytes)?;
        if s.len() > 15 || s.chars().any(|c| c.is_ascii_whitespace()) {
            return Err(invalid());
        }
        Ok(s)
    }

    fn number(bytes: &[u8]) -> io::Result<u32> {
        Ok(u32::from_ne_bytes(bytes.try_into().map_err(|_| invalid())?))
    }

    fn netlink_role(attrs: &[u8], index: u32) -> io::Result<Role> {
        let kind = match attr(attrs, 18)? {
            // IFLA_LINKINFO
            Some(info) => attr(info, 1)?.map(name).transpose()?, // IFLA_INFO_KIND, not SLAVE_KIND
            None => None,
        };
        let peer = attr(attrs, 5)?.map(number).transpose()?.unwrap_or(index);
        match kind {
            // Hardware Ethernet and Wi-Fi normally have no link kind, including
            // when they are physical members of a bond or bridge.
            None if peer == index => Ok(Role::Port),
            Some("veth") if attr(attrs, 10)?.is_none() => Ok(Role::Endpoint {
                peer,
                cross_namespace: attr(attrs, 37)?.map(number).transpose()?.is_some(),
            }),
            // Exclude virtual masters, VLANs, tunnels, TAP and unknown stacks.
            _ => Ok(Role::Ignore),
        }
    }

    fn link(body: &[u8], links: &mut Snapshot) -> io::Result<()> {
        let attrs = body.get(16..).ok_or_else(invalid)?;
        if u16::from_ne_bytes(field(body, 2)?) != 1 {
            return Ok(());
        }
        let index = u32::from_ne_bytes(field(body, 4)?);
        let name = interface_name(attr(attrs, 3)?.ok_or_else(invalid)?)?.to_owned();
        let role = netlink_role(attrs, index)?;
        if matches!(role, Role::Ignore) {
            return links.register(index, &name);
        }
        let stats = attr(attrs, 23)?.ok_or_else(invalid)?; // IFLA_STATS64
        links.push(
            Counter {
                index,
                name,
                rx: u64::from_ne_bytes(field(stats, 16)?),
                tx: u64::from_ne_bytes(field(stats, 24)?),
            },
            role,
        )
    }

    // The UAPI layouts are fixed on x86_64 and aarch64. Read fields as
    // native-endian bytes: attributes only have four-byte alignment.
    fn packet(mut data: &[u8], links: &mut Snapshot) -> io::Result<bool> {
        if data.is_empty() {
            return Err(invalid());
        }
        while !data.is_empty() {
            let len = u32::from_ne_bytes(field(data, 0)?) as usize;
            let kind = u16::from_ne_bytes(field(data, 4)?);
            let flags = u16::from_ne_bytes(field(data, 6)?);
            if flags & 0x10 != 0 || u32::from_ne_bytes(field(data, 8)?) != 1 {
                return Err(invalid()); // NLM_F_DUMP_INTR or wrong sequence
            }
            let body = data.get(16..len).ok_or_else(invalid)?;
            match kind {
                3 if body.is_empty() || field::<4>(body, 0)? == [0; 4] => {
                    if !skip(data, len)?.is_empty() {
                        return Err(invalid());
                    }
                    return Ok(true);
                }
                16 => link(body, links)?,
                _ => return Err(invalid()),
            }
            data = skip(data, len)?;
        }
        Ok(false)
    }

    fn proc_dev(
        text: &str,
        metadata: impl Fn(&str) -> io::Result<Option<(u32, Role)>>,
    ) -> io::Result<Vec<Counter>> {
        if text.len() > MAX_PROC_BYTES {
            return Err(too_many());
        }
        let mut lines = text.lines();
        if !text.ends_with('\n')
            || text.contains('\0')
            || !lines.next().is_some_and(|s| {
                s.starts_with("Inter-") && s.contains("Receive") && s.contains("Transmit")
            })
            || !lines.next().is_some_and(|s| {
                s.trim_start().starts_with("face") && s.matches("bytes").count() == 2
            })
        {
            return Err(invalid());
        }
        let mut links = Snapshot::default();
        for line in lines {
            let (raw, fields) = line.rsplit_once(':').ok_or_else(invalid)?;
            let name = interface_name(raw.trim_start_matches(' ').as_bytes())?;
            let mut fields = fields.split_ascii_whitespace();
            let mut values = [0u64; 16];
            for value in &mut values {
                *value = fields
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(invalid)?;
            }
            if fields.next().is_some() {
                return Err(invalid());
            }
            if let Some((index, role)) = metadata(name)? {
                links.push(
                    Counter {
                        index,
                        name: name.into(),
                        rx: values[0],
                        tx: values[8],
                    },
                    role,
                )?;
            }
        }
        links.finish()
    }

    // sysfs exposes the underlying link but does not guarantee a link kind.
    // Require a hardware/wireless marker for ports. For a container endpoint
    // only consider a peer outside the visible namespace (resolved in finish).
    fn sysfs_role(
        index: u32,
        peer: u32,
        hardware: bool,
        enslaved: bool,
        virtual_master_or_tun: bool,
    ) -> Role {
        if virtual_master_or_tun {
            Role::Ignore
        } else if hardware && peer == index {
            Role::Port
        } else if !hardware && !enslaved && peer != index && peer > 0 {
            Role::Endpoint {
                peer,
                cross_namespace: false,
            }
        } else {
            Role::Ignore
        }
    }

    fn collect(
        mut netlink: impl FnMut() -> io::Result<Vec<Counter>>,
        fallback: impl FnOnce() -> io::Result<Vec<Counter>>,
    ) -> io::Result<Vec<Counter>> {
        // Never merge a partial dump with a retry. A complete dump with no
        // eligible links, or too many links, must not be reinterpreted by
        // the less precise procfs fallback.
        for _ in 0..2 {
            match netlink() {
                Ok(links) => return Ok(links),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::FileTooLarge | io::ErrorKind::NotFound
                    ) =>
                {
                    return Err(e)
                }
                Err(_) => {}
            }
        }
        fallback()
    }

    #[test]
    fn hardware_ports_win_over_bridge_bond_tunnels_and_veth() {
        fn nla(kind: u16, bytes: &[u8]) -> Vec<u8> {
            let mut result = ((bytes.len() + 4) as u16).to_ne_bytes().to_vec();
            result.extend(kind.to_ne_bytes());
            result.extend(bytes);
            result.resize(result.len().next_multiple_of(4), 0);
            result
        }
        let mut snapshot = Snapshot::default();
        let mut add = |index: u32, name: &str, attrs: Vec<u8>| {
            let mut body = vec![0; 16];
            body[2..4].copy_from_slice(&1u16.to_ne_bytes());
            body[4..8].copy_from_slice(&index.to_ne_bytes());
            body.extend(nla(3, name.as_bytes()));
            body.extend(attrs);
            let mut stats = [0; 32];
            stats[16..24].copy_from_slice(&100u64.to_ne_bytes());
            body.extend(nla(23, &stats));
            link(&body, &mut snapshot).unwrap();
        };
        let kind = |s: &str| nla(18, &nla(1, s.as_bytes()));
        let master = nla(10, &4u32.to_ne_bytes());
        let slave = nla(18, &nla(4, b"bond\0"));
        add(2, "enp1s0", [master.clone(), slave].concat());
        add(3, "wlan0", vec![]);
        add(4, "bond0", kind("bond"));
        add(5, "br0", kind("bridge"));
        add(6, "veth0", [kind("veth"), master].concat());
        add(
            7,
            "eth0",
            [kind("veth"), nla(5, &42u32.to_ne_bytes())].concat(),
        );
        add(8, "tap0", kind("tun"));
        add(9, "stacked", kind("vlan"));
        add(10, "overlay", kind("vxlan"));
        let links = snapshot.finish().unwrap();
        assert_eq!(
            links.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            ["enp1s0", "wlan0"]
        );
        assert_eq!(links.iter().map(|c| c.rx).sum::<u64>(), 200);
        assert!(matches!(
            netlink_role(&[kind("veth"), nla(37, &0u32.to_ne_bytes())].concat(), 2).unwrap(),
            Role::Endpoint {
                cross_namespace: true,
                ..
            }
        ));
        assert!(matches!(
            netlink_role(&[kind("veth"), nla(10, &5u32.to_ne_bytes())].concat(), 2).unwrap(),
            Role::Ignore
        ));
        assert!(netlink_role(&[kind("tun"), vec![1, 0, 1, 0]].concat(), 1).is_err());
    }

    #[cfg(test)]
    const HEADER: &str = "Inter-| Receive | Transmit\n face |bytes packets|bytes packets\n";
    #[cfg(test)]
    const STATS: &str = "4294967297 0 0 0 0 0 0 0 9000000000 0 0 0 0 0 0 0\n";

    #[test]
    fn fallback_uses_full_width_and_selects_only_one_layer() {
        let ports = format!("{HEADER} en0: {STATS}wlan0: {STATS}tap0: {STATS}br0: {STATS}bond0: {STATS}eth0: {STATS}");
        let links = proc_dev(&ports, |name| {
            Ok(Some(match name {
                "en0" => (2, sysfs_role(2, 2, true, true, false)),
                "wlan0" => (3, sysfs_role(3, 3, true, false, false)),
                "tap0" => (4, sysfs_role(4, 4, false, false, true)),
                "br0" => (5, sysfs_role(5, 5, false, false, true)),
                "bond0" => (6, sysfs_role(6, 6, false, false, true)),
                "eth0" => (7, sysfs_role(7, 99, false, false, false)),
                _ => return Err(invalid()),
            }))
        })
        .unwrap();
        assert_eq!(links.len(), 2);
        assert_eq!((links[0].rx, links[0].tx), (4294967297, 9000000000));
        let container = format!("{HEADER}eth0: {STATS}");
        let links = proc_dev(&container, |_| {
            Ok(Some((2, sysfs_role(2, 99, false, false, false))))
        })
        .unwrap();
        assert_eq!(links[0].name, "eth0");
        let local = format!("{HEADER}a: {STATS}b: {STATS}");
        assert!(proc_dev(&local, |name| {
            let id = if name == "a" { 2 } else { 3 };
            Ok(Some((id, sysfs_role(id, 5 - id, false, false, false))))
        })
        .is_err());
        assert!(proc_dev(&container, |_| Ok(Some((
            2,
            sysfs_role(2, 99, false, true, false)
        ))))
        .is_err());
    }

    #[test]
    fn broken_rows_duplicates_and_missing_metadata_reject_the_whole_snapshot() {
        let valid = format!("{HEADER}eth0: {STATS}");
        for suffix in [
            "eth1: 1 2 3\n",
            "eth1: invalid\n",
            STATS.trim_end(),
            "eth1: 1 2",
        ] {
            assert!(proc_dev(&format!("{valid}{suffix}"), |_| Ok(Some((2, Role::Port)))).is_err());
        }
        assert!(proc_dev(&format!("{valid}eth1: {STATS}"), |_| Ok(Some((
            2,
            Role::Port
        ))))
        .is_err());
        assert!(proc_dev(&format!("{valid}eth1: {STATS}"), |name| {
            if name == "eth1" {
                Err(invalid())
            } else {
                Ok(Some((2, Role::Port)))
            }
        })
        .is_err());
        assert!(proc_dev(HEADER, |_| Ok(None)).is_err());
        assert!(collect(
            || Snapshot::default().finish(),
            || panic!("empty dump reinterpreted")
        )
        .is_err());
        let mut attempts = 0;
        let links = collect(
            || {
                attempts += 1;
                Err(invalid())
            },
            || proc_dev(&valid, |_| Ok(Some((2, Role::Port)))),
        )
        .unwrap();
        assert_eq!((attempts, links.len()), (2, 1));
    }

    #[test]
    fn snapshot_limit_is_inclusive_and_never_falls_back_to_partial_output() {
        let mut text = HEADER.to_owned();
        for id in 1..=MAX_LINKS {
            text.push_str(&format!("p{id}: {STATS}"));
        }
        let metadata = |name: &str| Ok(Some((name[1..].parse::<u32>().unwrap(), Role::Port)));
        assert_eq!(proc_dev(&text, metadata).unwrap().len(), MAX_LINKS);
        text.push_str(&format!("p1025: {STATS}"));
        let error = collect(
            || proc_dev(&text, metadata),
            || panic!("oversized dump retried"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
    }

    #[test]
    fn multipart_stats_and_interrupted_dump() {
        let mut bytes = vec![0u8; 80];
        bytes[..4].copy_from_slice(&80u32.to_ne_bytes());
        bytes[4..6].copy_from_slice(&16u16.to_ne_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
        bytes[18..20].copy_from_slice(&1u16.to_ne_bytes());
        bytes[32..34].copy_from_slice(&9u16.to_ne_bytes());
        bytes[34..36].copy_from_slice(&3u16.to_ne_bytes());
        bytes[36..40].copy_from_slice(b"eth0");
        bytes[44..46].copy_from_slice(&36u16.to_ne_bytes());
        bytes[46..48].copy_from_slice(&23u16.to_ne_bytes());
        bytes[64..72].copy_from_slice(&u64::MAX.to_ne_bytes());
        bytes[20..24].copy_from_slice(&2u32.to_ne_bytes());
        let mut links = Snapshot::default();
        assert!(!packet(&bytes, &mut links).unwrap());
        assert_eq!(links.ports[0].rx, u64::MAX);
        assert!(packet(&bytes[..79], &mut links).is_err());
        bytes[18..20].copy_from_slice(&65534u16.to_ne_bytes());
        assert!(!packet(&bytes, &mut links).unwrap());
        assert_eq!(links.ports.len(), 1);
        bytes[..4].copy_from_slice(&16u32.to_ne_bytes());
        bytes[4..6].copy_from_slice(&3u16.to_ne_bytes());
        assert!(packet(&bytes[..16], &mut links).unwrap());
        bytes[6..8].copy_from_slice(&16u16.to_ne_bytes());
        assert!(packet(&bytes[..16], &mut links).is_err());
    }

    #[cfg(target_os = "linux")]
    pub(super) fn read() -> io::Result<Vec<Counter>> {
        use std::{
            fs::{read_to_string, File},
            io::Read,
        };
        collect(dump, || {
            let mut text = String::new();
            File::open("/proc/net/dev")?
                .take(MAX_PROC_BYTES as u64 + 1)
                .read_to_string(&mut text)?;
            proc_dev(&text, |name| {
                let dir = std::path::Path::new("/sys/class/net").join(name);
                let value = |key: &str| -> io::Result<u32> {
                    read_to_string(dir.join(key))?
                        .trim()
                        .parse()
                        .map_err(|_| invalid())
                };
                let index = value("ifindex")?;
                if value("type")? != 1 {
                    return Ok(None);
                }
                let role = sysfs_role(
                    index,
                    value("iflink")?,
                    dir.join("device").try_exists()?
                        || dir.join("phy80211").try_exists()?
                        || dir.join("wireless").try_exists()?,
                    dir.join("master").try_exists()?,
                    dir.join("tun_flags").try_exists()?
                        || dir.join("bridge").try_exists()?
                        || dir.join("bonding").try_exists()?,
                );
                if value("ifindex")? != index {
                    return Err(invalid());
                }
                Ok(Some((index, role)))
            })
        })
    }

    #[cfg(target_os = "linux")]
    fn dump() -> io::Result<Vec<Counter>> {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::time::{Duration, Instant};
        let mut request = [0u8; 32]; // nlmsghdr + ifinfomsg, AF_UNSPEC
        request[..4].copy_from_slice(&32u32.to_ne_bytes());
        request[4..6].copy_from_slice(&18u16.to_ne_bytes()); // RTM_GETLINK
        request[6..8].copy_from_slice(&0x301u16.to_ne_bytes()); // REQUEST | DUMP
        request[8..12].copy_from_slice(&1u32.to_ne_bytes());
        let mut buf = vec![0u8; 65536];
        let mut links = Snapshot::default();
        let start = Instant::now();
        // SAFETY: fd gets a single owner; sockaddr_nl is a zero-initializable
        // C struct. All buffers and lengths match their live stack/heap objects.
        unsafe {
            let fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let _socket = OwnedFd::from_raw_fd(fd);
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as _;
            let size = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            let timeout = libc::timeval {
                tv_sec: 0,
                tv_usec: 50000,
            };
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                size_of::<libc::timeval>() as _,
            ) < 0
                || libc::sendto(
                    fd,
                    request.as_ptr().cast(),
                    request.len(),
                    0,
                    (&addr as *const libc::sockaddr_nl).cast(),
                    size,
                ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            while start.elapsed() < Duration::from_millis(100) {
                let mut len = size;
                let n = libc::recvfrom(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_TRUNC,
                    (&mut addr as *mut libc::sockaddr_nl).cast(),
                    &mut len,
                );
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                if len != size || addr.nl_pid != 0 || n == 0 || n as usize > buf.len() {
                    return Err(invalid());
                }
                if packet(&buf[..n as usize], &mut links)? {
                    return links.finish();
                }
            }
        }
        Err(invalid())
    }
}

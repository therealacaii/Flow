//! RFC 1928, local IPv4 associations. Each destination is pinned to one
//! authenticated sing-box UoT v2 stream. The client never supplies UoT frames.
use super::*;
use std::net::UdpSocket;
use std::sync::atomic::AtomicU64;

const MAGIC: &str = "sp.v2.udp-over-tcp.arpa";
const MAX_TARGETS: usize = 8;
const MAX_PACKET: usize = 65_507;

pub(super) fn reserved(host: &str) -> bool {
    matches!(
        host.trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .as_str(),
        MAGIC | "sp.udp-over-tcp.arpa" | "v1.mux.cool" | "sp.mux.sing-box.arpa"
    )
}

struct Channel {
    stream: TcpStream,
    _registration: Registration,
    header: Vec<u8>,
    request: Vec<u8>,
    route: Route,
    epoch: AtomicU64,
    touched: Instant,
}

impl Channel {
    fn create(ctx: &Shared, header: &[u8], route: Route, query: &Query) -> io::Result<Self> {
        let (mut stream, registration) = ctx.dial(&route.user()?)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut frame = vec![5, 1, 0, 3, MAGIC.len() as u8];
        frame.extend_from_slice(MAGIC.as_bytes());
        frame.extend_from_slice(&[0, 0]);
        // The SOCKS handshake has its own buffered reader. Wait for its
        // response before sending any bytes intended for the UoT reader.
        stream.write_all(&frame)?;
        if read::<3>(&mut stream)? != [5, 0, 0] {
            return Err(invalid());
        }
        address(&mut stream)?;
        read::<2>(&mut stream)?;
        frame.clear();
        frame.push(1); // connected UoT
        let host = query
            .ip
            .as_deref()
            .or(query.domain.as_deref())
            .ok_or_else(invalid)?;
        write_target(&mut frame, host, query.port.ok_or_else(invalid)?)?;
        Ok(Self {
            stream,
            _registration: registration,
            header: header.into(),
            request: frame,
            route,
            epoch: AtomicU64::new(u64::MAX),
            touched: Instant::now(),
        })
    }

    fn account(
        &self,
        counts: &Counters,
        sample: Option<Sample>,
        name: &str,
        download: bool,
        count: usize,
    ) {
        let meter = Meter {
            name,
            route: &self.route,
            seen: AtomicU64::new(self.epoch.load(Ordering::Acquire)),
        };
        counts.account_at(sample, &meter, download, count as u64);
        self.epoch
            .store(meter.seen.load(Ordering::Acquire), Ordering::Release);
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        // Only disclose the actual destination after admission.
        let mut frame = std::mem::take(&mut self.request);
        frame.reserve(bytes.len() + 2);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        frame.extend_from_slice(bytes);
        self.stream.write_all(&frame)?;
        self.touched = Instant::now();
        Ok(())
    }

    fn receive(
        &mut self,
        ctx: &Shared,
        local: &UdpSocket,
        owner: &Owner,
        control: &identity::TcpOwner,
    ) -> io::Result<()> {
        let size = u16::from_be_bytes(read::<2>(&mut self.stream)?) as usize;
        if self.header.len() + size > MAX_PACKET {
            return Err(invalid());
        }
        let mut bytes = self.header.clone();
        let start = bytes.len();
        bytes.resize(start + size, 0);
        self.stream.read_exact(&mut bytes[start..])?;
        owner.confirm_route(ctx, local, control, &self.route)?;
        if grant(ctx, &owner.app.path, &self.route, size, true)? {
            if !ctx.unlimited {
                owner.confirm_route(ctx, local, control, &self.route)?;
            }
            let sample = {
                let live = ctx.live.lock().unwrap();
                if live.stopped {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let sample = ctx.counts.sample();
                local.send_to(&bytes, owner.peer)?;
                sample
            };
            self.account(&ctx.counts, sample, &owner.app.path, true, size);
        } else {
            ctx.fail(&owner.app.path, &self.route, true);
        }
        self.touched = Instant::now();
        Ok(())
    }
}

struct Owner {
    peer: SocketAddr,
    inode: u64,
    app: identity::ProcessOwner,
}

impl Owner {
    fn confirm_route(
        &self,
        ctx: &Shared,
        local: &UdpSocket,
        control: &identity::TcpOwner,
        route: &Route,
    ) -> io::Result<()> {
        ctx.owners.control(control)?;
        self.confirm(ctx, local)?;
        if (ctx.app_rules || ctx.group_limits)
            && (ctx.groups.resolve(&self.app) != route.group
                || !ctx.group_allowed(route.group.as_deref()))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn confirm(&self, ctx: &Shared, local: &UdpSocket) -> io::Result<()> {
        ctx.owners
            .datagram(self.peer, local.local_addr()?, self.inode, &self.app)
    }
}

fn grant(ctx: &Shared, app: &str, route: &Route, bytes: usize, download: bool) -> io::Result<bool> {
    if ctx.live.lock().unwrap().stopped {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if ctx.unlimited {
        return Ok(true);
    }
    let allowed = ctx
        .budget
        .admit_datagram_scoped(Some(app), route.group.as_deref(), bytes, download)
        .map_err(|_| io::ErrorKind::PermissionDenied)?;
    if ctx.live.lock().unwrap().stopped {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(allowed)
}

fn parse(data: &[u8], app: Option<String>) -> io::Result<(Query, usize)> {
    if data.len() > MAX_PACKET || !data.starts_with(&[0, 0, 0]) {
        return Err(invalid());
    }
    let mut rest = &data[3..];
    let host = address(&mut rest)?;
    let port = u16::from_be_bytes(read::<2>(&mut rest)?);
    if port == 0 || reserved(&host) || rest.is_empty() {
        return Err(invalid());
    }
    let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let q = Query {
        domain: ip.is_none().then_some(host),
        ip: ip.map(|i| i.to_string()),
        app,
        launch_group: None,
        port: Some(port),
        network: Some("udp".into()),
    };
    Ok((q, data.len() - rest.len()))
}

pub(super) fn associate(
    ctx: &Shared,
    mut control: TcpStream,
    port: u16,
    proof: identity::TcpOwner,
) -> io::Result<()> {
    let app = proof.app.as_ref().ok_or_else(invalid)?;
    let udp = UdpSocket::bind((LOCAL, 0))?;
    let addr = udp.local_addr()?;
    let [hi, lo] = addr.port().to_be_bytes();
    control.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])?;
    udp.set_nonblocking(true)?;
    let mut owner: Option<Owner> = None;
    let mut channels: Vec<Channel> = Vec::new();
    let mut packet = vec![0; 65536];
    let mut last = Instant::now();
    let watch = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        if ctx.live.lock().unwrap().stopped || last.elapsed() >= Duration::from_secs(180) {
            return Ok(());
        }
        let mut fds = vec![watch(control.as_raw_fd()), watch(udp.as_raw_fd())];
        fds.extend(channels.iter().map(|c| watch(c.stream.as_raw_fd())));
        // SAFETY: the owned sockets remain live for the complete poll.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 1000) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if fds[0].revents != 0 {
            return Ok(());
        }
        if let Some(client) = &owner {
            for index in (0..channels.len()).rev() {
                if fds[index + 2].revents != 0 {
                    if channels[index].receive(ctx, &udp, client, &proof).is_err() {
                        channels.swap_remove(index);
                    } else {
                        last = Instant::now();
                    }
                }
            }
        }
        channels.retain(|c| c.touched.elapsed() < Duration::from_secs(60));
        if fds[1].revents & libc::POLLIN == 0 {
            continue;
        }
        let Ok((size, peer)) = udp.recv_from(&mut packet) else {
            continue;
        };
        if peer.ip() != LOCAL || (port != 0 && port != peer.port()) {
            continue;
        }
        let Ok((mut query, h)) = parse(&packet[..size], Some(app.path.clone())) else {
            continue;
        };
        if let Some(prior) = owner.as_ref() {
            if prior.peer != peer {
                continue;
            }
            prior.confirm(ctx, &udp)?;
            ctx.owners.control(&proof)?;
        } else {
            let Ok((inode, path)) = identity::udp_sender(peer, addr, true) else {
                continue;
            };
            if path.as_ref() != Some(app) {
                continue;
            }
            owner = Some(Owner {
                peer,
                inode,
                app: app.clone(),
            });
            proof.confirm()?;
        }
        query.launch_group = ctx.groups.resolve(app);
        let route = ctx.route(&query);
        let name = app.path.as_str();
        if route.action == Action::Block || !ctx.group_allowed(route.group.as_deref()) {
            ctx.fail(name, &route, true);
            continue;
        }
        let (header, payload) = packet[..size].split_at(h);
        let existing = channels
            .iter()
            .position(|c| c.header == header && c.route == route);
        let pending = if existing.is_none() {
            let Ok(new) = Channel::create(ctx, header, route.clone(), &query) else {
                ctx.fail(name, &route, false);
                continue;
            };
            Some(new)
        } else {
            None
        };
        let current = owner.as_ref().ok_or_else(invalid)?;
        if let Some(new) = &pending {
            current.confirm_route(ctx, &udp, &proof, &new.route)?;
        }
        if !grant(ctx, name, &route, payload.len(), false)? {
            ctx.fail(name, &route, true);
            continue;
        }
        let i = if let Some(channel) = pending {
            if channels.len() >= MAX_TARGETS {
                let i = channels
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, c)| c.touched)
                    .unwrap()
                    .0;
                channels.swap_remove(i);
            }
            channels.push(channel);
            channels.len() - 1
        } else {
            existing.ok_or_else(invalid)?
        };
        if !ctx.unlimited {
            current.confirm_route(ctx, &udp, &proof, &channels[i].route)?;
        }
        if ctx.live.lock().unwrap().stopped {
            return Ok(());
        }
        let sample = ctx.counts.sample();
        if channels[i].write(payload).is_err() {
            ctx.fail(name, &route, false);
            channels.swap_remove(i);
            continue;
        }
        channels[i].account(&ctx.counts, sample, name, false, payload.len());
        last = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_late_publication_obeys_both_recording_boundaries() -> io::Result<()> {
        let listener = TcpListener::bind((LOCAL, 0))?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        let _other = listener.accept()?;
        let channel = Channel {
            _registration: register(&Arc::default(), &stream)?,
            stream,
            header: Vec::new(),
            request: Vec::new(),
            route: Route {
                generation: 1,
                action: Action::Proxy,
                rule: None,
                server: None,
                group: None,
            },
            epoch: AtomicU64::new(u64::MAX),
            touched: Instant::now(),
        };
        let name = "/test";
        for download in [true, false] {
            let counts = Counters::default();
            counts.configure(true, false);
            let before = counts.sample();
            counts.configure(true, true);
            channel.account(&counts, before, name, download, 6);
            assert!(counts.history_totals().is_empty());
            let active = counts.sample();
            counts.configure(true, false);
            counts.configure(true, true);
            channel.account(&counts, active, name, download, 7);
            let live = if download { (13, 0) } else { (0, 13) };
            assert_eq!(counts.totals()[name], live);
            assert!(counts.history_totals().is_empty());
            let prior = counts.sample();
            counts.configure(false, true);
            let paused = counts.sample();
            counts.configure(true, true);
            channel.account(&counts, prior, name, download, 11);
            channel.account(&counts, paused, name, download, 15);
            assert!(counts.snapshot().is_empty());
            channel.account(&counts, counts.sample(), name, download, 2);
            let expected = if download { (2, 0) } else { (0, 2) };
            assert_eq!(counts.totals()[name], expected);
            assert_eq!(counts.history_totals()[name], expected);
            assert_eq!(counts.snapshot()[name].connections, 1);
        }
        Ok(())
    }

    #[test]
    fn rejects_fragments_and_private_transport_targets() {
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 42];
        let (q, h) = parse(&packet, None).unwrap();
        assert_eq!(
            (h, q.port, q.network.as_deref()),
            (10, Some(53), Some("udp"))
        );
        packet[2] = 1;
        assert!(parse(&packet, None).is_err());
        assert!(reserved("Sp.V2.udp-over-tcp.arpa."));
        assert!(!reserved("example.test"));
    }
}

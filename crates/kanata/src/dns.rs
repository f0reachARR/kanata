//! The built-in DNS (`dns.mode`; off by default: DNS is then left to the network).
//!
//! - `fake-ip`: every name gets an address from a reserved range, per client, and the
//!   upstream is never asked. A connection to such an address tells the proxy which name the
//!   client meant, so names can be allowed for any TCP, and queries never leave the proxy.
//! - `resolve`: names the client's rules can reach are resolved upstream; other names get the
//!   proxy's address (`dns.answer`) or an empty answer.
//!
//! Queries from sources that match no client are not answered.

use std::collections::HashMap;
use std::hash::{BuildHasher as _, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use ipnet::IpNet;
use kanata_policy::config::Action;
use kanata_policy::{DnsMode, Effective};
use kanata_store::Store;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};

use crate::log::{DnsDecision, DnsRecord, Event};
use crate::state::{App, now_unix};

/// Names of IPv6 assignments carry this suffix in the store (one address per name and family).
const V6_SUFFIX: &str = "#6";

/// The `fake-ip` assignments, with an in-memory copy of the store.
pub struct FakeIp {
    pub range: IpNet,
    pub range6: Option<IpNet>,
    max_per_client: usize,
    store: Arc<dyn Store>,
    /// (client, address) → name.
    by_addr: Mutex<HashMap<(String, IpAddr), String>>,
    /// (client, stored name) → address.
    by_name: Mutex<HashMap<(String, String), IpAddr>>,
    /// Last uses not yet written to the store.
    touched: Mutex<HashMap<(String, IpAddr), i64>>,
    /// Assignments of one client are made one at a time: concurrent queries at the limit would
    /// otherwise all pick the same address to reuse.
    assigning: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Keyed hashing, so that the order of assignments does not tell other clients anything.
    hasher: RandomState,
}

/// The outcome of trying to assign an address.
enum Assigned {
    Ip(IpAddr),
    /// The candidate is taken (or, for a search, no candidate was free).
    NoFreeAddress,
    /// The client holds as many addresses as allowed.
    Full,
}

/// The `n`-th usable address of a range (skipping the first and the last).
fn nth_address(range: &IpNet, n: u64) -> IpAddr {
    match range {
        IpNet::V4(r) => {
            let size = 1u64 << (32 - r.prefix_len());
            let usable = size.saturating_sub(2).max(1);
            let base = u32::from(r.network()) as u64;
            IpAddr::V4(Ipv4Addr::from((base + 1 + n % usable) as u32))
        }
        IpNet::V6(r) => {
            let bits = 128 - r.prefix_len() as u32;
            let usable = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits).saturating_sub(2).max(1)
            };
            let base = u128::from(r.network());
            IpAddr::V6(Ipv6Addr::from(base + 1 + (n % usable) as u128))
        }
    }
}

/// How many addresses of a range are given out (all but the first and the last).
fn usable(range: &IpNet) -> u64 {
    let bits = (range.max_prefix_len() - range.prefix_len()) as u32;
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits).saturating_sub(2).max(1)
    }
}

impl FakeIp {
    pub fn new(
        range: IpNet,
        range6: Option<IpNet>,
        max_per_client: usize,
        store: Arc<dyn Store>,
    ) -> Self {
        Self {
            range,
            range6,
            max_per_client,
            store,
            by_addr: Mutex::default(),
            by_name: Mutex::default(),
            touched: Mutex::default(),
            assigning: Mutex::default(),
            hasher: RandomState::new(),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.range.contains(&ip) || self.range6.is_some_and(|r| r.contains(&ip))
    }

    fn touch(&self, client: &str, ip: IpAddr) {
        self.touched
            .lock()
            .expect("lock")
            .insert((client.to_string(), ip), now_unix());
    }

    fn remember(&self, client: &str, stored: &str, ip: IpAddr) {
        let name = stored.strip_suffix(V6_SUFFIX).unwrap_or(stored).to_string();
        self.by_addr
            .lock()
            .expect("lock")
            .insert((client.to_string(), ip), name);
        self.by_name
            .lock()
            .expect("lock")
            .insert((client.to_string(), stored.to_string()), ip);
    }

    /// The address of `name` for a client, assigning one if needed.
    pub async fn assign(&self, client: &str, name: &str, v6: bool) -> anyhow::Result<IpAddr> {
        let range = if v6 {
            self.range6
                .ok_or_else(|| anyhow::anyhow!("no IPv6 range"))?
        } else {
            self.range
        };
        let stored = if v6 {
            format!("{name}{V6_SUFFIX}")
        } else {
            name.to_string()
        };
        if let Some(ip) = self
            .by_name
            .lock()
            .expect("lock")
            .get(&(client.to_string(), stored.clone()))
            .copied()
        {
            self.touch(client, ip);
            return Ok(ip);
        }
        let lock = self
            .assigning
            .lock()
            .expect("lock")
            .entry(client.to_string())
            .or_default()
            .clone();
        let result = {
            let _turn = lock.lock().await;
            self.assign_slow(client, name, &stored, range, v6).await
        };
        let mut assigning = self.assigning.lock().expect("lock");
        // Only this call and the map hold it: no other query of the client is waiting.
        if Arc::strong_count(&lock) == 2 {
            assigning.remove(client);
        }
        result
    }

    /// [`Self::assign`] once the client's turn has come.
    async fn assign_slow(
        &self,
        client: &str,
        name: &str,
        stored: &str,
        range: IpNet,
        v6: bool,
    ) -> anyhow::Result<IpAddr> {
        let stored = stored.to_string();
        let now = now_unix();
        // The range may hold fewer addresses than the per-client limit (0: no limit).
        let usable = usable(&range);
        let limit = match self.max_per_client as u64 {
            0 => usable,
            n => n.min(usable),
        } as usize;
        // Assignments of a client are made one at a time (see `assign`), so what is read here
        // still holds when writing; the store's conditional writes only guard that.
        let existing = self.store.fake_ips(client).await?;
        if let Some(ip) = existing.iter().find(|f| f.name == stored).map(|f| f.addr) {
            self.remember(client, &stored, ip);
            return Ok(ip);
        }
        let family: Vec<&kanata_store::FakeIp> =
            existing.iter().filter(|f| f.addr.is_ipv6() == v6).collect();
        if family.len() < limit {
            match self
                .assign_free(client, &stored, &range, &family, limit, now)
                .await?
            {
                Assigned::Ip(ip) => return Ok(ip),
                Assigned::Full => anyhow::bail!("assignments changed meanwhile for {name}"),
                // Every address of the range is taken: reuse one as when full.
                Assigned::NoFreeAddress => {}
            }
        }
        // Full: the least recently used address is reused.
        match self.reclaim(client, &family, &stored, now).await? {
            Some(ip) => Ok(ip),
            None => anyhow::bail!("no free address for {name}"),
        }
    }

    /// Assigns a free address of the range.
    async fn assign_free(
        &self,
        client: &str,
        stored: &str,
        range: &IpNet,
        family: &[&kanata_store::FakeIp],
        limit: usize,
        now: i64,
    ) -> anyhow::Result<Assigned> {
        for attempt in 0..64u64 {
            let n = self.hasher.hash_one((client, stored, attempt));
            match self
                .try_assign(client, stored, nth_address(range, n), limit, now)
                .await?
            {
                Assigned::NoFreeAddress => continue,
                done => return Ok(done),
            }
        }
        // A small range that is nearly full: look for a free address in order.
        if usable(range) <= 65_536 {
            let used: std::collections::HashSet<IpAddr> = family.iter().map(|f| f.addr).collect();
            for n in 0..usable(range) {
                let candidate = nth_address(range, n);
                if used.contains(&candidate) {
                    continue;
                }
                match self
                    .try_assign(client, stored, candidate, limit, now)
                    .await?
                {
                    Assigned::NoFreeAddress => continue,
                    done => return Ok(done),
                }
            }
        }
        Ok(Assigned::NoFreeAddress)
    }

    /// Assigns `candidate` unless the client already uses it for another name.
    async fn try_assign(
        &self,
        client: &str,
        stored: &str,
        candidate: IpAddr,
        limit: usize,
        now: i64,
    ) -> anyhow::Result<Assigned> {
        match self
            .store
            .fake_ip_get_or_assign(client, stored, candidate, limit, now)
            .await
        {
            Ok(ip) => {
                self.remember(client, stored, ip);
                Ok(Assigned::Ip(ip))
            }
            Err(kanata_store::Error::Duplicate) => Ok(Assigned::NoFreeAddress),
            Err(kanata_store::Error::Full) => Ok(Assigned::Full),
            Err(e) => Err(e.into()),
        }
    }

    /// Moves the least recently used address of the client to `stored`. Uses not yet written to
    /// the store count, so an address in use is not taken.
    async fn reclaim(
        &self,
        client: &str,
        family: &[&kanata_store::FakeIp],
        stored: &str,
        now: i64,
    ) -> anyhow::Result<Option<IpAddr>> {
        let last_used = |f: &kanata_store::FakeIp| {
            let pending = self
                .touched
                .lock()
                .expect("lock")
                .get(&(client.to_string(), f.addr))
                .copied()
                .unwrap_or(0);
            f.last_used.max(pending)
        };
        let Some(oldest) = family.iter().min_by_key(|f| last_used(f)) else {
            return Ok(None);
        };
        if !self
            .store
            .fake_ip_reassign(client, oldest.addr, &oldest.name, stored, now)
            .await?
        {
            return Ok(None);
        }
        self.by_name
            .lock()
            .expect("lock")
            .remove(&(client.to_string(), oldest.name.clone()));
        self.remember(client, stored, oldest.addr);
        self.touch(client, oldest.addr);
        Ok(Some(oldest.addr))
    }

    /// The name a client's address was assigned to; `None` for an address never given out.
    pub async fn lookup(&self, client: &str, ip: IpAddr) -> kanata_store::Result<Option<String>> {
        let cached = self
            .by_addr
            .lock()
            .expect("lock")
            .get(&(client.to_string(), ip))
            .cloned();
        let name = match cached {
            Some(n) => n,
            None => {
                let Some(stored) = self.store.fake_ip_lookup(client, ip).await? else {
                    return Ok(None);
                };
                self.remember(client, &stored, ip);
                stored
                    .strip_suffix(V6_SUFFIX)
                    .unwrap_or(&stored)
                    .to_string()
            }
        };
        self.touch(client, ip);
        Ok(Some(name))
    }

    pub fn forget(&self, client: &str) {
        self.by_addr
            .lock()
            .expect("lock")
            .retain(|(c, _), _| c != client);
        self.by_name
            .lock()
            .expect("lock")
            .retain(|(c, _), _| c != client);
        self.touched
            .lock()
            .expect("lock")
            .retain(|(c, _), _| c != client);
    }

    /// Writes the last uses to the store, in batches.
    pub async fn flush_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            let batch: Vec<(String, IpAddr, i64)> = self
                .touched
                .lock()
                .expect("lock")
                .drain()
                .map(|((c, ip), t)| (c, ip, t))
                .collect();
            if !batch.is_empty()
                && let Err(e) = self.store.fake_ip_touch(&batch).await
            {
                tracing::warn!("cannot record fake-ip uses: {e}");
            }
        }
    }
}

/// Query rate limits per client.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl RateLimiter {
    fn allow(&self, client: &str, rate: f64) -> bool {
        let now = Instant::now();
        let burst = rate * 2.0;
        let mut buckets = self.buckets.lock().expect("lock");
        // Keys are client names; removed clients leave theirs behind. A bucket that has refilled
        // is the same as none, so those are dropped once there are many.
        if buckets.len() > 10_000 {
            buckets.retain(|_, (tokens, at)| {
                *tokens + now.duration_since(*at).as_secs_f64() * rate < burst
            });
        }
        let (tokens, at) = buckets.entry(client.to_string()).or_insert((burst, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * rate).min(burst);
        *at = now;
        if *tokens < 1.0 {
            return false;
        }
        *tokens -= 1.0;
        true
    }
}

/// Whether the client's rules can reach `name` (for `resolve`).
fn reachable(effective: &Effective, name: &str) -> bool {
    effective
        .rules
        .iter()
        .any(|r| r.action != Action::Deny && kanata_policy::host::host_matches(name, &r.hosts))
}

/// Answers one query. `None` means no answer at all.
pub async fn answer(
    app: &App,
    limiter: &RateLimiter,
    source: IpAddr,
    query: &[u8],
) -> Option<Vec<u8>> {
    let request = Message::from_vec(query).ok()?;
    if request.metadata.message_type != MessageType::Query {
        return None;
    }
    let source = source.to_canonical();
    if !app.config_ok() {
        app.metrics.dns(DnsDecision::StoreUnavailable);
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.queries = request.queries.clone();
        response.metadata.response_code = ResponseCode::ServFail;
        return response.to_vec().ok();
    }
    let snapshot = app.snapshot();
    let matched = snapshot.client_for(source, now_unix());
    let (client, effective) = match (matched.name(), matched.effective()) {
        (Some(c), Some(e)) => (c.to_string(), e.clone()),
        _ => {
            app.metrics.dns(DnsDecision::Refused);
            // Logged within the rate of one client's queries, shared by every unknown source:
            // anything that reaches the listener (with any source address, over UDP) could
            // otherwise grow the log at packet rate.
            if !limiter.allow("?", app.settings.dns.rate_per_client) {
                return None;
            }
            app.logger.log(Event::Dns(Box::new(DnsRecord {
                client: matched.name().map(str::to_string),
                source: source.to_string(),
                name: request
                    .queries
                    .first()
                    .map(|q| q.name().to_ascii())
                    .unwrap_or_default(),
                qtype: request
                    .queries
                    .first()
                    .map(|q| q.query_type().to_string())
                    .unwrap_or_default(),
                decision: DnsDecision::Refused,
                answer: None,
            })));
            return None;
        }
    };
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.queries = request.queries.clone();
    if !limiter.allow(&client, app.settings.dns.rate_per_client) {
        app.metrics.dns(DnsDecision::RateLimited);
        response.metadata.response_code = ResponseCode::Refused;
        return response.to_vec().ok();
    }
    // Exactly one question: only that name is checked, and in resolve mode the query is
    // forwarded as it came, so another question would reach upstream unchecked.
    let [question] = request.queries.as_slice() else {
        response.metadata.response_code = ResponseCode::FormErr;
        return response.to_vec().ok();
    };
    let name = question
        .name()
        .to_ascii()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let qtype = question.query_type();
    let ttl = app.settings.dns.ttl;
    let mut record = DnsRecord {
        client: Some(client.clone()),
        source: source.to_string(),
        name: name.clone(),
        qtype: qtype.to_string(),
        decision: DnsDecision::Empty,
        answer: None,
    };
    let mut add = |ip: IpAddr, record: &mut DnsRecord| {
        let rdata = match ip {
            IpAddr::V4(v4) => RData::A(A(v4)),
            IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
        };
        response
            .answers
            .push(Record::from_rdata(question.name().clone(), ttl, rdata));
        record.decision = DnsDecision::Answered;
        record.answer = Some(ip.to_string());
    };
    match app.settings.dns.mode {
        DnsMode::FakeIp => {
            let fake = app.fake_ip.as_ref()?;
            let v6 = match qtype {
                RecordType::A => Some(false),
                RecordType::AAAA if fake.range6.is_some() => Some(true),
                _ => None,
            };
            if let Some(v6) = v6 {
                match fake.assign(&client, &name, v6).await {
                    Ok(ip) => add(ip, &mut record),
                    Err(e) => {
                        tracing::warn!(%client, %name, "cannot assign a fake address: {e:#}");
                        response.metadata.response_code = ResponseCode::ServFail;
                    }
                }
            }
        }
        DnsMode::Resolve => {
            let internal = app.settings.is_internal_host(&name)
                || app.settings.forward.iter().any(|f| f.host == name);
            if !internal
                && reachable(&effective, &name)
                && matches!(qtype, RecordType::A | RecordType::AAAA | RecordType::CNAME)
                && let Some(upstream) = app.settings.dns.upstream
            {
                app.metrics.dns(DnsDecision::Forwarded);
                record.decision = DnsDecision::Forwarded;
                app.logger.log(Event::Dns(Box::new(record)));
                return match forward(upstream, query).await {
                    Ok(answer) => Some(answer),
                    Err(error) => {
                        tracing::warn!(%upstream, "DNS forwarding failed: {error}");
                        None
                    }
                };
            }
            if let Some(proxy) = app.settings.dns.answer
                && matches!(
                    (qtype, proxy),
                    (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
                )
            {
                add(proxy, &mut record);
            }
        }
        DnsMode::Off => return None,
    }
    app.metrics.dns(record.decision);
    app.logger.log(Event::Dns(Box::new(record)));
    response.to_vec().ok()
}

/// Asks the upstream resolver and returns its answer as is. The socket is connected, so that
/// only the resolver's datagrams are read.
async fn forward(upstream: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let bind = if upstream.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(upstream).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer in 3s"))??;
    buf.truncate(n);
    Ok(buf)
}

/// Serves DNS over UDP. `limiter` is shared by every DNS listener, so that a client's rate holds
/// across them.
pub async fn serve_udp(app: Arc<App>, socket: UdpSocket, limiter: Arc<RateLimiter>) {
    let socket = Arc::new(socket);
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("DNS receive failed: {e}");
                continue;
            }
        };
        let query = buf[..n].to_vec();
        let (app, socket, limiter) = (app.clone(), socket.clone(), limiter.clone());
        tokio::spawn(async move {
            if let Some(mut reply) = answer(&app, &limiter, peer.ip(), &query).await {
                // Keep UDP answers within the classic size; set TC when larger.
                if reply.len() > 512
                    && let Ok(mut m) = Message::from_vec(&reply)
                {
                    m.answers.clear();
                    m.metadata.truncation = true;
                    reply = m.to_vec().unwrap_or(reply);
                }
                let _ = socket.send_to(&reply, peer).await;
            }
        });
    }
}

/// Serves DNS over TCP, with the same `limiter` as UDP.
pub async fn serve_tcp(app: Arc<App>, listener: TcpListener, limiter: Arc<RateLimiter>) {
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // Out of file descriptors, for one: wait rather than spin.
                tracing::warn!("DNS accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let (app, limiter) = (app.clone(), limiter.clone());
        tokio::spawn(async move {
            loop {
                // Idle or slow connections are closed.
                let limit = Duration::from_secs(10);
                let Ok(Ok(len)) = tokio::time::timeout(limit, stream.read_u16()).await else {
                    return;
                };
                let mut query = vec![0u8; len as usize];
                if !matches!(
                    tokio::time::timeout(limit, stream.read_exact(&mut query)).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                let Some(reply) = answer(&app, &limiter, peer.ip(), &query).await else {
                    return;
                };
                // A client that does not read its answers is closed too.
                let write = async {
                    stream.write_u16(reply.len() as u16).await?;
                    stream.write_all(&reply).await
                };
                if !matches!(tokio::time::timeout(limit, write).await, Ok(Ok(()))) {
                    return;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the resolver's answer is taken, not a datagram from anyone else.
    #[tokio::test]
    async fn forwards_to_the_resolver_only() {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = resolver.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = resolver.recv_from(&mut buf).await.unwrap();
            // Someone else answers first.
            let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            other.send_to(b"spoofed", from).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            resolver.send_to(&buf[..n], from).await.unwrap();
        });
        assert_eq!(forward(addr, b"query").await.unwrap(), b"query");
        task.await.unwrap();
    }

    #[test]
    fn picks_addresses_inside_the_range() {
        let range: IpNet = "198.18.0.0/15".parse().unwrap();
        for n in [0, 1, 131_070, 131_071, u64::MAX] {
            let ip = nth_address(&range, n);
            assert!(range.contains(&ip), "{ip}");
            assert_ne!(ip, IpAddr::from([198, 18, 0, 0]));
            assert_ne!(ip, IpAddr::from([198, 19, 255, 255]));
        }
        let v6: IpNet = "fd00:198::/64".parse().unwrap();
        assert!(v6.contains(&nth_address(&v6, 12345)));
    }

    /// A range smaller than the limit is reused once full, least recently used first, counting
    /// uses not yet written to the store.
    #[tokio::test]
    async fn reuses_small_ranges() {
        let store: Arc<dyn Store> = Arc::new(kanata_store::SqliteStore::memory().unwrap());
        // Two usable addresses, limit 4096.
        let fake = FakeIp::new("198.18.0.0/30".parse().unwrap(), None, 4096, store);
        let a = fake.assign("c1", "a.com", false).await.unwrap();
        let b = fake.assign("c1", "b.com", false).await.unwrap();
        assert_ne!(a, b);
        // a.com was just used (only in memory): b.com's address is the one reused.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(
            fake.lookup("c1", a).await.unwrap().as_deref(),
            Some("a.com")
        );
        let c = fake.assign("c1", "c.com", false).await.unwrap();
        assert_eq!(c, b);
        assert_eq!(
            fake.lookup("c1", a).await.unwrap().as_deref(),
            Some("a.com")
        );
    }

    #[tokio::test]
    async fn assigns_per_client_and_reclaims() {
        let store: Arc<dyn Store> = Arc::new(kanata_store::SqliteStore::memory().unwrap());
        let fake = FakeIp::new("198.18.0.0/30".parse().unwrap(), None, 2, store);
        let a = fake.assign("c1", "a.com", false).await.unwrap();
        assert_eq!(fake.assign("c1", "a.com", false).await.unwrap(), a);
        let b = fake.assign("c1", "b.com", false).await.unwrap();
        assert_ne!(a, b);
        assert_eq!(
            fake.lookup("c1", a).await.unwrap().as_deref(),
            Some("a.com")
        );
        // Another client has its own assignments over the whole range.
        let other = fake.assign("c2", "z.com", false).await.unwrap();
        assert!(fake.range.contains(&other));
        assert_ne!(
            fake.lookup("c2", a).await.unwrap().as_deref(),
            Some("a.com")
        );
        // Over the limit, the least recently used address is reused.
        let c = fake.assign("c1", "c.com", false).await.unwrap();
        assert!(c == a || c == b);
        assert_eq!(
            fake.lookup("c1", c).await.unwrap().as_deref(),
            Some("c.com")
        );
    }

    /// Concurrent queries do not take the client over the limit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn limit_holds_under_concurrency() {
        let store: Arc<dyn Store> = Arc::new(kanata_store::SqliteStore::memory().unwrap());
        let fake = Arc::new(FakeIp::new(
            "198.18.0.0/16".parse().unwrap(),
            None,
            8,
            store.clone(),
        ));
        let tasks: Vec<_> = (0..150)
            .map(|i| {
                let fake = fake.clone();
                tokio::spawn(async move { fake.assign("c1", &format!("n{i}.com"), false).await })
            })
            .collect();
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        let held = store.fake_ips("c1").await.unwrap().len();
        assert!(held <= 8, "{held}");
        // 0 is no limit.
        let fake = FakeIp::new("198.18.0.0/16".parse().unwrap(), None, 0, store);
        let a = fake.assign("c2", "a.com", false).await.unwrap();
        let b = fake.assign("c2", "b.com", false).await.unwrap();
        assert_ne!(a, b);
    }
}

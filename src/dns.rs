use crate::{
    config::Route,
    network::{Link, bind},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use socket2::SockRef;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::OnceCell,
    time::{Instant, timeout},
};

struct Answer {
    result: Result<Vec<IpAddr>, String>,
    expires: Instant,
}
type Entry = Arc<OnceCell<Answer>>;
#[derive(Default)]
struct Cache {
    entries: HashMap<String, Entry>,
    last_prune: Option<Instant>,
}
impl Cache {
    fn entry(&mut self, host: &str) -> Entry {
        let now = Instant::now();
        let valid = |e: &Entry| {
            e.get()
                .map_or(Arc::strong_count(e) > 1, |a| a.expires > now)
        };
        if self
            .last_prune
            .is_none_or(|p| now - p >= Duration::from_secs(60))
        {
            self.entries.retain(|_, v| valid(v));
            self.last_prune = Some(now);
        }
        let entry = self.entries.entry(host.to_owned()).or_default();
        if !valid(entry) {
            *entry = Entry::default()
        }
        entry.clone()
    }
}
/// A resolver belongs to one snapshot of an interface and its DNS servers.
#[derive(Default)]
pub struct Resolver {
    cache: Mutex<Cache>,
}
impl Resolver {
    pub async fn resolve(&self, host: &str, route: Route, link: &Link) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if link.dns.is_empty() {
            // macOS owns the cache and observes changes to scoped VPN resolvers.
            return system_lookup(host).await;
        }
        let entry = self.cache.lock().unwrap().entry(&host.to_ascii_lowercase());
        let answer = entry
            .get_or_init(|| async {
                match lookup(host, route, link).await {
                    Ok((ips, ttl)) => Answer {
                        result: Ok(ips),
                        expires: Instant::now() + Duration::from_secs(ttl as u64),
                    },
                    Err(e) => Answer {
                        result: Err(format!("{e:#}")),
                        expires: Instant::now(),
                    },
                }
            })
            .await;
        answer.result.clone().map_err(|e| anyhow!(e))
    }
}
async fn lookup(host: &str, route: Route, link: &Link) -> Result<(Vec<IpAddr>, u32)> {
    let mut last = None;
    for server in &link.dns {
        match timeout(Duration::from_secs(1), udp_query(host, server, link)).await {
            Ok(Ok(answer)) => return Ok(answer),
            Ok(Err(e)) => last = Some(e.context(format!("DNS server {server}"))),
            Err(_) => {
                last = Some(anyhow!(
                    "DNS server {server}: no completed UDP lookup within 1s"
                ))
            }
        }
    }
    if let Some(e) = last {
        log::warn!(
            "dns {host} via {route}({}) failed ({e:#}); falling back to system resolver",
            link.name
        )
    }
    Ok((system_lookup(host).await?, 60))
}
async fn system_lookup(host: &str) -> Result<Vec<IpAddr>> {
    let infos = timeout(Duration::from_secs(10), lookup_host((host, 0)))
        .await
        .context("system DNS timed out")??;
    let mut ips = vec![];
    for addr in infos.filter(|a| a.is_ipv4()) {
        if !ips.contains(&addr.ip()) {
            ips.push(addr.ip())
        }
    }
    ensure!(!ips.is_empty(), "no IPv4 addresses for {host}");
    Ok(ips)
}
async fn udp_query(host: &str, server: &str, link: &Link) -> Result<(Vec<IpAddr>, u32)> {
    let addr = server.parse::<SocketAddrV4>().or_else(|_| {
        server
            .parse::<Ipv4Addr>()
            .map(|ip| SocketAddrV4::new(ip, 53))
    })?;
    let mut name = Name::from_utf8(host)?;
    name.set_fqdn(true); // DNS wire names always end at the root.
    let mut query = Message::new();
    query
        .set_id(rand::random())
        .set_recursion_desired(true)
        .add_query(Query::query(name, RecordType::A));
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .context("bind UDP socket")?;
    bind(SockRef::from(&socket), link.index, false).context("bind DNS interface")?;
    socket.connect(addr).await.context("connect UDP socket")?;
    socket
        .send(&query.to_vec()?)
        .await
        .context("send DNS query")?;
    let mut buf = [0; 4096];
    let n = socket.recv(&mut buf).await.context("receive DNS reply")?;
    let reply = Message::from_vec(&buf[..n])?;
    ensure!(
        reply.id() == query.id()
            && reply.message_type() == MessageType::Response
            && reply.queries() == query.queries(),
        "unexpected DNS response"
    );
    ensure!(
        reply.response_code() == ResponseCode::NoError && !reply.truncated(),
        "DNS status {}, truncated={}",
        reply.response_code(),
        reply.truncated()
    );
    let mut ips = Vec::new();
    let mut ttl = 600;
    for record in reply.answers() {
        if let RData::A(ip) = record.data() {
            ips.push(IpAddr::V4(ip.0));
            ttl = ttl.min(record.ttl())
        }
    }
    if ips.is_empty() {
        bail!("no A records")
    }
    Ok((ips, ttl.clamp(30, 600)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn coalesces_inflight_queries_and_expires_answers() {
        let mut cache = Cache::default();
        let a = cache.entry("host");
        assert!(Arc::ptr_eq(&a, &cache.entry("host")));
        a.set(Answer {
            result: Ok(vec![]),
            expires: Instant::now() + Duration::from_secs(30),
        })
        .unwrap_or_else(|_| panic!());
        assert!(Arc::ptr_eq(&a, &cache.entry("host")));
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(!Arc::ptr_eq(&a, &cache.entry("host")));
        drop(cache.entry("unused"));
        tokio::time::advance(Duration::from_secs(60)).await;
        drop(cache.entry("new"));
        assert_eq!(cache.entries.len(), 1);
    }
}

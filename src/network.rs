use crate::{
    config::{Config, Route, public_dns},
    dns::Resolver,
};
use anyhow::{Context, Result, anyhow, bail};
use socket2::SockRef;
use std::{
    collections::BTreeMap,
    ffi::CString,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpSocket, TcpStream},
    process::Command,
    time::timeout,
};

#[derive(Default, Debug)]
struct Interface {
    up: bool,
    running: bool,
    ips: Vec<Ipv4Addr>,
}
fn interfaces(text: &str) -> BTreeMap<String, Interface> {
    let mut interfaces = BTreeMap::new();
    let mut current = None;
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            current = None;
            if let Some((name, flags)) = line.split_once(": flags=") {
                let flags = flags
                    .split_once('<')
                    .and_then(|(_, v)| v.split_once('>'))
                    .map_or("", |v| v.0);
                current = Some(interfaces.entry(name.to_owned()).or_insert(Interface {
                    up: flags.split(',').any(|f| f == "UP"),
                    running: flags.split(',').any(|f| f == "RUNNING"),
                    ips: vec![],
                }));
            }
        } else if let Some(info) = current.as_mut() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("inet")
                && let Some(ip) = parts.next().and_then(|s| s.parse::<Ipv4Addr>().ok())
                && !ip.is_link_local()
            {
                info.ips.push(ip)
            }
        }
    }
    interfaces
}
fn select<'a>(
    all: &'a BTreeMap<String, Interface>,
    preference: &str,
    default: &str,
    route: Route,
) -> Option<(&'a String, &'a Interface)> {
    let manual = !preference.is_empty() && preference != "auto";
    let prefixes: &[&str] = match route {
        Route::Vpn => &["utun", "gpd", "ipsec", "ppp"],
        Route::Direct => &["en"],
    };
    all.iter()
        .filter(|(name, info)| {
            info.up
                && !info.ips.is_empty()
                && if manual {
                    name.as_str() == preference
                } else {
                    info.running
                        && prefixes.iter().any(|p| {
                            name.strip_prefix(p).is_some_and(|n| {
                                !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())
                            })
                        })
                }
        })
        .min_by_key(|(name, _)| name.as_str() != default)
}

#[derive(Default)]
struct DnsBlock {
    index: Option<u32>,
    domain: bool,
    servers: Vec<String>,
}
fn dns_blocks(text: &str) -> Vec<DnsBlock> {
    let mut blocks = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with("resolver #") {
            blocks.push(DnsBlock::default());
            continue;
        }
        let (Some(b), Some((key, value))) = (blocks.last_mut(), line.split_once(':')) else {
            continue;
        };
        match key.trim() {
            "if_index" => b.index = value.split_whitespace().next().and_then(|s| s.parse().ok()),
            "domain" => b.domain = true,
            k if k.starts_with("nameserver[") && value.trim().parse::<Ipv4Addr>().is_ok() => {
                b.servers.push(value.trim().into())
            }
            _ => {}
        }
    }
    blocks
}
fn dns_for(blocks: &[DnsBlock], idx: NonZeroU32, route: Route, c: &Config) -> Vec<String> {
    if c.system_dns {
        return vec![];
    }
    let configured = match route {
        Route::Vpn => &c.vpn_dns,
        Route::Direct => &c.direct_dns,
    };
    if (route == Route::Direct && configured != &["auto"])
        || (route == Route::Vpn && !configured.is_empty())
    {
        return configured.clone();
    }
    let available = || blocks.iter().filter(|b| !b.servers.is_empty());
    available()
        .find(|b| b.index == Some(idx.get()))
        .or_else(|| {
            if route == Route::Vpn {
                available().find(|b| !b.domain)
            } else {
                None
            }
        })
        .map(|b| b.servers.clone())
        .unwrap_or_else(|| {
            if route == Route::Direct {
                public_dns()
            } else {
                vec![]
            }
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    pub index: NonZeroU32,
    addresses: Vec<Ipv4Addr>,
    pub dns: Vec<String>,
}
pub struct Path {
    pub link: Link,
    pub resolver: Resolver,
}
#[derive(Clone, Default)]
pub struct Network {
    pub direct: Option<Arc<Path>>,
    pub vpn: Option<Arc<Path>>,
    pub updated: Option<String>,
}
impl Network {
    pub fn native_routing(&self, cfg: &Config) -> bool {
        cfg.native_when_vpn_down && self.updated.is_some() && self.vpn.is_none()
    }
    pub fn path(&self, r: Route) -> Option<Arc<Path>> {
        match r {
            Route::Direct => self.direct.clone(),
            Route::Vpn => self.vpn.clone(),
        }
    }
    pub async fn refresh(&self, c: &Config) -> Result<Self> {
        let (ifconfig, route, dns) = tokio::join!(
            run("/sbin/ifconfig", &[]),
            run("/sbin/route", &["-n", "get", "default"]),
            async {
                if c.system_dns {
                    Ok(String::new())
                } else {
                    run("/usr/sbin/scutil", &["--dns"]).await
                }
            }
        );
        let all = interfaces(&ifconfig?);
        if all.is_empty() {
            bail!("empty ifconfig result")
        }
        let route = route.unwrap_or_default();
        let default = route
            .lines()
            .find_map(|s| s.trim().strip_prefix("interface:"))
            .unwrap_or("")
            .trim();
        let blocks = dns_blocks(&dns.unwrap_or_default());
        let path = |r, pref| -> Result<Option<Arc<Path>>> {
            let Some((name, info)) = select(&all, pref, default, r) else {
                return Ok(None);
            };
            let cname = CString::new(name.as_str())?;
            // cname is NUL terminated and lives for the duration of this call.
            let idx = NonZeroU32::new(unsafe { libc::if_nametoindex(cname.as_ptr()) })
                .with_context(|| format!("interface {name} disappeared during refresh"))?;
            let link = Link {
                name: name.clone(),
                index: idx,
                addresses: info.ips.clone(),
                dns: dns_for(&blocks, idx, r, c),
            };
            if let Some(old) = self.path(r)
                && old.link == link
            {
                return Ok(Some(old));
            }
            Ok(Some(Arc::new(Path {
                link,
                resolver: Resolver::default(),
            })))
        };
        let new = Self {
            direct: path(Route::Direct, &c.direct_iface)?,
            vpn: path(Route::Vpn, &c.vpn_iface)?,
            updated: Some(chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()),
        };
        for r in [Route::Vpn, Route::Direct] {
            if self.path(r).as_ref().map(|p| &p.link) != new.path(r).as_ref().map(|p| &p.link) {
                log::info!(
                    "{r} interface changed: {:?}",
                    new.path(r).map(|p| p.link.clone())
                );
            }
        }
        Ok(new)
    }
}
async fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = timeout(
        Duration::from_secs(5),
        Command::new(program).args(args).kill_on_drop(true).output(),
    )
    .await??;
    if !out.status.success() {
        bail!("{program} exited with {}", out.status)
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn bind(sock: SockRef<'_>, idx: NonZeroU32, v6: bool) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        if v6 {
            sock.bind_device_by_index_v6(Some(idx))
        } else {
            sock.bind_device_by_index_v4(Some(idx))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (sock, idx, v6);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "interface pinning requires macOS",
        ))
    }
}
impl Path {
    pub async fn dial(
        &self,
        host: &str,
        port: u16,
        route: Route,
        limit: Duration,
    ) -> Result<TcpStream> {
        let ips = self.resolver.resolve(host, route, &self.link).await?;
        let mut last = anyhow!("no addresses");
        for ip in ips {
            let result = async {
                let socket = match ip {
                    IpAddr::V4(_) => TcpSocket::new_v4()?,
                    IpAddr::V6(_) => TcpSocket::new_v6()?,
                };
                bind(SockRef::from(&socket), self.link.index, ip.is_ipv6())?;
                Ok::<_, anyhow::Error>(
                    timeout(limit, socket.connect(SocketAddr::new(ip, port))).await??,
                )
            }
            .await;
            match result {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last).with_context(|| format!("dial {host}:{port} via {route}({})", self.link.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_mode_requires_a_confirmed_absence_and_stops_when_vpn_returns() {
        let enabled = Config::parse(&[("VPN_DOWN_MODE".into(), "native".into())].into()).unwrap();
        let mut net = Network::default();
        assert!(!net.native_routing(&enabled));
        net.updated = Some("successful probe".into());
        assert!(net.native_routing(&enabled));
        assert!(!net.native_routing(&Config::parse(&Default::default()).unwrap()));
        net.vpn = Some(Arc::new(Path {
            link: Link {
                name: "utun4".into(),
                index: 1.try_into().unwrap(),
                addresses: vec![],
                dns: vec![],
            },
            resolver: Resolver::default(),
        }));
        assert!(!net.native_routing(&enabled));
        net.vpn = None;
        assert!(net.native_routing(&enabled));
    }
    #[test]
    fn scoped_dns_and_interface_selection() {
        let s = "en0: flags=1<UP,RUNNING>\n inet 192.0.2.1\nen1: flags=1<UP,RUNNING>\n inet 192.0.2.2\nutun1: flags=1<UP,RUNNING>\n inet 10.0.0.1";
        let a = interfaces(s);
        assert_eq!(select(&a, "auto", "en1", Route::Direct).unwrap().0, "en1");
        assert_eq!(select(&a, "auto", "utun1", Route::Direct).unwrap().0, "en0");
        let blocks = dns_blocks(
            "resolver #1\n nameserver[0] : 10.0.0.1\nresolver #2\n if_index : 5 (en0)\n nameserver[0] : 192.0.2.1",
        );
        let c = Config::parse(&[("DIRECT_DNS".into(), "auto".into())].into()).unwrap();
        assert_eq!(
            dns_for(&blocks, 5.try_into().unwrap(), Route::Direct, &c),
            ["192.0.2.1"]
        );
        assert_eq!(
            dns_for(&blocks, 6.try_into().unwrap(), Route::Direct, &c),
            public_dns()
        );
        assert_eq!(
            dns_for(&blocks, 6.try_into().unwrap(), Route::Vpn, &c),
            ["10.0.0.1"]
        );
    }
}

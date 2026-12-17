mod config;
mod diagnose;
mod dns;
mod logging;
mod network;
mod protocol;
mod relay;

use anyhow::{Context, Result, bail};
use config::{Config, Route};
use network::{Network, Path};
use std::{
    env,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex,
    time::{Instant, sleep, timeout},
};

enum DialRoute {
    Native,
    Bound(Route, Arc<Path>),
}
impl DialRoute {
    fn label(&self) -> String {
        match self {
            Self::Native => "native".into(),
            Self::Bound(route, path) => format!("{route}({})", path.link.name),
        }
    }
    fn same_path(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Native, Self::Native) => true,
            (Self::Bound(_, a), Self::Bound(_, b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        match self {
            Self::Bound(route, path) => {
                let ips = path.resolver.resolve(host, *route, &path.link).await?;
                Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect())
            }
            Self::Native => {
                let addrs = timeout(
                    Duration::from_secs(10),
                    tokio::net::lookup_host((host, port)),
                )
                .await
                .context("system DNS timed out")??;
                Ok(addrs.collect())
            }
        }
    }
    async fn connect_addr(&self, addr: SocketAddr, limit: Duration) -> Result<TcpStream> {
        match self {
            Self::Bound(_, path) => path.connect(addr, limit).await,
            Self::Native => Ok(timeout(limit, TcpStream::connect(addr)).await??),
        }
    }
    async fn dial(&self, host: &str, port: u16, limit: Duration) -> Result<(TcpStream, String)> {
        let start = Instant::now();
        let label = self.label();
        let addrs = self
            .resolve(host, port)
            .await
            .with_context(|| format!("DNS via {label} after {}ms", start.elapsed().as_millis()))?;
        let dns_ms = start.elapsed().as_millis();
        let tcp_start = Instant::now();
        let mut last = anyhow::anyhow!("DNS via {label} returned no addresses");
        for (index, addr) in addrs.into_iter().enumerate() {
            let result = self.connect_addr(addr, limit).await;
            let tcp_ms = tcp_start.elapsed().as_millis();
            let timing = format!("dns_ms={dns_ms} tcp_ms={tcp_ms} attempts={}", index + 1);
            match result {
                Ok(stream) => return Ok((stream, timing)),
                Err(e) => last = e.context(format!("TCP via {label} to {addr} {timing}")),
            }
        }
        Err(last)
    }
}
struct Proxy {
    cfg: Config,
    network: RwLock<Network>,
    last_probe: Mutex<Option<Instant>>,
    active: AtomicUsize,
}
impl Proxy {
    fn new(cfg: Config) -> Self {
        Self {
            cfg,
            network: Default::default(),
            last_probe: Default::default(),
            active: Default::default(),
        }
    }
    async fn refresh(&self) {
        let mut last = self.last_probe.lock().await;
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(1).min(self.cfg.refresh)) {
            return;
        }
        let old = self.network.read().unwrap().clone();
        match old.refresh(&self.cfg).await {
            Ok(new) => *self.network.write().unwrap() = new,
            Err(e) => log::warn!("interface refresh failed: {e:#}"),
        }
        *last = Some(Instant::now());
    }
    fn route(&self, host: &str) -> Result<DialRoute> {
        let net = self.network.read().unwrap();
        if net.native_routing(&self.cfg) {
            return Ok(DialRoute::Native);
        }
        let route = self.cfg.decide(host);
        let path = net
            .path(route)
            .with_context(|| format!("no {route} interface available"))?;
        Ok(DialRoute::Bound(route, path))
    }
    async fn connect(&self, host: &str, port: u16, via: &str) -> Result<(TcpStream, String)> {
        let mut route = match self.route(host) {
            Ok(route) => route,
            Err(_) => {
                self.refresh().await;
                self.route(host)?
            }
        };
        let (stream, timing) = match route.dial(host, port, self.cfg.connect_timeout).await {
            Ok(s) => s,
            Err(e) => {
                self.refresh().await;
                let next = self.route(host)?;
                if next.same_path(&route) {
                    return Err(e);
                }
                log::warn!(
                    "{via} {host}:{port} retry via {} after route change, first failure {e:#}",
                    next.label()
                );
                route = next;
                route.dial(host, port, self.cfg.connect_timeout).await?
            }
        };
        let label = route.label();
        log::info!(
            "{via} {host}:{port} -> {label} {} {timing}",
            stream.peer_addr()?
        );
        Ok((stream, label))
    }
    async fn relay(
        &self,
        client: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        upstream: TcpStream,
        host: &str,
        port: u16,
        route: &str,
    ) {
        self.active.fetch_add(1, Ordering::Relaxed);
        let s = relay::relay(client, upstream, self.cfg.idle).await;
        self.active.fetch_sub(1, Ordering::Relaxed);
        log::info!(
            "closed {host}:{port} via {route}: {}, up={} down={} elapsed={:.2}s",
            s.reason,
            s.sent,
            s.received,
            s.elapsed.as_secs_f64()
        );
    }
    async fn listen(self: Arc<Self>, listener: TcpListener, socks: bool) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let proxy = self.clone();
                    tokio::spawn(async move {
                        let r = if socks {
                            protocol::socks(&proxy, stream).await
                        } else {
                            protocol::http(&proxy, stream).await
                        };
                        if let Err(e) = r {
                            log::debug!("client handler: {e:#}")
                        }
                    });
                }
                Err(e) => {
                    log::warn!("accept failed: {e}");
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
    async fn serve(self: Arc<Self>) -> Result<()> {
        let http = TcpListener::bind(&self.cfg.http)
            .await
            .context("HTTP listener")?;
        let socks = TcpListener::bind(&self.cfg.socks)
            .await
            .context("SOCKS5 listener")?;
        self.refresh().await;
        log::info!(
            "HTTP on {}, SOCKS5 on {}, default route {}",
            http.local_addr()?,
            socks.local_addr()?,
            self.cfg.default
        );
        tokio::join!(
            self.clone().listen(http, false),
            self.clone().listen(socks, true),
            async {
                loop {
                    sleep(self.cfg.refresh).await;
                    self.refresh().await;
                }
            }
        );
        Ok(())
    }
}

fn raise_fd_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // Both calls receive a pointer to the initialized rlimit for this process.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            let target = 10240.min(limit.rlim_max);
            if target > limit.rlim_cur {
                limit.rlim_cur = target;
                if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                    log::warn!("file descriptor limit: {}", std::io::Error::last_os_error())
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let path = match args.as_slice() {
        [] => PathBuf::from(".env"),
        [flag, path] if flag == "-e" || flag == "--env" => PathBuf::from(path),
        [flag, path, rest @ ..] if flag == "--diagnose" && rest.len() <= 1 => {
            let host = rest
                .first()
                .map(|s| s.to_str().context("invalid hostname"))
                .transpose()?;
            diagnose::run(path.as_ref(), host);
            return Ok(());
        }
        _ => bail!("usage: splitproxy [--env FILE] or splitproxy --diagnose LOG [HOST]"),
    };
    if !cfg!(target_os = "macos") {
        bail!("splitproxy requires macOS for per-interface routing")
    }
    let cfg = Config::load(&path)?;
    logging::init(&cfg.log_file, cfg.log_level)?;
    raise_fd_limit();
    Arc::new(Proxy::new(cfg)).serve().await
}

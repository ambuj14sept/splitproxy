mod config;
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
    time::{Instant, sleep},
};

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
    fn path(&self, route: Route) -> Option<Arc<Path>> {
        self.network.read().unwrap().path(route)
    }
    async fn connect(&self, host: &str, port: u16, via: &str) -> Result<TcpStream> {
        let r = self.cfg.decide(host);
        if self.path(r).is_none() {
            self.refresh().await
        }
        let path = self
            .path(r)
            .with_context(|| format!("no {r} interface available"))?;
        let (s, path) = match path.dial(host, port, r, self.cfg.connect_timeout).await {
            Ok(s) => (s, path),
            Err(e) => {
                self.refresh().await;
                let Some(next) = self.path(r).filter(|p| !Arc::ptr_eq(p, &path)) else {
                    return Err(e);
                };
                (
                    next.dial(host, port, r, self.cfg.connect_timeout).await?,
                    next,
                )
            }
        };
        log::info!(
            "{via} {host}:{port} -> {r}({}) {}",
            path.link.name,
            s.peer_addr()?
        );
        Ok(s)
    }
    async fn relay(
        &self,
        client: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        upstream: TcpStream,
        host: &str,
        port: u16,
    ) {
        self.active.fetch_add(1, Ordering::Relaxed);
        let s = relay::relay(client, upstream, self.cfg.idle).await;
        self.active.fetch_sub(1, Ordering::Relaxed);
        log::info!(
            "closed {host}:{port} via {}: {}, up={} down={} elapsed={:.2}s",
            self.cfg.decide(host),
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
        _ => bail!("usage: splitproxy [--env FILE]"),
    };
    if !cfg!(target_os = "macos") {
        bail!("splitproxy requires macOS for per-interface routing")
    }
    let cfg = Config::load(&path)?;
    logging::init(&cfg.log_file, cfg.log_level)?;
    raise_fd_limit();
    Arc::new(Proxy::new(cfg)).serve().await
}

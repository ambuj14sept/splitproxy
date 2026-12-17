use crate::Proxy;
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::atomic::Ordering,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

const HANDSHAKE: Duration = Duration::from_secs(30);
const MAX_HEAD: u64 = 65536;

async fn http_reply(
    w: &mut (impl AsyncWrite + Unpin),
    status: &str,
    kind: &str,
    body: &[u8],
) -> Result<()> {
    w.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await?;
    w.write_all(body).await?;
    Ok(())
}

fn status(proxy: &Proxy) -> Result<Vec<u8>> {
    let net = proxy.network.read().unwrap();
    let c = &proxy.cfg;
    let names =
        |rules: &[crate::config::Rule]| rules.iter().map(|r| r.text.clone()).collect::<Vec<_>>();
    let native = net.native_routing(c);
    let vpn_dns = net
        .vpn
        .as_ref()
        .map(|p| &p.link.dns)
        .filter(|d| !d.is_empty())
        .map_or(json!("system resolver"), |d| json!(d));
    Ok(serde_json::to_vec_pretty(&json!({
        "vpn_iface":net.vpn.as_ref().map(|p|&p.link.name),"direct_iface":net.direct.as_ref().map(|p|&p.link.name),
        "routing_mode":if net.updated.is_none() {"unknown"} else if native {"native"} else {"split"},
        "vpn_down_mode":if c.native_when_vpn_down {"native"} else {"split"},
        "dns_mode":if native || c.system_dns { "system" } else { "split" },
        "vpn_dns":vpn_dns,"direct_dns":if native || c.system_dns {json!("system resolver")} else {json!(net.direct.as_ref().map(|p|p.link.dns.as_slice()).unwrap_or_default())},
        "default_route":c.default.to_string(),"vpn_hosts":names(&c.vpn),"direct_hosts":names(&c.direct),"updated":net.updated,
        "http_listen":c.http,"socks_listen":c.socks,"active_connections":proxy.active.load(Ordering::Relaxed)
    }))?)
}
async fn local(proxy: &Proxy, w: &mut (impl AsyncWrite + Unpin), target: &str) -> Result<()> {
    match target.split('?').next().unwrap_or(target) {
        "/" | "/status" => http_reply(w, "200 OK", "application/json", &status(proxy)?).await,
        "/proxy.pac" => {
            let pac = format!(
                "function FindProxyForURL(url, host) {{\n  if (isPlainHostName(host) || shExpMatch(host, '*.local') || host == 'localhost' || isInNet(dnsResolve(host), '127.0.0.0', '255.0.0.0')) return 'DIRECT';\n  return 'PROXY {}; SOCKS5 {}; DIRECT';\n}}\n",
                proxy.cfg.http, proxy.cfg.socks
            );
            http_reply(
                w,
                "200 OK",
                "application/x-ns-proxy-autoconfig",
                pac.as_bytes(),
            )
            .await
        }
        _ => http_reply(w, "404 Not Found", "text/plain", b"splitproxy: not found\n").await,
    }
}

fn authority(text: &str, tunnel: bool) -> Result<(&str, u16)> {
    let default = if tunnel { 443 } else { 80 };
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').context("invalid IPv6 literal")?;
        host.parse::<Ipv6Addr>()?;
        (
            host,
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').context("invalid authority")?)
            },
        )
    } else if let Some((host, port)) = text.rsplit_once(':') {
        // GlobalProtect can send CONNECT with an unbracketed IPv6 gateway.
        // Only accept that form with a valid IPv6 address and explicit port.
        if host.contains(':') {
            ensure!(tunnel, "IPv6 in HTTP URLs requires brackets");
            host.parse::<Ipv6Addr>()?;
            ensure!(port.bytes().all(|b| b.is_ascii_digit()), "invalid port");
        }
        (host, Some(port))
    } else {
        (text, None)
    };
    ensure!(
        !host.is_empty()
            && !host.contains(['@', '/', '?', '#'])
            && !host.chars().any(char::is_control),
        "invalid host"
    );
    Ok((host, port.map(str::parse).transpose()?.unwrap_or(default)))
}

async fn read_head(client: &mut BufReader<TcpStream>) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut limited = client.take(MAX_HEAD);
    loop {
        let n = limited.read_until(b'\n', &mut bytes).await?;
        if n == 0 {
            bail!("incomplete or oversized HTTP request")
        }
        if bytes.ends_with(b"\r\n\r\n") {
            return Ok(bytes);
        }
    }
}
struct Request<'a> {
    method: &'a str,
    target: &'a str,
    version: u8,
    headers: &'a [httparse::Header<'a>],
}
impl<'a> Request<'a> {
    fn parse(buf: &'a [u8], headers: &'a mut [httparse::Header<'a>]) -> Result<Self> {
        let mut req = httparse::Request::new(headers);
        ensure!(req.parse(buf)?.is_complete(), "incomplete request");
        Ok(Self {
            method: req.method.context("missing method")?,
            target: req.path.context("missing target")?,
            version: req.version.context("missing version")?,
            headers: req.headers,
        })
    }
}

pub async fn http(proxy: &Proxy, socket: TcpStream) -> Result<()> {
    let mut client = BufReader::new(socket);
    let buf = timeout(HANDSHAKE, read_head(&mut client)).await??;
    let mut headers = [httparse::EMPTY_HEADER; 256];
    let req = match Request::parse(&buf, &mut headers) {
        Ok(r) => r,
        Err(e) => {
            log::warn!("HTTP 400 rejected request: {e:#}");
            return http_reply(
                &mut client,
                "400 Bad Request",
                "text/plain",
                b"invalid request\n",
            )
            .await;
        }
    };
    let tunnel = req.method.eq_ignore_ascii_case("CONNECT");
    let (dest, path) = if tunnel {
        (req.target, "")
    } else if req
        .target
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        let rest = &req.target[7..];
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        (&rest[..end], &rest[end..])
    } else {
        return local(proxy, &mut client, req.target).await;
    };
    let (host, port) = match authority(dest, tunnel) {
        Ok(v) => v,
        Err(e) => {
            // The raw target may contain credentials or a query string.
            let kind = if dest.starts_with('[') {
                "bracketed IPv6"
            } else if dest.matches(':').count() > 1 {
                "multiple colons without brackets"
            } else {
                "host or port"
            };
            log::warn!("HTTP 400 rejected destination ({kind}): {e:#}");
            return http_reply(
                &mut client,
                "400 Bad Request",
                "text/plain",
                b"invalid destination\n",
            )
            .await;
        }
    };
    let (mut upstream, route) = match proxy.connect(host, port, req.method).await {
        Ok(s) => s,
        Err(e) => {
            log::warn!("{} {host}:{port} FAILED: {e:#}", req.method);
            return http_reply(
                &mut client,
                "502 Bad Gateway",
                "text/plain",
                format!("splitproxy: {e:#}\n").as_bytes(),
            )
            .await;
        }
    };
    if tunnel {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?
    } else {
        let prefix = if path.starts_with('/') { "" } else { "/" };
        let mut head =
            format!("{} {prefix}{path} HTTP/1.{}\r\n", req.method, req.version).into_bytes();
        for h in req.headers {
            if [
                "proxy-connection",
                "proxy-authorization",
                "connection",
                "keep-alive",
            ]
            .iter()
            .any(|n| h.name.eq_ignore_ascii_case(n))
            {
                continue;
            }
            head.extend_from_slice(h.name.as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(h.value);
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"Connection: close\r\n\r\n");
        upstream.write_all(&head).await?;
    }
    // BufReader can already contain a request body or pipelined tunnel bytes.
    proxy.relay(client, upstream, host, port, &route).await;
    Ok(())
}

async fn socks_reply(s: &mut TcpStream, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
async fn socks_request(s: &mut TcpStream) -> Result<(String, u16)> {
    ensure!(s.read_u8().await? == 5, "unsupported SOCKS version");
    let mut methods = vec![0; s.read_u8().await? as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 255]).await?;
        bail!("no supported authentication method")
    }
    s.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    s.read_exact(&mut head).await?;
    ensure!(head[0] == 5 && head[2] == 0, "invalid SOCKS request");
    if head[1] != 1 {
        socks_reply(s, 7).await?;
        bail!("unsupported SOCKS command")
    }
    let host = match head[3] {
        1 => Ipv4Addr::from(s.read_u32().await?).to_string(),
        4 => Ipv6Addr::from(s.read_u128().await?).to_string(),
        3 => {
            let mut b = vec![0; s.read_u8().await? as usize];
            s.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        _ => {
            socks_reply(s, 8).await?;
            bail!("unsupported SOCKS address type")
        }
    };
    ensure!(!host.chars().any(char::is_control), "invalid SOCKS5 host");
    Ok((host, s.read_u16().await?))
}
pub async fn socks(proxy: &Proxy, mut client: TcpStream) -> Result<()> {
    let (host, port) = timeout(HANDSHAKE, socks_request(&mut client))
        .await
        .context("SOCKS5 handshake timed out")
        .and_then(|result| result)
        .inspect_err(|e| log::warn!("SOCKS5 handshake failed: {e:#}"))?;
    let (upstream, route) = match proxy.connect(&host, port, "SOCKS5").await {
        Ok(s) => s,
        Err(e) => {
            log::warn!("SOCKS5 {host}:{port} FAILED: {e:#}");
            socks_reply(&mut client, 4).await?;
            return Ok(());
        }
    };
    socks_reply(&mut client, 0).await?;
    proxy.relay(client, upstream, &host, port, &route).await;
    Ok(())
}

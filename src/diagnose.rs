//! Offline analysis of existing logs. Only the diagnostic command reads PanGPS.
use crate::logging;
use chrono::{Local, NaiveDateTime, TimeDelta};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

const GP_LOG: &str = "/Library/Logs/PaloAltoNetworks/GlobalProtect/PanGPS.log";
const TAIL_BYTES: u64 = 2 * 1024 * 1024;
const PROXY_400: &str = "GlobalProtect received a proxy rejection (HTTP 400)";
const PROXY_502: &str = "GlobalProtect could not connect through its proxy (HTTP 502)";
const CHECK_FAILED: &str = "GlobalProtect device check or report failed";
const CHECK_PASSED: &str = "GlobalProtect device check succeeded";

fn tail(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if metadata
        .modified()?
        .elapsed()
        .is_ok_and(|age| age.as_secs() > 3600)
    {
        return Ok(String::new());
    }
    let offset = metadata.len().saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(offset))?;
    let mut data = Vec::new();
    file.take(TAIL_BYTES).read_to_end(&mut data)?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

struct Finding {
    time: NaiveDateTime,
    count: usize,
    detail: String,
}

#[derive(Default)]
struct Findings(BTreeMap<&'static str, Finding>);

impl Findings {
    fn record(&mut self, time: NaiveDateTime, label: &'static str, detail: &str) {
        let entry = self.0.entry(label).or_insert_with(|| Finding {
            time,
            count: 0,
            detail: String::new(),
        });
        entry.count += 1;
        if time >= entry.time {
            entry.time = time;
            entry.detail = detail
                .chars()
                .filter(|c| !c.is_control())
                .take(300)
                .collect();
        }
    }

    fn print(&self, title: &str) {
        println!("\n{title}");
        if self.0.is_empty() {
            println!("  No matching events in the available logs.");
        }
        let mut rows: Vec<_> = self.0.iter().collect();
        rows.sort_by_key(|(_, event)| event.time);
        for (label, event) in rows {
            println!("  {}  {label}  ×{}", event.time, event.count);
            if !event.detail.is_empty() {
                println!("    {}", event.detail);
            }
        }
    }
}

fn network_event(message: &str) -> Option<&'static str> {
    if message.starts_with("vpn interface changed") {
        Some("VPN interface state updated")
    } else if message.starts_with("direct interface changed") {
        Some("Direct interface state updated")
    } else if message.starts_with("interface refresh failed") || message.contains(" probe failed:")
    {
        Some("Network detection failed")
    } else if message.starts_with("HTTP 400 rejected") {
        Some("Proxy rejected the request before routing")
    } else if message.starts_with("SOCKS5 handshake failed") {
        Some("SOCKS5 negotiation failed")
    } else if message.starts_with("accept failed") {
        Some("Local listener failed to accept a connection")
    } else {
        None
    }
}

fn request_event(message: &str, filter: Option<&str>) -> Option<&'static str> {
    let mut words = message.split_whitespace();
    let kind = words.next()?;
    let target = words.next()?;
    let host = if kind == "dns" {
        target
    } else {
        target.rsplit_once(':')?.0
    };
    if filter.is_some_and(|name| {
        !host
            .trim_end_matches('.')
            .eq_ignore_ascii_case(name.trim_end_matches('.'))
    }) {
        return None;
    }
    if kind == "dns" {
        return Some("DNS server failed, lookup retried");
    }
    if kind == "closed" {
        return if message.contains(" error:") {
            Some("Relay ended with a socket error")
        } else if message.contains("idle timeout") {
            Some("Idle connection closed by the proxy")
        } else {
            None
        };
    }
    if let Some((_, error)) = message.split_once(" FAILED: ") {
        return Some(
            if error.starts_with("DNS ")
                || error.contains("system DNS")
                || error.contains("failed to lookup address")
                || error.contains("no IPv4 addresses")
            {
                "DNS lookup failed before TCP"
            } else if error.contains("interface available") {
                "Required network interface missing"
            } else if error.starts_with("TCP ")
                || error.starts_with("dial ")
                || error.starts_with("native dial ")
            {
                "TCP connection failed after address selection"
            } else {
                "Connection setup failed"
            },
        );
    }
    if message.contains(" retry via ") {
        return Some("Route changed during connection setup, retried");
    }
    if words.next()? != "->" {
        return None;
    }
    let route = words.next()?;
    let slow = |key| {
        words
            .clone()
            .filter_map(|w| w.strip_prefix(key))
            .any(|value| value.parse::<u64>().is_ok_and(|ms| ms >= 1000))
    };
    Some(if slow("dns_ms=") {
        "TCP opened after a slow DNS lookup"
    } else if slow("tcp_ms=") {
        "TCP took at least one second to open"
    } else if route.starts_with("vpn(") {
        "TCP opened over VPN"
    } else if route.starts_with("direct(") {
        "TCP opened directly"
    } else {
        "TCP opened using macOS routing"
    })
}

// Only return fixed labels. GlobalProtect log lines can contain private session data.
fn gateway_event(line: &str) -> Option<(NaiveDateTime, &'static str)> {
    let label = if line.contains("Unknown proxy response: HTTP/1.1 400") {
        PROXY_400
    } else if line.contains("Unknown proxy response: HTTP/1.1 502") {
        PROXY_502
    } else if line.contains("Send hip report check failed")
        || line.contains("Send hip report failed")
    {
        CHECK_FAILED
    } else if line.contains("Hip report check returns success") {
        CHECK_PASSED
    } else if line.contains("Hip report  returns success")
        || line.contains("Hip report returns success")
    {
        "GlobalProtect submitted the device report"
    } else if line.contains("VPN disconnect event") {
        "GlobalProtect disconnected"
    } else if line.contains("tunnel is connected") {
        "GlobalProtect connected"
    } else {
        return None;
    };
    let timestamp = line.split_once(' ')?.1.get(..19)?;
    Some((
        NaiveDateTime::parse_from_str(timestamp, "%m/%d/%Y %H:%M:%S").ok()?,
        label,
    ))
}

// A failed HIP check and a proxy error on a different thread can be unrelated.
fn read_gateway(
    data: &str,
    window: &std::ops::RangeInclusive<NaiveDateTime>,
    context: &mut Findings,
) {
    let mut last_rejection = None;
    for line in data.lines() {
        let Some((time, label)) = gateway_event(line) else {
            continue;
        };
        if !window.contains(&time) {
            continue;
        }
        let thread = line.split_whitespace().next();
        let mut detail = "";
        match label {
            PROXY_400 | PROXY_502 => last_rejection = Some((time, thread, label)),
            CHECK_PASSED => last_rejection = None,
            CHECK_FAILED => {
                if let Some((when, source, error)) = last_rejection.take()
                    && source == thread
                    && (0..=5).contains(&(time - when).num_seconds())
                {
                    detail = if error == PROXY_400 {
                        "The proxy rejected the gateway request just before the failure. Check CONNECT destination parsing."
                    } else {
                        "The proxy could not open the gateway connection. Check the DNS and TCP failures above."
                    };
                }
            }
            _ => {}
        }
        context.record(time, label, detail);
    }
}

pub fn run(path: &Path, filter: Option<&str>) {
    let now = Local::now().naive_local();
    let window = (now - TimeDelta::hours(1))..=now;
    let mut requests = Findings::default();
    let mut context = Findings::default();
    println!(
        "Last hour in local time, newest 2 MiB per file. Latest example and count per event type"
    );
    for index in (0..=logging::BACKUPS).rev() {
        let file = if index == 0 {
            path.to_owned()
        } else {
            logging::backup(path, index)
        };
        let data = match tail(&file) {
            Ok(data) => data,
            Err(e) if index > 0 && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                eprintln!("Could not read {} ({e})", file.display());
                continue;
            }
        };
        for line in data.lines() {
            let Some((timestamp, body)) = line.split_at_checked(19) else {
                continue;
            };
            let Ok(time) = NaiveDateTime::parse_from_str(timestamp, "%Y-%m-%d %H:%M:%S") else {
                continue;
            };
            if !window.contains(&time) {
                continue;
            }
            let Some((_, message)) = body.trim_start().split_once(' ') else {
                continue;
            };
            if let Some(label) = network_event(message) {
                context.record(time, label, message);
            } else if let Some(label) = request_event(message, filter) {
                requests.record(time, label, message);
            }
        }
    }
    for name in [format!("{GP_LOG}.old"), GP_LOG.to_owned()] {
        match tail(Path::new(&name)) {
            Ok(data) => {
                read_gateway(&data, &window, &mut context);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && name.ends_with(".old") => {}
            Err(e) => eprintln!("GlobalProtect log unavailable ({e})"),
        }
    }
    requests.print(&format!("Requests for {}", filter.unwrap_or("all hosts")));
    context.print("Proxy and VPN events across all hosts");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_dns_retries_failures_and_slow_successes() {
        let host = Some("git.example");
        for (message, expected) in [
            ("dns git.example via vpn(utun4) failed", "DNS server failed"),
            (
                "CONNECT git.example:443 FAILED: system DNS timed out",
                "DNS lookup failed",
            ),
            (
                "CONNECT git.example:443 FAILED: DNS via vpn(utun4) after 11000ms",
                "DNS lookup failed",
            ),
            (
                "SOCKS5 git.example:22 FAILED: TCP via native to 127.0.0.1:22",
                "TCP connection failed",
            ),
            (
                "CONNECT git.example:443 FAILED: no vpn interface available",
                "Required network",
            ),
            (
                "CONNECT GIT.example.:443 -> vpn(utun4) 1.2.3.4:443 dns_ms=1020 tcp_ms=40",
                "TCP opened after a slow DNS",
            ),
            (
                "closed git.example:443 via native: upload error: reset",
                "Relay ended",
            ),
        ] {
            assert!(
                request_event(message, host).unwrap().starts_with(expected),
                "{message}"
            );
        }
        assert_eq!(
            request_event("CONNECT other.git.example:443 FAILED: DNS via native", host),
            None
        );
        assert_eq!(
            request_event("closed git.example:443 via native: EOF", host),
            None
        );
    }

    #[test]
    fn only_correlates_nearby_errors_on_the_same_gateway_thread() {
        let start =
            NaiveDateTime::parse_from_str("2026-12-15 10:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
        let window = start..=start + TimeDelta::hours(1);
        for (thread, seconds, linked) in
            [("T1", "04", true), ("T2", "04", false), ("T1", "30", false)]
        {
            let lines = format!(
                "T1 12/15/2026 10:00:03:200 Error: Unknown proxy response: HTTP/1.1 400 private-data\n\
                 {thread} 12/15/2026 10:00:{seconds}:500 Debug: Send hip report check failed\n\
                 T1 12/15/2026 11:01:04:013 Debug: Hip report check returns success."
            );
            let mut findings = Findings::default();
            read_gateway(&lines, &window, &mut findings);
            assert_eq!(!findings.0[CHECK_FAILED].detail.is_empty(), linked);
            assert!(findings.0[PROXY_400].detail.is_empty());
            assert!(!findings.0.contains_key(CHECK_PASSED));
        }
    }
}

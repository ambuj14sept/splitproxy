use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use std::{collections::HashMap, env, fs, net::IpAddr, path::Path, time::Duration};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Direct,
    Vpn,
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Direct => "direct",
            Self::Vpn => "vpn",
        })
    }
}

#[derive(Debug)]
pub struct Rule {
    pub text: String,
    net: Option<IpNet>,
}
impl Rule {
    fn new(text: String) -> Self {
        let text = text.trim_end_matches('.').to_ascii_lowercase();
        let net = text
            .parse()
            .ok()
            .or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from));
        Self { text, net }
    }
    fn score(&self, host: &str) -> Option<usize> {
        if let Some(net) = self.net {
            return net
                .contains(&host.parse::<IpAddr>().ok()?)
                .then_some(net.prefix_len() as usize);
        }
        if let Some(suffix) = self
            .text
            .strip_prefix("*.")
            .or_else(|| self.text.strip_prefix('.'))
        {
            return host
                .strip_suffix(suffix)
                .filter(|p| p.is_empty() || p.ends_with('.'))
                .map(|_| suffix.len() + 1000);
        }
        (host == self.text).then_some(self.text.len() + 1000)
    }
}

pub struct Config {
    pub http: String,
    pub socks: String,
    pub vpn_iface: String,
    pub native_when_vpn_down: bool,
    pub direct_iface: String,
    pub vpn_dns: Vec<String>,
    pub direct_dns: Vec<String>,
    pub system_dns: bool,
    pub vpn: Vec<Rule>,
    pub direct: Vec<Rule>,
    pub default: Route,
    pub connect_timeout: Duration,
    pub idle: Duration,
    pub refresh: Duration,
    pub log_file: String,
    pub log_level: log::LevelFilter,
}
pub fn public_dns() -> Vec<String> {
    vec!["1.1.1.1".into(), "8.8.8.8".into()]
}
impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let contents = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        let mut vars: HashMap<String, String> = env::vars().collect();
        for line in contents
            .lines()
            .map(str::trim)
            .filter(|s| !s.starts_with('#'))
        {
            if let Some((key, value)) = line.strip_prefix("export ").unwrap_or(line).split_once('=')
            {
                let v = value.trim();
                let v = ['\'', '"']
                    .into_iter()
                    .find_map(|q| v.strip_prefix(q)?.strip_suffix(q))
                    .unwrap_or(v);
                vars.entry(key.trim().into())
                    .or_insert_with(|| v.to_owned());
            }
        }
        Self::parse(&vars)
    }
    pub fn parse(vars: &HashMap<String, String>) -> Result<Self> {
        let get = |key: &str, default: &str| {
            vars.get(key)
                .map_or(default, String::as_str)
                .trim()
                .to_owned()
        };
        let list = |key| {
            get(key, "")
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let rules = |key| list(key).into_iter().map(Rule::new).collect();
        let duration = |key, default| -> Result<Duration> {
            let seconds = get(key, default)
                .parse::<f64>()
                .with_context(|| format!("invalid {key}"))?;
            let d =
                Duration::try_from_secs_f64(seconds).with_context(|| format!("invalid {key}"))?;
            if d.is_zero() || std::time::Instant::now().checked_add(d).is_none() {
                bail!("invalid {key} duration")
            }
            Ok(d)
        };
        let default = match get("DEFAULT_ROUTE", "direct").to_ascii_lowercase().as_str() {
            "direct" => Route::Direct,
            "vpn" => Route::Vpn,
            s => bail!("unknown DEFAULT_ROUTE {s}"),
        };
        let direct_dns = list("DIRECT_DNS");
        let level = get("LOG_LEVEL", "INFO").to_uppercase();
        Ok(Self {
            http: get("HTTP_LISTEN", "127.0.0.1:8080"),
            socks: get("SOCKS_LISTEN", "127.0.0.1:1080"),
            vpn_iface: get("VPN_IFACE", "auto"),
            native_when_vpn_down: match get("VPN_DOWN_MODE", "split").as_str() {
                "split" => false,
                "native" => true,
                mode => bail!("unknown VPN_DOWN_MODE {mode}; expected split or native"),
            },
            direct_iface: get("DIRECT_IFACE", "auto"),
            vpn_dns: list("VPN_DNS"),
            system_dns: match get("DNS_MODE", "split").as_str() {
                "split" => false,
                "system" => true,
                mode => bail!("unknown DNS_MODE {mode}; expected split or system"),
            },
            direct_dns: if direct_dns.is_empty() {
                public_dns()
            } else {
                direct_dns
            },
            vpn: rules("VPN_HOSTS"),
            direct: rules("DIRECT_HOSTS"),
            default,
            connect_timeout: duration("CONNECT_TIMEOUT", "15")?,
            idle: duration("RELAY_IDLE_TIMEOUT", "300")?,
            refresh: duration("REFRESH_SECS", "5")?,
            log_file: get("LOG_FILE", ""),
            log_level: match level.as_str() {
                "WARNING" => log::LevelFilter::Warn,
                "CRITICAL" => log::LevelFilter::Error,
                _ => level.parse().unwrap_or(log::LevelFilter::Info),
            },
        })
    }
    pub fn decide(&self, host: &str) -> Route {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        [(Route::Direct, &self.direct), (Route::Vpn, &self.vpn)]
            .into_iter()
            .flat_map(|(route, rules)| {
                let host = host.as_str();
                rules
                    .iter()
                    .filter_map(move |r| r.score(host).map(|s| (s, route)))
            })
            .max_by_key(|&(s, route)| (s, route == Route::Vpn))
            .map_or(self.default, |(_, r)| r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routing_and_defaults() {
        let c = Config::parse(
            &[
                ("VPN_HOSTS".into(), "*.internal,10.0.0.0/8,TIE".into()),
                (
                    "DIRECT_HOSTS".into(),
                    "docs.internal,10.1.0.0/16,tie".into(),
                ),
            ]
            .into(),
        )
        .unwrap();
        for h in ["INTERNAL.", "git.internal", "10.2.3.4", "tie"] {
            assert_eq!(c.decide(h), Route::Vpn)
        }
        for h in ["docs.internal", "notinternal", "10.1.3.4"] {
            assert_eq!(c.decide(h), Route::Direct)
        }
        assert_eq!(c.idle, Duration::from_secs(300));
    }
}

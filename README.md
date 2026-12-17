# splitproxy

Per-host split tunnelling for macOS with GlobalProtect in full-tunnel mode.

Keep GlobalProtect connected all the time. Hosts you list in `VPN_HOSTS`
(e.g. `bitbucket.juspay.net`) are reached through the tunnel; everything
else (e.g. `youtube.com`) is sent straight out of your Wi-Fi interface and
never enters the tunnel.

It works by running a local HTTP/HTTPS + SOCKS5 proxy that pins every
outbound socket to a specific interface with the macOS `IP_BOUND_IF`
socket option. That overrides the routing table per connection, so
GlobalProtect's routes are never modified. By default DNS is split the same way:
VPN hosts resolve via the DNS servers GlobalProtect pushed, direct hosts
resolve via `DIRECT_DNS` over the physical interface. Set `DNS_MODE=system` to
let macOS resolve all hostnames using its active DNS configuration.

Build on macOS with a current stable Rust toolchain and the Xcode Command Line Tools. Cargo builds a single native executable. The launch agent runs that executable directly.

## Install / uninstall (one command)

```sh
./setup.sh install      # login item + keep-alive + system proxy on + self-test
./setup.sh status       # what is installed, is the proxy healthy
./setup.sh test         # re-run the routing self-test
./setup.sh diagnose     # explain recent failures using local logs
./setup.sh uninstall    # system proxy off, login item removed, proxy stopped
```

`install` touches three things: a runtime copy in `~/.splitproxy`, a LaunchAgent
plist in `~/Library/LaunchAgents`, and the proxy settings of your Wi-Fi network
service. `uninstall` reverts all three.
Routes, DNS and GlobalProtect are never modified.

For an existing Python installation, `./install-launchd.sh` builds the Rust release and replaces the login job under the same label and ports. It copies the repo’s `.env` into the runtime directory. Check that it has your desired settings before upgrading. Restarting the job closes its active proxy connections.

## Manual / try-before-install

```sh
cp .env.example .env        # edit VPN_HOSTS etc.
cargo run --release --locked   # foreground; Ctrl-C to stop
```

The executable reads `.env` from the working directory. Pass `--env FILE` to select another configuration. Environment variables take precedence.

Then, in another shell, with GlobalProtect connected:

```sh
curl http://127.0.0.1:8080/status                                  # detected interfaces + rules
curl -I -x http://127.0.0.1:8080 https://bitbucket.juspay.net/     # -> vpn(utunX)
curl -I -x http://127.0.0.1:8080 https://www.youtube.com/          # -> direct(en0)
```

Watch the log: every connection prints `host:port -> vpn(utun4) 10.x.x.x`
or `-> direct(en0) 142.x.x.x`.

## Pointing apps at it

* **Whole system (Safari, Chrome, Slack, most apps):**
  `./sysproxy.sh on` sets the macOS HTTP, HTTPS and SOCKS proxies for your
  active network service. `./sysproxy.sh off` reverts. macOS requires admin
  rights for this, so it runs `networksetup` via `sudo` and asks for your
  password. If your account is not an admin, use the per-app options below.
* **Chrome only (no admin needed):**
  `open -a "Google Chrome" --args --proxy-server=http://127.0.0.1:8080` Firefox uses its own
  proxy settings: Settings > Network > "Use system proxy settings", or the
  PAC URL `http://127.0.0.1:8080/proxy.pac`.
* **Shell / CLI tools:**
  ```sh
  export HTTPS_PROXY=http://127.0.0.1:8080 HTTP_PROXY=http://127.0.0.1:8080 ALL_PROXY=socks5h://127.0.0.1:1080
  export NO_PROXY=localhost,127.0.0.1
  ```
* **git over ssh** does not use HTTP proxies. Add to `~/.ssh/config`:
  ```
  Host bitbucket.juspay.net
    ProxyCommand nc -X 5 -x 127.0.0.1:1080 %h %p
  ```

## Run at login

```sh
./install-launchd.sh            # installs a LaunchAgent with KeepAlive
./install-launchd.sh uninstall
```
macOS does not let launchd run jobs out of `~/Desktop`, `~/Documents` or
`~/Downloads` (they die with exit 78). The installer therefore builds and copies
`target/release/splitproxy` and `.env` to `~/.splitproxy` and runs from there; logs are in
`~/.splitproxy/logs/splitproxy.log` (about the last hour is kept; a crash at
startup goes to `launchd.log` next to it). Re-run `./install-launchd.sh` (or
`./setup.sh install`) after editing `.env` to copy the new config and restart.

## Configuration (.env)

| Variable        | Default              | Meaning |
|-----------------|----------------------|---------|
| `VPN_HOSTS`     |                      | Hosts forced through the tunnel. `host`, `*.domain`, or CIDR. |
| `DIRECT_HOSTS`  |                      | Hosts forced to bypass the tunnel. |
| `DEFAULT_ROUTE` | `direct`             | Where unmatched hosts go: `direct` or `vpn`. |
| `VPN_DOWN_MODE` | `split` | Set to `native` to use macOS DNS and routing for all new proxied connections while the detected VPN interface is absent. |
| `VPN_IFACE`     | `auto`               | GlobalProtect interface (`utunN`/`gpdN`). Auto re-detected every 5 s. |
| `DIRECT_IFACE`  | `auto`               | Physical interface (`enN`). |
| `VPN_DNS`       | auto from `scutil`   | DNS servers for VPN hosts. |
| `DNS_MODE`      | `split`              | `system` sends hostname lookups directly to the macOS resolver on both routes. macOS chooses the DNS server and manages caching. TCP connections still use the interface selected by the host rules. `split` uses `DIRECT_DNS` and `VPN_DNS` first. |
| `DIRECT_DNS`    | `1.1.1.1,8.8.8.8`    | DNS servers for direct hosts, queried over the physical interface. `auto` uses the servers your Wi-Fi hands out. |
| `HTTP_LISTEN`   | `127.0.0.1:8080`     | HTTP/HTTPS proxy address. |
| `SOCKS_LISTEN`  | `127.0.0.1:1080`     | SOCKS5 proxy address. |
| `LOG_LEVEL`     | `INFO`               | `DEBUG` for handler errors. |
| `LOG_FILE`      | terminal             | Log file, rotated every 10 minutes with 6 kept (about the last hour). The login item sets it. |
| `CONNECT_TIMEOUT` | `15` | TCP connect timeout in seconds per address. |
| `REFRESH_SECS` | `5` | Seconds between interface and DNS checks. |
| `RELAY_IDLE_TIMEOUT` | `300`          | Seconds without data in either direction before a relay is closed. Lower to reap zombies faster. |

Most-specific rule wins (`bitbucket.juspay.net` beats `*.juspay.net`); on a
tie, VPN wins. Flip `DEFAULT_ROUTE=vpn` and list only the sites you want
outside the tunnel in `DIRECT_HOSTS` if that's the shorter list.

## Connection recovery and diagnostics

For an intermittent failure, run either command while it happens or within the next hour.

```sh
./setup.sh diagnose
./setup.sh diagnose bitbucket.juspay.net
```

The command checks the local proxy and reports the latest example and count for each event type. It works offline, even if the proxy has stopped. The optional hostname filters requests. Network changes, rejected handshakes and GlobalProtect events provide context across all hosts.

* A DNS retry means one resolver failed. A subsequent TCP open shows the connection reached an address. A final DNS failure means the request stopped before TCP.
* `dns_ms` measures address lookup time, including cache access and fallback. `tcp_ms` covers all TCP attempts on the selected route. The report highlights successful lookups or connections taking at least one second. A TCP open confirms the socket connected. TLS and sign-in happen afterward.
* GlobalProtect can show a connected tunnel while its device check fails. The report flags a proxy rejection within five seconds before a failed check on the same GlobalProtect thread.

The report reads up to the newest 2 MiB of each current and rotated proxy log and the local GlobalProtect `PanGPS.log` and `PanGPS.log.old` when readable. Only fixed event descriptions and times are taken from GlobalProtect. Proxy examples include hostnames and IPs. Run the command before uninstalling, which deletes the proxy logs.

A clean TCP half-close allows the reply to continue for as long as data moves. After a half-close, ten seconds without progress (or the configured idle timeout, if shorter) releases both sockets. Logs give the close reason, duration and byte counts in each direction.

In split DNS mode, concurrent lookups for a hostname share the result on that route. A change to the detected network starts a fresh DNS cache. System DNS mode uses the macOS resolver and its cache directly.

With `VPN_DOWN_MODE=native`, a successful interface check that finds no usable VPN interface switches all new connections to ordinary macOS routing and DNS, including VPN-listed hosts and the GlobalProtect gateway itself. The next check that detects a VPN interface restores split routing. Established connections keep their original sockets. A failed interface probe retains the last known state. The local `/status` endpoint reports `routing_mode` as `unknown`, `native`, or `split`.

In split routing mode, new TCP connections use the selected route's current interface. When the required interface is unavailable, clients receive an HTTP 502 or SOCKS failure. After a failed dial the proxy checks for a changed route and can retry connection setup once. An application with an established TCP connection that breaks during a network change must reconnect.

### If Codex cannot connect

Open a separate Terminal in this repository. If splitproxy is installed, restart its login service and retry the request. This briefly interrupts active proxy connections and preserves the logs.

```sh
launchctl kickstart -k "gui/$(id -u)/com.local.splitproxy"
```

If the restart doesn't help, run `./sysproxy.sh off` to disable the macOS HTTP, HTTPS and SOCKS proxy settings for the network service. This may ask for your Mac password. If you already uninstalled splitproxy and browsing works, skip this step.

Start a fresh Codex session with the proxy variables removed for that process. Select your previous conversation in the session picker.

```sh
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
    -u http_proxy -u https_proxy -u all_proxy codex resume
```

This uses your Mac's normal network route, including GlobalProtect if connected. If Codex still cannot connect, check basic HTTPS reachability on that route with `curl --noproxy '*' -IsS --max-time 10 https://chatgpt.com/`. An HTTP response confirms the site is reachable. DNS, connection or TLS errors identify where the direct check failed.

Once splitproxy is healthy, `./sysproxy.sh on` restores the macOS proxy settings. Use `./setup.sh install` if you previously uninstalled it.

## Development

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --check
```

The macOS integration test starts a separate proxy on ephemeral loopback ports. It exercises split DNS, HTTP forwarding, CONNECT, SOCKS5, status and PAC.

## Caveats

* Only traffic that honours proxy settings is split. Anything that ignores
  them still follows GlobalProtect's routes.
* Some GlobalProtect configurations block traffic that bypasses the tunnel
  while connected. If direct connections fail with GP up but work with GP
  down, that is the gateway policy and only IT can relax it.
* Check that bypassing the tunnel for non-corporate sites is acceptable
  under your company's security policy.
* IPv4 only for the direct DNS path; AAAA records are not queried.

// Exercise the shipped binary and Darwin IP_BOUND_IF using loopback only.
#![cfg(target_os = "macos")]
use hickory_proto::{
    op::{Message, MessageType},
    rr::{RData, Record, rdata::A},
};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};
const WAIT: Duration = Duration::from_secs(12);
struct Service {
    child: Child,
    dir: PathBuf,
}
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn start(dns: SocketAddr, mode: &str, extra_config: &str) -> (Service, SocketAddr, SocketAddr) {
    let dir = env::temp_dir().join(format!(
        "splitproxy-test-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join(".env"),format!("DNS_MODE={mode}\nDIRECT_IFACE=lo0\nDIRECT_DNS={dns}\nVPN_IFACE=nonexistent\nVPN_HOSTS=*.corp.invalid,127.0.0.1\nHTTP_LISTEN=127.0.0.1:0\nSOCKS_LISTEN=127.0.0.1:0\n{extra_config}")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_splitproxy"))
        .current_dir(&dir)
        .env_clear()
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut service = Service { child, dir };
    let stderr = service.child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            eprintln!("{line}");
            if let Some((_, ports)) = line.split_once("HTTP on ") {
                let _ = tx.send(ports.to_owned());
            }
        }
    });
    let ports = rx.recv_timeout(WAIT).expect("proxy startup");
    let (http, rest) = ports.split_once(", SOCKS5 on ").unwrap();
    (
        service,
        http.parse().unwrap(),
        rest.split(',').next().unwrap().parse().unwrap(),
    )
}
fn connect(addr: SocketAddr) -> TcpStream {
    let socket = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    socket
}
fn request(addr: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut client = connect(addr);
    client.write_all(bytes).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = vec![];
    client.read_to_end(&mut reply).unwrap();
    reply
}
#[test]
fn binary_routes_http_connect_and_socks_with_split_dns() {
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (_service, http, socks) = start(dns.local_addr().unwrap(), "split", "");
    let status = request(http, b"GET /status HTTP/1.0\r\n\r\n");
    let (_, body) = std::str::from_utf8(&status)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap();
    let status: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(status["direct_iface"], "lo0");
    assert!(status["vpn_iface"].is_null());
    let pac = request(http, b"GET /proxy.pac HTTP/1.0\r\n\r\n");
    assert!(String::from_utf8(pac).unwrap().contains("FindProxyForURL"));
    let response = request(http, b"CONNECT private.corp.invalid:80 HTTP/1.1\r\n\r\n");
    assert!(response.starts_with(b"HTTP/1.1 502"));
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let dest = origin.local_addr().unwrap();
    let dns_thread = thread::spawn(move || {
        dns.set_read_timeout(Some(WAIT)).unwrap();
        let mut buf = [0; 1024];
        let (n, from) = dns.recv_from(&mut buf).unwrap();
        let mut msg = Message::from_vec(&buf[..n]).unwrap();
        let name = msg.query().unwrap().name().clone();
        assert_eq!(name.to_ascii(), "origin.invalid.");
        msg.set_message_type(MessageType::Response)
            .add_answer(Record::from_rdata(name, 60, RData::A(A::new(127, 0, 0, 1))));
        dns.send_to(&msg.to_vec().unwrap(), from).unwrap();
    });
    let origin_thread = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = origin.accept().unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            let mut body = Vec::new();
            stream.read_to_end(&mut body).unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    let port = dest.port();
    let reply = request(
        http,
        format!("CONNECT origin.invalid:{port} HTTP/1.1\r\n\r\nfirst bytes").as_bytes(),
    );
    assert_eq!(
        reply,
        b"HTTP/1.1 200 Connection Established\r\n\r\nfirst bytes"
    );
    dns_thread.join().unwrap();
    let reply=request(http,format!("POST http://origin.invalid:{port}/p?q HTTP/1.1\r\nHost: origin.invalid\r\nProxy-Connection: keep-alive\r\nContent-Length: 3\r\n\r\nabc").as_bytes());
    assert_eq!(reply,b"POST /p?q HTTP/1.1\r\nHost: origin.invalid\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc");
    let mut s = connect(socks);
    s.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    s.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    s.write_all(b"\x05\x01\x00\x03\x0eorigin.invalid").unwrap();
    s.write_all(&port.to_be_bytes()).unwrap();
    s.write_all(b"payload").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).unwrap();
    assert_eq!(&reply[..2], &[5, 0]);
    assert_eq!(&reply[10..], b"payload");
    origin_thread.join().unwrap();
    assert_eq!(request(socks, &[5, 1, 2]), [5, 255]);
}

#[test]
fn offline_diagnosis_includes_rotated_logs_and_filters_exact_host() {
    let dir = env::temp_dir().join(format!("splitproxy-logs-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let stamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    fs::write(
        dir.join("proxy.log.1"),
        format!(
            "{stamp} WARN CONNECT git.example:443 FAILED: system DNS timed out\n\
         {stamp} WARN CONNECT other.git.example:443 FAILED: no vpn interface available\n"
        ),
    )
    .unwrap();
    fs::write(dir.join("proxy.log"),format!(
        "malformed line\n{stamp} INFO CONNECT git.example:443 -> vpn(utun1) 127.0.0.1:443 dns_ms=40 tcp_ms=60\n"
    )).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_splitproxy"))
        .current_dir(&dir)
        .args(["--diagnose", "proxy.log", "git.example"])
        .output()
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert!(result.status.success());
    let report = String::from_utf8(result.stdout).unwrap();
    assert!(report.contains("DNS lookup failed before TCP"));
    assert!(report.contains("TCP opened over VPN"));
    assert!(!report.contains("other.git.example"));
}

#[test]
fn connect_accepts_ipv6_gateway_with_or_without_brackets() {
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (_service, http, _) = start(dns.local_addr().unwrap(), "split", "");
    let origin = TcpListener::bind("[::1]:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let gateway = thread::spawn(move || {
        for _ in 0..2 {
            let (mut socket, _) = origin.accept().unwrap();
            socket.write_all(b"ok").unwrap();
        }
    });
    for host in ["::1", "[::1]"] {
        let reply = request(
            http,
            format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes(),
        );
        assert_eq!(reply, b"HTTP/1.1 200 Connection Established\r\n\r\nok");
    }
    gateway.join().unwrap();
    for invalid in [
        "CONNECT example.invalid:80:443",
        "CONNECT ::1:65536",
        "CONNECT ::1:abc",
        "CONNECT ::1:+443",
        "GET http://::1:80/",
    ] {
        let reply = request(http, format!("{invalid} HTTP/1.1\r\n\r\n").as_bytes());
        assert!(reply.starts_with(b"HTTP/1.1 400"), "{invalid}");
    }
}

#[test]
fn system_dns_connects_without_contacting_the_configured_udp_server() {
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (_service, http, _) = start(dns.local_addr().unwrap(), "system", "");
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let response = thread::spawn(move || {
        let (mut stream, _) = origin.accept().unwrap();
        stream.write_all(b"native DNS works").unwrap();
    });
    let reply = request(
        http,
        format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n").as_bytes(),
    );
    assert_eq!(
        reply,
        b"HTTP/1.1 200 Connection Established\r\n\r\nnative DNS works"
    );
    response.join().unwrap();
    dns.set_nonblocking(true).unwrap();
    assert_eq!(
        dns.recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn missing_vpn_uses_native_routing_for_both_host_rules() {
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (_service, http, socks) = start(dns.local_addr().unwrap(), "split", "VPN_DOWN_MODE=native");
    let status = request(http, b"GET /status HTTP/1.0\r\n\r\n");
    let (_, body) = std::str::from_utf8(&status)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap();
    let status: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(status["routing_mode"], "native");
    assert_eq!(status["dns_mode"], "system");
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let replies = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = origin.accept().unwrap();
            s.write_all(b"ok").unwrap();
        }
    });
    let response = request(
        http,
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes(),
    );
    assert_eq!(response, b"HTTP/1.1 200 Connection Established\r\n\r\nok");
    let mut handshake = b"\x05\x01\x00\x05\x01\x00\x03\x09localhost".to_vec();
    handshake.extend(port.to_be_bytes());
    assert_eq!(
        request(socks, &handshake),
        b"\x05\x00\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00ok"
    );
    replies.join().unwrap();
    dns.set_nonblocking(true).unwrap();
    assert_eq!(
        dns.recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

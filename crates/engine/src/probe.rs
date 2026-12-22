//! A private, envelope-only SMTP probe. It has no message or delivery queue.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac::{self, HMAC_SHA256, Key, Tag};
use bytes::Bytes;
use engine_core::address::Address;
use engine_smtp::reply::{Reply, ReplyReader};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::{DnsName, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

const REQUEST_LIMIT: usize = 1024;
const CONNECTIONS: usize = 16;
// Leave room for health and explicit overload responses while SMTP slots are full.
const HTTP_CONNECTIONS: usize = CONNECTIONS + 4;
const DEADLINE: Duration = Duration::from_secs(10);
const COOLDOWN: Duration = Duration::from_secs(60);
/// The most of a reply's first line an observation carries.
const SAID_LIMIT: usize = 200;

pub struct Config<'a> {
    pub listen: SocketAddr,
    pub source: Ipv4Addr,
    pub helo: &'a str,
    pub sender: &'a str,
    pub keys_file: &'a Path,
}

/// Where a probe speaks from: its source address, the name it says hello with and its envelope
/// sender. A receiver that throttles an address rests for every caller speaking from it.
struct Egress {
    source: SocketAddr,
    helo: String,
    sender: Address,
}

impl Egress {
    fn new(source: Ipv4Addr, helo: &str, sender: &str) -> Result<Self, String> {
        if !public(source) {
            return Err("the probe source must be a public IPv4 address".into());
        }
        DnsName::try_from(helo).map_err(|_| "the probe HELO must be a DNS name")?;
        let sender = Address::parse(sender).map_err(|e| format!("probe envelope sender: {e}"))?;
        Ok(Self {
            source: SocketAddr::from((source, 0)),
            helo: helo.to_owned(),
            sender,
        })
    }
}

/// One caller's bearer token, its share of the probe's connections and, when it has one, its own
/// egress. Callers on the probe's egress share its cooldowns, so a throttled receiver rests for
/// all of them; a caller on its own address rests alone. None can take the connections another
/// is owed.
struct Caller {
    name: String,
    key: Key,
    auth: Tag,
    slots: Semaphore,
    egress: Option<Egress>,
}

struct Probe {
    egress: Egress,
    callers: Vec<Caller>,
    tls: TlsConnector,
    cooling: Mutex<HashMap<(IpAddr, String), Instant>>,
}

/// The keys file: one caller a line, `<name> <connections> <token> [<source-ip> <helo>]`. A
/// caller with a source address and a HELO name speaks from them, as `probe@<helo>`. Names and
/// tokens are each unique, and the callers' connections together fit within the probe's.
fn callers(text: &str) -> Result<Vec<Caller>, String> {
    let mut names = HashSet::new();
    let mut tokens = HashSet::new();
    let mut callers = Vec::new();
    let mut total = 0;
    for (index, line) in text.lines().enumerate() {
        let at = index + 1;
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let (name, connections, token, own) = match fields[..] {
            [] => continue,
            [name, connections, token] => (name, connections, token, None),
            [name, connections, token, source, helo] => {
                (name, connections, token, Some((source, helo)))
            }
            _ => {
                return Err(format!(
                    "keys file line {at}: expected a name, a connection count and a token, then optionally a source address and a HELO name"
                ));
            }
        };
        if !(1..=32).contains(&name.len())
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "keys file line {at}: a name is 1 to 32 lowercase letters, digits or hyphens"
            ));
        }
        let connections = connections
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=CONNECTIONS).contains(n))
            .ok_or_else(|| {
                format!("keys file line {at}: connections must be 1 to {CONNECTIONS}")
            })?;
        if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!(
                "keys file line {at}: a token must be 32 to 256 printable ASCII characters"
            ));
        }
        if !names.insert(name) {
            return Err(format!("keys file line {at}: {name} is named twice"));
        }
        if !tokens.insert(token) {
            return Err(format!(
                "keys file line {at}: that token is already another caller's"
            ));
        }
        let egress = own
            .map(|(source, helo)| {
                let source = source
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("keys file line {at}: a source is an IPv4 address"))?;
                Egress::new(source, helo, &format!("probe@{helo}"))
                    .map_err(|e| format!("keys file line {at}: {e}"))
            })
            .transpose()?;
        total += connections;
        let key = Key::new(HMAC_SHA256, token.as_bytes());
        let auth = hmac::sign(&key, format!("Bearer {token}").as_bytes());
        callers.push(Caller {
            name: name.to_owned(),
            key,
            auth,
            slots: Semaphore::new(connections),
            egress,
        });
    }
    if callers.is_empty() {
        return Err("the keys file names no caller".into());
    }
    if total > CONNECTIONS {
        return Err(format!(
            "the callers' connections add up to {total}, more than the probe's {CONNECTIONS}"
        ));
    }
    Ok(callers)
}

/// A reply in the server's own words with its code: its lines joined, each continuation without
/// the enhanced code it repeats, printable ASCII only, and cut at a word within `SAID_LIMIT`.
fn said(reply: &Reply) -> Option<String> {
    let first = reply.lines.first()?.trim();
    let repeated = first
        .split_ascii_whitespace()
        .next()
        .filter(|word| word.contains('.') && word.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    let mut text = first.to_owned();
    for line in reply.lines.iter().skip(1) {
        let line = line.trim();
        let line = repeated
            .and_then(|code| line.strip_prefix(code))
            .map_or(line, str::trim_start);
        if !line.is_empty() {
            text.push(' ');
            text.push_str(line);
        }
    }
    let text: String = text
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect();
    let mut said = format!("{} {}", reply.code, text.trim());
    if said.len() > SAID_LIMIT {
        let cut = said[..=SAID_LIMIT].rfind(' ').unwrap_or(SAID_LIMIT);
        said.truncate(cut);
    }
    Some(said.trim_end().to_owned())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    recipient: String,
    host: String,
    ip: Ipv4Addr,
}

/// What the health route says: up, and whose key asked.
#[derive(Serialize)]
struct Health<'a> {
    caller: &'a str,
}

#[derive(Serialize)]
struct Observation {
    stage: &'static str,
    code: Option<u16>,
    enhanced_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient_failure: Option<&'static str>,
    /// The reply's first line with its code, for a caller that shows the server's own words.
    #[serde(skip_serializing_if = "Option::is_none")]
    said: Option<String>,
    elapsed_ms: u128,
}

impl Observation {
    fn new(stage: &'static str, reply: Option<&Reply>) -> Self {
        let code = reply.map(|reply| reply.code);
        let enhanced_code = reply.and_then(|reply| {
            let candidate = reply.lines.first()?.split_ascii_whitespace().next()?;
            let (class, detail) = candidate.split_once('.')?;
            let (subject, reason) = detail.split_once('.')?;
            (matches!(class, "2" | "4" | "5")
                && class.parse::<u16>().ok()? == reply.code / 100
                && [subject, reason].iter().all(|part| {
                    (1..=3).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
                }))
            .then(|| candidate.to_owned())
        });
        Self {
            stage,
            code,
            enhanced_code,
            recipient_failure: None,
            said: reply.and_then(said),
            elapsed_ms: 0,
        }
    }

    fn recipient(mx: &str, reply: Option<&Reply>) -> Self {
        let first_line = reply.and_then(|reply| reply.lines.first());
        let mut observation = Self::new("rcpt_to", reply);
        if observation.code == Some(550)
            && let (Some(code), Some(line)) = (observation.enhanced_code.as_deref(), first_line)
            && let Some(text) = line.trim_start().strip_prefix(code)
        {
            let text = text.trim_start();
            let missing = match code {
                "5.4.1" if mx.ends_with(".mail.protection.outlook.com") => {
                    text.starts_with("Recipient address rejected: Access denied.")
                }
                "5.5.0" if mx.ends_with(".olc.protection.outlook.com") => text
                    .starts_with("Requested action not taken: mailbox unavailable (S2017062302)."),
                _ => false,
            };
            if missing {
                observation.recipient_failure = Some("mailbox_not_found");
            }
        }
        observation
    }
}

pub fn run(config: Config<'_>) -> Result<(), String> {
    crate::privileges::check()?;
    if !config.listen.ip().is_loopback() {
        return Err("the probe listener must use a loopback address".into());
    }
    let egress = Egress::new(config.source, config.helo, config.sender)?;
    let keys = std::fs::read_to_string(config.keys_file)
        .map_err(|e| format!("reading probe keys file: {e}"))?;
    let probe = Arc::new(Probe {
        egress,
        callers: callers(&keys)?,
        tls: TlsConnector::from(crate::tls::verified(crate::tls::authorities(None)?)?),
        cooling: Mutex::default(),
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the probe runtime: {e}"))?;
    runtime
        .block_on(serve(config.listen, probe))
        .map_err(|e| format!("the probe listener: {e}"))
}

async fn serve(listen: SocketAddr, probe: Arc<Probe>) -> std::io::Result<()> {
    // Refuse startup if any configured egress is absent.
    for egress in std::iter::once(&probe.egress).chain(
        probe
            .callers
            .iter()
            .filter_map(|caller| caller.egress.as_ref()),
    ) {
        crate::delivery::socket(egress.source.ip(), Some(egress.source))?;
    }
    let listener = TcpListener::bind(listen).await?;
    serve_http(listener, probe, Arc::new(Semaphore::new(HTTP_CONNECTIONS))).await
}

async fn serve_http(
    listener: TcpListener,
    probe: Arc<Probe>,
    limit: Arc<Semaphore>,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let probe = probe.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |request| {
                let probe = probe.clone();
                async move { Ok::<_, Infallible>(probe.handle(request).await) }
            });
            let mut http = hyper::server::conn::http1::Builder::new();
            http.keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(DEADLINE);
            let _ = http.serve_connection(TokioIo::new(stream), service).await;
        });
    }
}

impl Probe {
    /// The caller whose token the request bears, if any.
    fn caller(&self, header: Option<&header::HeaderValue>) -> Option<&Caller> {
        let header = header?.as_bytes();
        self.callers
            .iter()
            .find(|caller| hmac::verify(&caller.key, header, caller.auth.as_ref()).is_ok())
    }

    /// The egress a caller speaks from: its own, or the probe's.
    fn egress<'a>(&'a self, caller: &'a Caller) -> &'a Egress {
        caller.egress.as_ref().unwrap_or(&self.egress)
    }

    /// Whether a receiver is resting for an address, after it throttled that address.
    fn resting(&self, source: IpAddr, host: &str) -> bool {
        let now = Instant::now();
        let mut cooling = self
            .cooling
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cooling.retain(|_, expires| *expires > now);
        cooling.contains_key(&(source, host.to_owned()))
    }

    fn rest(&self, source: IpAddr, host: String) {
        let mut cooling = self
            .cooling
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cooling.len() < 4096 {
            cooling.insert((source, host), Instant::now() + COOLDOWN);
        }
    }

    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let path = request.uri().path();
        let health = request.method() == Method::GET && path == "/healthz";
        if !health && (request.method() != Method::POST || path != "/v1/probes") {
            return response(StatusCode::NOT_FOUND, &());
        }
        let Some(caller) = self.caller(request.headers().get(header::AUTHORIZATION)) else {
            return response(StatusCode::UNAUTHORIZED, &());
        };
        // Up, and this caller's key is known: a watcher asks without spending a connection.
        if health {
            return response(
                StatusCode::OK,
                &Health {
                    caller: &caller.name,
                },
            );
        }
        // A caller past its share is told at once, and retries when it chooses.
        let Ok(_slot) = caller.slots.try_acquire() else {
            return response(StatusCode::TOO_MANY_REQUESTS, &());
        };
        let Ok(Ok(body)) = tokio::time::timeout(
            DEADLINE,
            Limited::new(request.into_body(), REQUEST_LIMIT).collect(),
        )
        .await
        else {
            return response(StatusCode::BAD_REQUEST, &());
        };
        let Ok(target) = serde_json::from_slice::<Target>(&body.to_bytes()) else {
            return response(StatusCode::BAD_REQUEST, &());
        };
        let (Ok(recipient), Ok(host)) = (
            Address::parse(&target.recipient),
            DnsName::try_from(target.host.clone()),
        ) else {
            return response(StatusCode::BAD_REQUEST, &());
        };
        if !public(target.ip) {
            return response(StatusCode::BAD_REQUEST, &());
        }
        let egress = self.egress(caller);
        if self.resting(egress.source.ip(), &target.host) {
            return response(StatusCode::OK, &Observation::new("cooldown", None));
        }
        let now = Instant::now();
        let mut result = tokio::time::timeout(
            DEADLINE,
            self.observe(egress, &recipient, host, SocketAddr::from((target.ip, 25))),
        )
        .await
        .unwrap_or_else(|_| Observation::new("timeout", None));
        result.elapsed_ms = now.elapsed().as_millis();
        if result.code == Some(421)
            || result
                .enhanced_code
                .as_deref()
                .is_some_and(|code| code.starts_with("4.7."))
        {
            self.rest(egress.source.ip(), target.host);
        }
        response(StatusCode::OK, &result)
    }

    async fn observe(
        &self,
        egress: &Egress,
        to: &Address,
        host: DnsName<'static>,
        remote: SocketAddr,
    ) -> Observation {
        let Ok(socket) = crate::delivery::socket(remote.ip(), Some(egress.source)) else {
            return Observation::new("source_bind", None);
        };
        let Ok(stream) = socket.connect(remote).await else {
            return Observation::new("connect", None);
        };
        let mut session = BufReader::new(stream);
        let greeting = exchange(&mut session, None).await;
        if !greeting.as_ref().is_some_and(|reply| reply.code == 220) {
            return Observation::new("greeting", greeting.as_ref());
        }
        let ehlo = format!("EHLO {}\r\n", egress.helo);
        let hello = exchange(&mut session, Some(&ehlo)).await;
        if !hello.as_ref().is_some_and(|reply| reply.code == 250) {
            return Observation::new("ehlo", hello.as_ref());
        }
        if !hello.as_ref().is_some_and(|reply| {
            reply.lines.iter().skip(1).any(|line| {
                line.split_ascii_whitespace()
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case("STARTTLS"))
            })
        }) {
            return Observation::new("starttls", None);
        }
        let start = exchange(&mut session, Some("STARTTLS\r\n")).await;
        if !start.as_ref().is_some_and(|reply| reply.code == 220) || !session.buffer().is_empty() {
            return Observation::new("starttls", start.as_ref());
        }
        let mx = host.as_ref().to_ascii_lowercase();
        let Ok(stream) = self
            .tls
            .connect(ServerName::DnsName(host), session.into_inner())
            .await
        else {
            return Observation::new("tls", None);
        };
        envelope(BufReader::new(stream), &ehlo, &egress.sender, to, &mx).await
    }
}

async fn envelope<S: AsyncRead + AsyncWrite + Unpin>(
    mut session: BufReader<S>,
    ehlo: &str,
    sender: &Address,
    recipient: &Address,
    mx: &str,
) -> Observation {
    let hello = exchange(&mut session, Some(ehlo)).await;
    if !hello.as_ref().is_some_and(|reply| reply.code == 250) {
        return Observation::new("ehlo", hello.as_ref());
    }
    let mail = exchange(
        &mut session,
        Some(&format!("MAIL FROM:<{}>\r\n", sender.as_str())),
    )
    .await;
    if !mail.as_ref().is_some_and(|reply| reply.code == 250) {
        return Observation::new("mail_from", mail.as_ref());
    }
    let rcpt = exchange(
        &mut session,
        Some(&format!("RCPT TO:<{}>\r\n", recipient.as_str())),
    )
    .await;
    // Nothing is submitted: closing discards the open envelope on either reply.
    Observation::recipient(mx, rcpt.as_ref())
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    line: Option<&str>,
) -> Option<Reply> {
    if let Some(line) = line {
        stream.write_all(line.as_bytes()).await.ok()?;
    }
    let mut reader = ReplyReader::default();
    loop {
        let mut bytes = stream.fill_buf().await.ok()?;
        if bytes.is_empty() {
            return None;
        }
        let available = bytes.len();
        let reply = reader.read(&mut bytes).ok()?;
        let consumed = available - bytes.len();
        stream.consume(consumed);
        if reply.is_some() {
            return reply;
        }
    }
}

fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            (a, b, c),
            (0 | 224..=255, _, _)
                | (100, 64..=127, _)
                | (192, 0, 0)
                | (192, 88, 99)
                | (198, 18 | 19, _)
        )
}

fn response(status: StatusCode, value: &impl Serialize) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(
        serde_json::to_vec(value).expect("probe response is serializable"),
    )));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    #[test]
    fn only_specific_microsoft_recipient_rejections_confirm_a_missing_mailbox() {
        let exchange = "tenant.mail.protection.outlook.com";
        let consumer = "hotmail-com.olc.protection.outlook.com";
        let directory = "5.4.1 Recipient address rejected: Access denied. [server id]";
        let mailbox =
            "5.5.0 Requested action not taken: mailbox unavailable (S2017062302). [server id]";
        for (mx, text, expected) in [
            (exchange, directory, Some("mailbox_not_found")),
            (consumer, mailbox, Some("mailbox_not_found")),
            (exchange, "5.4.1 Relay Access Denied", None),
            (
                consumer,
                "5.5.0 Requested action not taken: mailbox unavailable",
                None,
            ),
            (
                consumer,
                "5.7.1 Service unavailable, client host blocked",
                None,
            ),
            (consumer, directory, None),
            ("mx.example", mailbox, None),
        ] {
            let reply = Reply::new(550, text);
            let observation = Observation::recipient(mx, Some(&reply));
            assert_eq!(observation.recipient_failure, expected, "{mx}: {text}");
            let json = serde_json::to_value(observation).unwrap();
            assert_eq!(
                json.get("recipient_failure").and_then(|v| v.as_str()),
                expected
            );
            assert_eq!(
                json.get("said").and_then(|v| v.as_str()),
                Some(format!("550 {text}").as_str())
            );
        }
        let reply = Reply::new(550, directory);
        assert!(
            Observation::new("mail_from", Some(&reply))
                .recipient_failure
                .is_none()
        );
    }

    async fn expect_command<S: AsyncRead + AsyncWrite + Unpin>(
        peer: &mut BufReader<S>,
        command: &str,
        reply: &str,
    ) {
        let mut line = String::new();
        peer.read_line(&mut line).await.unwrap();
        assert_eq!(line, command);
        peer.write_all(reply.as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn recipient_probe_binds_its_source_and_closes_after_the_tls_envelope() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["mx.example".to_owned()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let (connection, sender) = listener.accept().await.unwrap();
            assert_eq!(sender.ip(), Ipv4Addr::LOCALHOST);
            let mut peer = BufReader::new(connection);
            peer.write_all(b"220 mx.example SMTP\r\n").await.unwrap();
            expect_command(
                &mut peer,
                "EHLO probe.example\r\n",
                "250-mx.example\r\n250 STARTTLS\r\n",
            )
            .await;
            expect_command(&mut peer, "STARTTLS\r\n", "220 Go ahead\r\n").await;
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
            let mut peer = BufReader::new(acceptor.accept(peer.into_inner()).await.unwrap());
            expect_command(
                &mut peer,
                "EHLO probe.example\r\n",
                "250-mx.example\r\n250 SIZE 2000\r\n",
            )
            .await;
            expect_command(
                &mut peer,
                "MAIL FROM:<probe@probe.example>\r\n",
                "250 OK\r\n",
            )
            .await;
            expect_command(
                &mut peer,
                "RCPT TO:<missing@test.example>\r\n",
                "550 5.1.1 mailbox missing\r\n",
            )
            .await;
            let mut line = String::new();
            let closed = peer.read_line(&mut line).await;
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof)
            );
            assert!(line.is_empty());
        });
        let probe = Probe {
            egress: Egress {
                source: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                helo: "probe.example".to_owned(),
                sender: Address::parse("probe@probe.example").unwrap(),
            },
            callers: callers(&format!("fixture 1 {}", "f".repeat(32))).unwrap(),
            tls: TlsConnector::from(crate::tls::verified(roots).unwrap()),
            cooling: Mutex::default(),
        };
        let result = tokio::time::timeout(
            DEADLINE,
            probe.observe(
                &probe.egress,
                &Address::parse("missing@test.example").unwrap(),
                DnsName::try_from("mx.example").unwrap(),
                address,
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            (
                result.stage,
                result.code,
                result.enhanced_code.as_deref(),
                result.said.as_deref()
            ),
            (
                "rcpt_to",
                Some(550),
                Some("5.1.1"),
                Some("550 5.1.1 mailbox missing")
            )
        );
        server.await.unwrap();
    }

    fn probe_with(keys: &str) -> Probe {
        Probe {
            egress: Egress {
                source: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                helo: "probe.example".to_owned(),
                sender: Address::parse("probe@probe.example").unwrap(),
            },
            callers: callers(keys).unwrap(),
            tls: TlsConnector::from(crate::tls::verified(rustls::RootCertStore::empty()).unwrap()),
            cooling: Mutex::default(),
        }
    }

    #[tokio::test]
    async fn full_smtp_capacity_still_answers_health_and_overload_over_http() {
        let keys = format!(
            "nitrosend 12 {}\nsourcey 4 {}",
            "n".repeat(32),
            "s".repeat(32)
        );
        let probe = Arc::new(probe_with(&keys));
        let _nitrosend = probe.callers[0].slots.try_acquire_many(12).unwrap();
        let _sourcey = probe.callers[1].slots.try_acquire_many(4).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let limit = Arc::new(Semaphore::new(HTTP_CONNECTIONS));
        let _active_requests = limit.try_acquire_many(CONNECTIONS as u32).unwrap();
        let server = tokio::spawn(serve_http(listener, probe.clone(), limit.clone()));

        for (method, path, token, expected) in [
            ("GET", "/healthz", "n", "200 OK"),
            ("GET", "/healthz", "s", "200 OK"),
            ("POST", "/v1/probes", "s", "429 Too Many Requests"),
        ] {
            let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
            let token = token.repeat(32);
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut reply = String::new();
            tokio::time::timeout(
                Duration::from_secs(1),
                BufReader::new(socket).read_line(&mut reply),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(reply.trim_end(), format!("HTTP/1.1 {expected}"));
        }

        server.abort();
    }

    #[test]
    fn each_caller_is_known_by_its_own_token_and_held_to_its_own_share() {
        let nitrosend = "n".repeat(40);
        let sourcey = "s".repeat(40);
        let probe = probe_with(&format!(
            "nitrosend 12 {nitrosend}\n\nsourcey 4 {sourcey}\n"
        ));
        let bearer =
            |token: &str| header::HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
        let sourcey_caller = probe.caller(Some(&bearer(&sourcey))).unwrap();
        assert!(std::ptr::eq(sourcey_caller, &probe.callers[1]));
        assert!(std::ptr::eq(
            probe.caller(Some(&bearer(&nitrosend))).unwrap(),
            &probe.callers[0]
        ));
        for refused in [
            Some(bearer(&"x".repeat(40))),
            Some(header::HeaderValue::from_str(&sourcey).unwrap()),
            None,
        ] {
            assert!(probe.caller(refused.as_ref()).is_none());
        }
        let held: Vec<_> = (0..4)
            .map(|_| sourcey_caller.slots.try_acquire().unwrap())
            .collect();
        assert!(sourcey_caller.slots.try_acquire().is_err());
        assert!(probe.callers[0].slots.try_acquire().is_ok());
        drop(held);
        assert!(sourcey_caller.slots.try_acquire().is_ok());
    }

    #[test]
    fn a_caller_may_speak_from_its_own_address_and_rests_alone_there() {
        let probe = probe_with(&format!(
            "nitrosend 12 {}\nsourcey 4 {} 51.161.161.231 verify.sourcey.com\n",
            "n".repeat(40),
            "s".repeat(40)
        ));
        let (nitrosend, sourcey) = (&probe.callers[0], &probe.callers[1]);
        assert_eq!(
            (nitrosend.name.as_str(), sourcey.name.as_str()),
            ("nitrosend", "sourcey")
        );
        assert!(std::ptr::eq(probe.egress(nitrosend), &probe.egress));
        let own = probe.egress(sourcey);
        assert_eq!(own.source, SocketAddr::from(([51, 161, 161, 231], 0)));
        assert_eq!(own.helo, "verify.sourcey.com");
        assert_eq!(own.sender.as_str(), "probe@verify.sourcey.com");

        // A receiver that throttles one address rests for that address alone.
        let shared = probe.egress(nitrosend).source.ip();
        probe.rest(shared, "gmail-smtp-in.l.google.com".to_owned());
        assert!(probe.resting(shared, "gmail-smtp-in.l.google.com"));
        assert!(!probe.resting(own.source.ip(), "gmail-smtp-in.l.google.com"));
        assert!(!probe.resting(shared, "mx01.mail.icloud.com"));
    }

    #[test]
    fn a_keys_file_is_refused_unless_every_caller_is_whole_and_the_shares_fit() {
        let token = |c: &str| c.repeat(32);
        for (keys, problem) in [
            (String::new(), "names no caller"),
            (format!("nitrosend {}", token("a")), "expected a name"),
            (format!("Nitrosend 4 {}", token("a")), "a name is"),
            (format!("nitrosend 0 {}", token("a")), "connections must be"),
            (
                format!("nitrosend 17 {}", token("a")),
                "connections must be",
            ),
            ("nitrosend 4 short".to_owned(), "a token must be"),
            (
                format!("a 4 {}\na 4 {}", token("a"), token("b")),
                "named twice",
            ),
            (format!("a 4 {}\nb 4 {}", token("a"), token("a")), "already"),
            (
                format!("a 12 {}\nb 5 {}", token("a"), token("b")),
                "add up to 17",
            ),
            (
                format!("a 4 {} 51.161.161.231", token("a")),
                "optionally a source address and a HELO name",
            ),
            (
                format!("a 4 {} 10.0.0.1 verify.example", token("a")),
                "public IPv4",
            ),
            (
                format!("a 4 {} not-an-ip verify.example", token("a")),
                "a source is an IPv4 address",
            ),
            (
                format!("a 4 {} 51.161.161.231 not_a_name!", token("a")),
                "HELO must be a DNS name",
            ),
        ] {
            let error = callers(&keys).err().unwrap();
            assert!(error.contains(problem), "{keys:?}: {error}");
            assert!(!error.contains(&token("a")), "{error}");
        }
    }

    #[test]
    fn said_joins_the_replys_lines_printable_and_cut_at_a_word() {
        let mut gmail = Reply::new(
            550,
            "5.1.1 The email account that you tried to reach does not exist. Please try",
        );
        gmail
            .lines
            .push("5.1.1 double-checking the recipient's email address".to_owned());
        assert_eq!(
            said(&gmail).as_deref(),
            Some(
                "550 5.1.1 The email account that you tried to reach does not exist. Please try double-checking the recipient's email address"
            )
        );
        let noisy = Reply::new(250, "2.1.5 OK \u{7}x\tthere");
        assert_eq!(said(&noisy).as_deref(), Some("250 2.1.5 OK xthere"));
        let long = Reply::new(550, "5.1.1 ".to_owned() + &"word ".repeat(80));
        let cut = said(&long).unwrap();
        assert!(cut.len() <= SAID_LIMIT && cut.ends_with("word"), "{cut}");
        assert!(Observation::new("timeout", None).said.is_none());
    }

    #[test]
    fn reserved_probe_destinations_are_refused() {
        for addr in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "198.18.0.1",
            "192.0.2.1",
            "224.0.0.1",
        ] {
            assert!(!public(addr.parse().unwrap()), "{addr}");
        }
    }
}

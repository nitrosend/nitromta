//! A private, envelope-only SMTP probe. It has no message or delivery queue.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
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
const DEADLINE: Duration = Duration::from_secs(10);
const COOLDOWN: Duration = Duration::from_secs(60);

pub struct Config<'a> {
    pub listen: SocketAddr,
    pub source: Ipv4Addr,
    pub helo: &'a str,
    pub sender: &'a str,
    pub token_file: &'a Path,
}

struct Probe {
    source: SocketAddr,
    helo: String,
    sender: Address,
    auth_key: Key,
    auth: Tag,
    tls: TlsConnector,
    cooling: Mutex<HashMap<String, Instant>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    recipient: String,
    host: String,
    ip: Ipv4Addr,
}

#[derive(Serialize)]
struct Observation {
    stage: &'static str,
    code: Option<u16>,
    enhanced_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient_failure: Option<&'static str>,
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
    if !public(config.source) {
        return Err("the probe source must be a public IPv4 address".into());
    }
    DnsName::try_from(config.helo).map_err(|_| "the probe HELO must be a DNS name")?;
    let sender =
        Address::parse(config.sender).map_err(|e| format!("probe envelope sender: {e}"))?;
    let token = std::fs::read_to_string(config.token_file)
        .map_err(|e| format!("reading probe token file: {e}"))?;
    let token = token.trim();
    if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the probe token must be 32 to 256 printable ASCII characters".into());
    }
    let auth_key = Key::new(HMAC_SHA256, token.as_bytes());
    let auth = hmac::sign(&auth_key, format!("Bearer {token}").as_bytes());
    let probe = Arc::new(Probe {
        source: SocketAddr::from((config.source, 0)),
        helo: config.helo.to_owned(),
        sender,
        auth_key,
        auth,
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
    // Refuse startup if the configured egress is absent.
    crate::delivery::socket(probe.source.ip(), Some(probe.source))?;
    let listener = TcpListener::bind(listen).await?;
    let limit = Arc::new(Semaphore::new(CONNECTIONS));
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
    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        if request.method() != Method::POST || request.uri().path() != "/v1/probes" {
            return response(StatusCode::NOT_FOUND, &());
        }
        let authorized = request
            .headers()
            .get(header::AUTHORIZATION)
            .is_some_and(|header| {
                hmac::verify(&self.auth_key, header.as_bytes(), self.auth.as_ref()).is_ok()
            });
        if !authorized {
            return response(StatusCode::UNAUTHORIZED, &());
        }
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
        let now = Instant::now();
        {
            let mut cooling = self
                .cooling
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cooling.retain(|_, expires| *expires > now);
            if cooling.contains_key(&target.host) {
                return response(StatusCode::OK, &Observation::new("cooldown", None));
            }
        }

        let mut result = tokio::time::timeout(
            DEADLINE,
            self.observe(&recipient, host, SocketAddr::from((target.ip, 25))),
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
            let mut cooling = self
                .cooling
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cooling.len() < 4096 {
                cooling.insert(target.host, Instant::now() + COOLDOWN);
            }
        }
        response(StatusCode::OK, &result)
    }

    async fn observe(
        &self,
        to: &Address,
        host: DnsName<'static>,
        remote: SocketAddr,
    ) -> Observation {
        let Ok(socket) = crate::delivery::socket(remote.ip(), Some(self.source)) else {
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
        let ehlo = format!("EHLO {}\r\n", self.helo);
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
        envelope(BufReader::new(stream), &ehlo, &self.sender, to, &mx).await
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
            assert!(!json.to_string().contains(text));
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
        let auth_key = Key::new(HMAC_SHA256, b"fixture secret");
        let probe = Probe {
            source: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            helo: "probe.example".to_owned(),
            sender: Address::parse("probe@probe.example").unwrap(),
            auth: hmac::sign(&auth_key, b"fixture auth"),
            auth_key,
            tls: TlsConnector::from(crate::tls::verified(roots).unwrap()),
            cooling: Mutex::default(),
        };
        let result = tokio::time::timeout(
            DEADLINE,
            probe.observe(
                &Address::parse("missing@test.example").unwrap(),
                DnsName::try_from("mx.example").unwrap(),
                address,
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            (result.stage, result.code, result.enhanced_code.as_deref()),
            ("rcpt_to", Some(550), Some("5.1.1"))
        );
        server.await.unwrap();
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

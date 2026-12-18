//! A single, opt-in LAN remote for Jackfruit. Only the GPUI task can dispatch player commands.
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, ensure};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cli::commands::{Item, Kind, PlaybackCommand, QueueCommand, Request};
use cli::wire::{Current, QueueEntry, QueueSnapshot, Reply, Track};
use gpui::{Context, Task};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::ServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::{Io, Sonora};

const LIFETIME: Duration = Duration::from_secs(300);

/// Lifecycle state of the Jackfruit LAN pairing session.
#[derive(Default)]
pub enum JackfruitStatus {
    #[default]
    Off,
    Starting,
    Pairing(String),
    Paired,
    Expired,
    Failed,
}

/// Manages a single-phone HTTPS pairing and remote-control session over the LAN.
#[derive(Default)]
pub struct Jackfruit {
    pub status: JackfruitStatus,
    session: Option<Task<()>>,
}

enum Event {
    Ready(String),
    Paired,
    Expired,
    Snapshot(oneshot::Sender<Value>),
    Audio(oneshot::Sender<Option<music::Spectrum>>),
    Command(Request, oneshot::Sender<Reply>),
    Failed,
}

impl Jackfruit {
    /// Starts a new pairing session, or stops and revokes the current one.
    pub fn toggle(&mut self, cx: &mut Context<Self>) {
        if matches!(
            self.status,
            JackfruitStatus::Starting | JackfruitStatus::Pairing(_) | JackfruitStatus::Paired
        ) {
            self.session = None;
            self.status = JackfruitStatus::Off;
        } else {
            self.start(cx);
        }
        cx.notify();
    }

    fn start(&mut self, cx: &mut Context<Self>) {
        self.status = JackfruitStatus::Starting;
        let (events, mut receiver) = mpsc::channel(16);
        let server = Io::global(cx).spawn(async move {
            tokio::select! {
                _ = events.closed() => (),
                result = serve(events.clone()) => {
                    if let Err(error) = result {
                        log::warn!("jackfruit: {error:#}");
                        events.send(Event::Failed).await.ok();
                    }
                }
            }
        });
        self.session = Some(cx.spawn(async move |this, cx| {
            while let Some(event) = receiver.recv().await {
                let terminal = matches!(event, Event::Failed | Event::Expired);
                if this
                    .update(cx, |this, cx| {
                        match event {
                            Event::Ready(qr) => this.status = JackfruitStatus::Pairing(qr),
                            Event::Paired => this.status = JackfruitStatus::Paired,
                            Event::Expired => this.status = JackfruitStatus::Expired,
                            Event::Failed => this.status = JackfruitStatus::Failed,
                            Event::Audio(reply) => {
                                let playback = Sonora::global(cx).playback.read(cx);
                                reply.send(playback.spectrum(cx)).ok();
                                return;
                            }
                            Event::Snapshot(reply) => {
                                let control = Sonora::global(cx).control.read(cx);
                                let (current, queue) = control.remote_state(cx);
                                let mut state = snapshot(current, queue);
                                state["audio"] = json!(
                                    Sonora::global(cx).playback.read(cx).spectrum(cx).is_some()
                                );
                                reply.send(state).ok();
                                return;
                            }
                            Event::Command(request, reply) => {
                                if !reply.is_closed() {
                                    Sonora::global(cx)
                                        .control
                                        .clone()
                                        .update(cx, |control, cx| {
                                            control.answer(request, reply, cx)
                                        });
                                }
                                return;
                            }
                        }
                        cx.notify();
                    })
                    .is_err()
                    || terminal
                {
                    break;
                }
            }
            server.abort();
        }));
    }
}

fn snapshot(current: Option<Current>, queue: QueueSnapshot) -> Value {
    let track = |item: Track| json!({"title": item.title, "artists": item.artists});
    let row = |entry: QueueEntry| {
        let mut item = track(entry.track);
        item["uid"] = json!(entry.uid);
        item
    };
    json!({
        "current": current.map(|now| json!({
            "state": now.state,
            "uid": queue.current.and_then(|entry| entry.uid),
            "position": now.position,
            "duration": now.track.duration,
            "track": track(now.track),
        })),
        "previous": queue.previous.into_iter().map(row).collect::<Vec<_>>(),
        "upcoming": queue.upcoming.into_iter().map(row).collect::<Vec<_>>(),
        "truncated": queue.truncated,
    })
}

struct Remote {
    events: mpsc::Sender<Event>,
    code: String,
    token: String,
    deadline: Instant,
    paired: tokio::sync::OnceCell<()>,
}

impl Remote {
    fn authorize(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        let supplied = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if self.paired.initialized() && supplied == Some(self.token.as_str()) {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }

    fn send(&self, event: Event) -> Result<(), StatusCode> {
        self.events
            .try_send(event)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

#[derive(Deserialize)]
struct Pair {
    code: String,
}

async fn pair(
    State(remote): State<Arc<Remote>>,
    Json(input): Json<Pair>,
) -> Result<Json<Value>, StatusCode> {
    if input.code != remote.code
        || Instant::now() >= remote.deadline
        || remote.paired.set(()).is_err()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    remote.send(Event::Paired)?;
    Ok(Json(json!({"token": remote.token})))
}

async fn state(
    State(remote): State<Arc<Remote>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    remote.authorize(&headers)?;
    let (tx, rx) = oneshot::channel();
    remote.send(Event::Snapshot(tx))?;
    rx.await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

fn wav_header(rate: u32) -> Vec<u8> {
    // Live PCM has no known end. A reconnect starts a new RIFF stream.
    let mut bytes = b"RIFF\xff\xff\xff\xffWAVEfmt \x10\0\0\0\x01\0\x02\0".to_vec();
    bytes.extend_from_slice(&rate.to_le_bytes());
    bytes.extend_from_slice(&(rate * 4).to_le_bytes());
    bytes.extend_from_slice(b"\x04\0\x10\0data\xff\xff\xff\xff");
    bytes
}

async fn audio(
    State(remote): State<Arc<Remote>>,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    remote.authorize(&headers)?;
    let (tx, rx) = oneshot::channel();
    remote.send(Event::Audio(tx))?;
    let reader = timeout(Duration::from_secs(3), rx)
        .await
        .ok()
        .and_then(|answer| answer.ok())
        .flatten()
        .and_then(|spectrum| spectrum.pcm())
        .ok_or(StatusCode::CONFLICT)?;
    let stream = futures::stream::unfold(
        (reader, remote, true),
        |(mut reader, remote, first)| async move {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !remote.events.is_closed() && Instant::now() < deadline {
                let (rate, data) = reader.read()?;
                if !data.is_empty() {
                    let chunk = if first {
                        [wav_header(rate), data].concat()
                    } else {
                        data
                    };
                    return Some((Ok::<_, std::io::Error>(chunk), (reader, remote, false)));
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            None
        },
    );
    Ok((
        [
            (header::CONTENT_TYPE, "audio/wav"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(stream),
    ))
}

#[derive(Deserialize)]
struct Command {
    name: String,
    uid: Option<String>,
    position: Option<u32>,
    query: Option<String>,
    #[serde(default)]
    local: bool,
}

impl Command {
    fn request(self) -> Result<Request, StatusCode> {
        let play = Request::Playback;
        Ok(match self.name.as_str() {
            "play" => play(PlaybackCommand::Play),
            "pause" => play(PlaybackCommand::Pause),
            "next" => play(PlaybackCommand::Next),
            "previous" => play(PlaybackCommand::Previous),
            "select" | "seek" => {
                let uid = self
                    .uid
                    .filter(|id| !id.is_empty())
                    .ok_or(StatusCode::BAD_REQUEST)?;
                Request::Queue(match self.name.as_str() {
                    "select" => QueueCommand::Select { uid },
                    _ => QueueCommand::Seek {
                        uid,
                        position: self.position.ok_or(StatusCode::BAD_REQUEST)?.into(),
                    },
                })
            }
            "add" | "play-next" => {
                let query = self.query.as_deref().unwrap_or_default().trim();
                if query.is_empty()
                    || query.chars().count() > 160
                    || query.chars().any(char::is_control)
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let text = query.to_owned();
                let kind = Kind::Song;
                let item = match self.local {
                    true => Item::Local { text, kind },
                    false => Item::Search { text, kind },
                };
                Request::Queue(match self.name == "add" {
                    true => QueueCommand::Add(vec![item]),
                    false => QueueCommand::PlayNext(vec![item]),
                })
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        })
    }
}

async fn command(
    State(remote): State<Arc<Remote>>,
    headers: HeaderMap,
    Json(input): Json<Command>,
) -> Result<Json<Value>, StatusCode> {
    remote.authorize(&headers)?;
    let (tx, rx) = oneshot::channel();
    remote.send(Event::Command(input.request()?, tx))?;
    match timeout(Duration::from_secs(15), rx).await {
        Ok(Ok(Reply::Done)) => Ok(Json(json!({}))),
        Ok(Ok(Reply::Failed(_))) => Err(StatusCode::UNPROCESSABLE_ENTITY),
        _ => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn secret() -> Result<String> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

async fn serve(events: mpsc::Sender<Event>) -> Result<()> {
    // UDP connect asks the OS for the preferred interface without sending a packet.
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).await?;
    let ip = probe.local_addr()?.ip();
    ensure!(!ip.is_unspecified() && !ip.is_loopback(), "no LAN address");
    let identity = rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
    listen(events, ip, identity).await
}

async fn listen(
    events: mpsc::Sender<Event>,
    ip: std::net::IpAddr,
    identity: rcgen::CertifiedKey<rcgen::KeyPair>,
) -> Result<()> {
    let socket = TcpListener::bind((ip, 0)).await?;
    let address = socket.local_addr()?;
    let cert = identity.cert.der().clone();
    let fingerprint: String = Sha256::digest(&cert)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    let listener = SecureListener(socket, TlsAcceptor::from(Arc::new(config)));
    let remote = Arc::new(Remote {
        events: events.clone(),
        code: secret()?,
        token: secret()?,
        deadline: Instant::now() + LIFETIME,
        paired: tokio::sync::OnceCell::new(),
    });
    let qr = format!(
        "jackfruit:1:{ip}:{}:{fingerprint}:{}",
        address.port(),
        remote.code
    );
    events.send(Event::Ready(qr)).await.ok();
    let router = Router::new()
        .route("/v1/pair", post(pair))
        .route("/v1/state", get(state))
        .route("/v1/audio.wav", get(audio))
        .route("/v1/command", post(command))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(remote.clone());
    let server = axum::serve(listener, router).into_future();
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => result?,
        _ = tokio::time::sleep_until(remote.deadline) => {
            if remote.paired.initialized() {
                server.await?;
            } else {
                events.send(Event::Expired).await.ok();
            }
        }
    }
    Ok(())
}

struct SecureListener(TcpListener, TlsAcceptor);

impl axum::serve::Listener for SecureListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, address) = axum::serve::Listener::accept(&mut self.0).await;
            if let Ok(Ok(stream)) = timeout(Duration::from_secs(3), self.1.accept(stream)).await {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn android_can_pair_and_read_the_queue_over_tls() {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let (tx, mut rx) = mpsc::channel(4);
        let ip = Ipv4Addr::LOCALHOST;
        let identity = rcgen::generate_simple_self_signed(vec![ip.to_string()]).unwrap();
        let trusted = reqwest::Certificate::from_der(identity.cert.der()).unwrap();
        let server = tokio::spawn(listen(tx, ip.into(), identity));
        let Some(Event::Ready(qr)) = rx.recv().await else {
            panic!("missing QR")
        };
        let parts = qr.split(':').collect::<Vec<_>>();
        assert_eq!(&parts[..3], &["jackfruit", "1", "127.0.0.1"]);
        assert_eq!(parts[4].len(), 64);
        assert_eq!(parts[5].len(), 43);
        let root = format!("https://{}:{}/v1", parts[2], parts[3]);
        let client = reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only([trusted])
            .tls_info(true)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let response = client.get(format!("{root}/state")).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let info = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .unwrap();
        let hash = Sha256::digest(info.peer_certificate().unwrap());
        assert_eq!(
            parts[4],
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let denied = client
            .get(format!("{root}/audio.wav"))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        let paired: Value = client
            .post(format!("{root}/pair"))
            .json(&json!({"code": parts[5]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(matches!(rx.recv().await, Some(Event::Paired)));
        let player = tokio::spawn(async move {
            if let Some(Event::Snapshot(reply)) = rx.recv().await {
                reply
                    .send(snapshot(None, QueueSnapshot::default()))
                    .unwrap();
            }
            if let Some(Event::Audio(reply)) = rx.recv().await {
                let spectrum = music::Spectrum::new();
                let mut tap = spectrum.attach();
                tap.format(48000, 2);
                reply.send(Some(spectrum)).ok();
                for _ in 0..20 {
                    tap.push_pcm(0, 0.5);
                    tap.push_pcm(1, -0.5);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        });
        let state: Value = client
            .get(format!("{root}/state"))
            .bearer_auth(paired["token"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            state,
            json!({"current": null, "previous": [], "upcoming": [], "truncated": false})
        );
        let mut audio = client
            .get(format!("{root}/audio.wav"))
            .bearer_auth(paired["token"].as_str().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(audio.status(), StatusCode::OK);
        let chunk = audio.chunk().await.unwrap().unwrap();
        assert_eq!(&chunk[..44], wav_header(48000));
        assert_eq!(&chunk[44..48], &[0, 64, 0, 192]);
        player.await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn pairing_is_single_use_and_commands_require_the_issued_token() {
        let (events, mut receiver) = mpsc::channel(4);
        let remote = Arc::new(Remote {
            events,
            code: secret().unwrap(),
            token: secret().unwrap(),
            deadline: Instant::now() + LIFETIME,
            paired: tokio::sync::OnceCell::new(),
        });
        let mut headers = HeaderMap::new();
        assert_eq!(remote.authorize(&headers), Err(StatusCode::UNAUTHORIZED));
        let scan = || {
            pair(
                State(remote.clone()),
                Json(Pair {
                    code: remote.code.clone(),
                }),
            )
        };
        let issued = scan().await.unwrap();
        assert!(matches!(receiver.recv().await, Some(Event::Paired)));
        assert_eq!(scan().await.unwrap_err(), StatusCode::FORBIDDEN);
        assert!(remote.authorize(&headers).is_err());
        let token = issued.0["token"].as_str().unwrap();
        assert_eq!(token.len(), 43);
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        remote.authorize(&headers).unwrap();
        drop(receiver);
        assert!(state(State(remote), headers).await.is_err());
    }

    #[test]
    fn remote_only_accepts_playback_and_song_searches() {
        let input = |body| serde_json::from_value::<Command>(body).unwrap().request();
        assert_eq!(
            input(json!({"name":"next"})).unwrap(),
            Request::Playback(PlaybackCommand::Next)
        );
        assert!(input(json!({"name":"provider"})).is_err());
        assert!(input(json!({"name":"select"})).is_err());
        assert!(input(json!({"name":"seek","uid":"row-3"})).is_err());
        assert_eq!(
            input(json!({"name":"seek","uid":"row-3","position":0})).unwrap(),
            Request::Queue(QueueCommand::Seek {
                uid: "row-3".into(),
                position: 0
            })
        );
        assert_eq!(
            input(json!({"name":"select","uid":"row-3"})).unwrap(),
            Request::Queue(QueueCommand::Select {
                uid: "row-3".into()
            })
        );
        assert!(input(json!({"name":"add","query":" "})).is_err());
        let queued = input(json!({"name":"play-next","query":"song","local":true})).unwrap();
        assert_eq!(
            queued,
            Request::Queue(QueueCommand::PlayNext(vec![Item::Local {
                text: "song".into(),
                kind: Kind::Song
            }]))
        );
    }
}

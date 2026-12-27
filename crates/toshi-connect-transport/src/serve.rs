//! Serving a router on a connection the caller accepted.
//!
//! A transport that accepts its own connections — a Unix socket whose peer it checks, or a TCP port it holds
//! to the loopback interface — cannot use `connectrpc`'s `Server`, which binds a `TcpListener` of its own. It
//! reaches the connection layer here instead: `serve_connection` speaks HTTP/1.1 and HTTP/2 (with prior
//! knowledge) on an accepted stream, and `serve_connection_until` drains that connection when the transport stops.
//!
//! Serving both HTTP/1.1 and HTTP/2 lets gRPC clients use HTTP/2 while Connect-JSON clients on HTTP/1.1
//! (including Bun, Node, Python, and `curl --unix-socket`) reach the same Unix socket with `header_read_timeout`
//! protection.
//!
//! A transport that also answers plain HTTP beside the Connect service — inbound posts under a path prefix,
//! which a sender makes with no Connect framing — serves its whole TCP listener through [`serve_listener`]
//! instead: HTTP/1.1 and HTTP/2 on each connection, each request handed either to the [`Beside`] handler that
//! claims its path or to the Connect service.

use std::borrow::Cow;
use std::future::Future;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use connectrpc::{ConnectRpcBody, ConnectRpcService, Dispatcher};
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// How long an accepted connection has to send a request's head before it is closed.
const CONNECTION_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Interval between HTTP/2 keepalive pings on network (TCP) connections.
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Timeout waiting for an HTTP/2 keepalive ping acknowledgement on network (TCP) connections.
/// Generous enough to tolerate heavy CPU saturation on loopback builds while still reaping dead TCP peers.
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(60);

// Fixed receive budgets for both directions. Do not enable adaptive
// windows: h2#975 can stall a multiplexed connection (also hyper#4211 and hyper#4302).
const HTTP2_TCP_STREAM_WINDOW: u32 = 512 * 1024;
const HTTP2_TCP_CONNECTION_WINDOW: u32 = 2 * 1024 * 1024;
const HTTP2_TCP_MAX_FRAME: u32 = 16 * 1024;
const HTTP2_LOCAL_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const HTTP2_LOCAL_CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
const HTTP2_LOCAL_MAX_FRAME: u32 = 64 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct Http2Budget {
    pub(crate) stream_window: u32,
    pub(crate) connection_window: u32,
    pub(crate) max_frame: u32,
}

impl Http2Budget {
    pub(crate) const TCP: Self = Self {
        stream_window: HTTP2_TCP_STREAM_WINDOW,
        connection_window: HTTP2_TCP_CONNECTION_WINDOW,
        max_frame: HTTP2_TCP_MAX_FRAME,
    };
    pub(crate) const LOCAL: Self = Self {
        stream_window: HTTP2_LOCAL_STREAM_WINDOW,
        connection_window: HTTP2_LOCAL_CONNECTION_WINDOW,
        max_frame: HTTP2_LOCAL_MAX_FRAME,
    };
}

pub(crate) const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 256;
pub(crate) const HTTP2_MAX_HEADER_LIST: u32 = 16 * 1024;
pub(crate) const HTTP2_MAX_PENDING_ACCEPT_RESETS: usize = 20;
pub(crate) const HTTP2_MAX_LOCAL_ERROR_RESETS: usize = 1024;

/// HTTP/2 cleartext prior-knowledge preface sniffed by hyper's `auto::Builder`.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Async IO wrapper enforcing a cumulative timeout around initial version sniffing before HTTP/1
/// `header_read_timeout` or HTTP/2 framing engages. Once either the full HTTP/2 preface arrives, a byte
/// diverges from the preface (handing off to HTTP/1), or EOF occurs, this wrapper steps out of the way.
struct PreSniffTimeoutIo<IO> {
    inner: IO,
    matched: usize,
    done: bool,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl<IO> PreSniffTimeoutIo<IO> {
    fn new(inner: IO, timeout: Duration) -> Self {
        Self {
            inner,
            matched: 0,
            done: false,
            deadline: Box::pin(tokio::time::sleep(timeout)),
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PreSniffTimeoutIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.done {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after == before {
                    self.done = true;
                } else {
                    for &byte in &buf.filled()[before..after] {
                        if self.matched < H2_PREFACE.len() && byte == H2_PREFACE[self.matched] {
                            self.matched += 1;
                            if self.matched == H2_PREFACE.len() {
                                self.done = true;
                                break;
                            }
                        } else {
                            self.done = true;
                            break;
                        }
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                if self.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "pre-sniff connection preface timed out",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PreSniffTimeoutIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Error returned when serving an accepted HTTP/1.1 or HTTP/2 connection ends.
pub type ConnectionError = Box<dyn std::error::Error + Send + Sync>;

/// Serves `service` on `io` until the client closes the connection.
///
/// Supports both HTTP/1.1 (with keep-alive and a header read timeout) and HTTP/2 with prior knowledge.
///
/// # Errors
///
/// Whatever hyper's auto connection future returns for the stream.
pub async fn serve_connection<D, IO>(
    io: IO,
    service: ConnectRpcService<D>,
) -> Result<(), ConnectionError>
where
    D: Dispatcher,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let builder = auto_builder();
    let io = PreSniffTimeoutIo::new(io, CONNECTION_HEADER_READ_TIMEOUT);
    builder
        .serve_connection(TokioIo::new(io), TowerToHyperService::new(service))
        .await
}

/// HTTP/2 keepalive probe interval and acknowledgement timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepAlive {
    /// Interval between HTTP/2 PING frames when the connection is idle or silent.
    pub interval: Duration,
    /// Maximum wait for a PING ACK before closing the connection.
    pub timeout: Duration,
}

/// Serves `service` on `io`, and drains it when `shutdown` resolves.
///
/// Supports both HTTP/1.1 (with keep-alive and a header read timeout) and HTTP/2 with prior knowledge.
/// A drain lets the calls in flight finish and stops the client from opening another: hyper sends
/// `GOAWAY` (HTTP/2) or closes after the in-flight response (HTTP/1.1). A call that never ends still holds its
/// connection, so the caller bounds the wait and drops the connection when its grace runs out.
///
/// # Errors
///
/// Whatever hyper's auto connection future returns for the stream.
pub async fn serve_connection_until<D, IO, F>(
    io: IO,
    service: ConnectRpcService<D>,
    shutdown: F,
) -> Result<(), ConnectionError>
where
    D: Dispatcher,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = ()>,
{
    serve_connection_with_keepalive_until(
        io,
        service,
        Some(KeepAlive {
            interval: HTTP2_KEEP_ALIVE_INTERVAL,
            timeout: HTTP2_KEEP_ALIVE_TIMEOUT,
        }),
        shutdown,
    )
    .await
}

/// Serves `service` on a local IPC stream (such as a Unix domain socket), and drains it when `shutdown` resolves.
///
/// Retains the same pre-sniff/header-read timeouts, concurrent-stream cap, and graceful shutdown drain as
/// [`serve_connection_until`], but disables HTTP/2 keepalive ping timeouts: on local Unix sockets the OS kernel
/// delivers EOF/EPIPE immediately when a peer exits, so a CPU-starved silent peer cannot trigger a false-positive
/// mid-turn disconnect.
///
/// # Errors
///
/// Whatever hyper's auto connection future returns for the stream.
pub async fn serve_local_connection_until<D, IO, F>(
    io: IO,
    service: ConnectRpcService<D>,
    shutdown: F,
) -> Result<(), ConnectionError>
where
    D: Dispatcher,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = ()>,
{
    serve_with_budget(io, service, Http2Budget::LOCAL, None, shutdown).await
}

/// Serves `service` on `io` with an explicit HTTP/2 [`KeepAlive`] policy (`None` disables HTTP/2 PING teardown),
/// draining when `shutdown` resolves.
///
/// # Errors
///
/// Whatever hyper's auto connection future returns for the stream.
pub async fn serve_connection_with_keepalive_until<D, IO, F>(
    io: IO,
    service: ConnectRpcService<D>,
    keep_alive: Option<KeepAlive>,
    shutdown: F,
) -> Result<(), ConnectionError>
where
    D: Dispatcher,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = ()>,
{
    serve_with_budget(io, service, Http2Budget::TCP, keep_alive, shutdown).await
}

async fn serve_with_budget<D, IO, F>(
    io: IO,
    service: ConnectRpcService<D>,
    budget: Http2Budget,
    keep_alive: Option<KeepAlive>,
    shutdown: F,
) -> Result<(), ConnectionError>
where
    D: Dispatcher,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = ()>,
{
    let builder =
        configure_builder_with_keepalive(CONNECTION_HEADER_READ_TIMEOUT, budget, keep_alive);
    let io = PreSniffTimeoutIo::new(io, CONNECTION_HEADER_READ_TIMEOUT);
    let connection = builder.serve_connection(TokioIo::new(io), TowerToHyperService::new(service));
    tokio::pin!(connection);
    tokio::select! {
        result = connection.as_mut() => result,
        () = shutdown => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    }
}

/// An HTTP/1.1 + HTTP/2 auto builder with header-read, keepalive, and concurrent-stream bounds.
fn auto_builder() -> AutoBuilder<TokioExecutor> {
    configure_builder(CONNECTION_HEADER_READ_TIMEOUT)
}

fn configure_builder(header_read_timeout: Duration) -> AutoBuilder<TokioExecutor> {
    configure_builder_with_keepalive(
        header_read_timeout,
        Http2Budget::TCP,
        Some(KeepAlive {
            interval: HTTP2_KEEP_ALIVE_INTERVAL,
            timeout: HTTP2_KEEP_ALIVE_TIMEOUT,
        }),
    )
}

fn configure_builder_with_keepalive(
    header_read_timeout: Duration,
    budget: Http2Budget,
    http2_keepalive: Option<KeepAlive>,
) -> AutoBuilder<TokioExecutor> {
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .keep_alive(true)
        .header_read_timeout(header_read_timeout);
    let mut h2 = builder.http2();
    // This side advertises credit for request DATA (client -> server).
    h2.timer(TokioTimer::new())
        .initial_stream_window_size(budget.stream_window)
        .initial_connection_window_size(budget.connection_window)
        .max_frame_size(budget.max_frame)
        .max_concurrent_streams(Some(HTTP2_MAX_CONCURRENT_STREAMS))
        .max_header_list_size(HTTP2_MAX_HEADER_LIST)
        .max_pending_accept_reset_streams(HTTP2_MAX_PENDING_ACCEPT_RESETS)
        .max_local_error_reset_streams(HTTP2_MAX_LOCAL_ERROR_RESETS);
    if let Some(keep_alive) = http2_keepalive {
        h2.keep_alive_interval(Some(keep_alive.interval))
            .keep_alive_timeout(keep_alive.timeout);
    }
    builder
}

/// A plain HTTP answer, as a [`Beside`] handler gives it.
pub type Answer = Pin<Box<dyn Future<Output = Response<Bytes>> + Send + 'static>>;

/// A byte stream both ways, as an upgraded connection is once HTTP has handed it over.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// An HTTP/1.1 connection after its `101 Switching Protocols`: the raw stream, which speaks HTTP no more.
pub type UpgradedIo = Box<dyn AsyncReadWrite>;

/// What takes an upgraded connection over ([`Beside::upgrade`]). It runs on the serving runtime, so it must not
/// block: it hands the stream to a task or a thread of its own.
pub type UpgradeHandler = Box<dyn FnOnce(UpgradedIo) + Send + 'static>;

/// An accepted HTTP/1.1 protocol upgrade: the protocol token expected in the request's `Upgrade`
/// header (and echoed in the `101 Switching Protocols` response) plus the handler that receives
/// the raw stream once the switch completes.
pub struct Upgrade {
    token: Cow<'static, str>,
    handler: UpgradeHandler,
}

impl Upgrade {
    /// Creates an upgrade for protocol `token` handled by `handler`.
    ///
    /// Before switching protocols, the server verifies that the request contains `Connection: upgrade`
    /// and an `Upgrade` token matching `token` (case-insensitive comma-separated token matching).
    /// Mismatched requests are rejected with `426 Upgrade Required` and `handler` is not invoked.
    pub fn new(token: impl Into<Cow<'static, str>>, handler: UpgradeHandler) -> Self {
        Self {
            token: token.into(),
            handler,
        }
    }

    /// Returns the protocol token for this upgrade.
    pub fn token(&self) -> &str {
        &self.token
    }
}

/// Returns whether `head` is an HTTP `GET` request carrying both `Connection: upgrade` and an
/// `Upgrade` header token matching `token` (case-insensitive comma-separated matching).
///
/// An empty `token` never matches.
pub fn requests_upgrade(head: &http::request::Parts, token: &str) -> bool {
    !token.is_empty()
        && head.method == http::Method::GET
        && has_token(&head.headers, &header::UPGRADE, token)
        && has_token(&head.headers, &header::CONNECTION, "upgrade")
}

fn has_token(headers: &http::HeaderMap, name: &header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

/// The requests a transport answers itself beside the Connect service, such as inbound posts under a path prefix.
pub trait Beside: Send + Sync + 'static {
    /// Whether this handler, rather than the Connect service, answers a request for `path`.
    fn claims(&self, path: &str) -> bool;

    /// What to do with a claimed request once its head is read: `Ok` with the most body bytes to read before
    /// [`Beside::answer`] is called, or `Err` with the answer to send without reading the body at all.
    ///
    /// # Errors
    ///
    /// The answer to send at once, such as a refused method.
    fn admit(&self, head: &http::request::Parts) -> Result<usize, Box<Response<Bytes>>>;

    /// The answer to a claimed request whose body was read whole, within the cap [`Beside::admit`] named.
    fn answer(&self, head: http::request::Parts, body: Bytes) -> Answer;

    /// Whether this handler takes an HTTP/1.1 `GET` over as an upgraded stream: `Some` with the [`Upgrade`]
    /// naming the expected protocol token and stream handler, `None` to route the request as any other.
    /// It is asked before [`Beside::claims`]. The default takes none.
    fn upgrade(&self, _head: &http::request::Parts) -> Option<Upgrade> {
        None
    }

    /// Inspect or short-circuit a non-claimed (Connect RPC) request before it reaches the Connect service.
    fn intercept(&self, _head: &http::request::Parts) -> Option<Response<Bytes>> {
        None
    }
}

/// Maximum connections served by [`serve_listener`]: at most 128 MiB of HTTP/2 receive credit.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// How [`serve_listener`] holds its connections.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// How long a connection has to send a request's head, and to start its first request.
    pub header_read_timeout: Duration,
    /// How long a connection with no request open is kept.
    pub connection_idle: Duration,
    /// How long a claimed request's body may take to arrive before it is refused `408`.
    pub body_read_timeout: Duration,
}

/// Serves `service`, with `beside` taking the requests it claims, on every connection `listener` accepts, until
/// `shutdown` resolves. Then it stops accepting, drains each open connection — the calls in flight finish, and no
/// new one is taken — and returns once all have ended. A call that never ends holds this future, so the caller
/// bounds the wait and drops it when its grace runs out.
///
/// At [`DEFAULT_MAX_CONNECTIONS`] new connections wait in the socket backlog until a task exits.
/// A handler that panics is answered `500`, its connection kept.
///
/// # Errors
///
/// The listener's accept error, when it is not one a busy socket recovers from.
pub async fn serve_listener<D, F>(
    listener: TcpListener,
    service: ConnectRpcService<D>,
    beside: Arc<dyn Beside>,
    settings: Settings,
    shutdown: F,
) -> std::io::Result<()>
where
    D: Dispatcher,
    F: Future<Output = ()>,
{
    let (stopping, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    let failed = loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break None,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept(), if connections.len() < DEFAULT_MAX_CONNECTIONS => match accepted {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    let connection = Routed { service: service.clone(), beside: Arc::clone(&beside), settings };
                    connections.spawn(serve_routed(stream, peer, connection, settings, stopped.clone()));
                }
                Err(error) if transient(&error) => {}
                Err(error) => break Some(error),
            },
        }
    };
    drop(listener);
    let _ = stopping.send(true);
    while connections.join_next().await.is_some() {}
    failed.map_or(Ok(()), Err)
}

/// An accept error a busy or briefly short socket recovers from, after which the listener keeps accepting.
fn transient(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
    ) || matches!(error.raw_os_error(), Some(code) if code == 23 || code == 24)
}

/// One connection's requests, routed to `beside` or the Connect service.
struct Routed<D> {
    service: ConnectRpcService<D>,
    beside: Arc<dyn Beside>,
    settings: Settings,
}

/// What a connection's requests are doing, for its idle timer: how many are open, and how many have started.
#[derive(Default)]
struct Activity {
    open: AtomicUsize,
    started: AtomicU64,
}

/// Held while a request is open.
struct Open(Arc<Activity>);

impl Open {
    fn new(activity: &Arc<Activity>) -> Open {
        activity.open.fetch_add(1, Ordering::SeqCst);
        activity.started.fetch_add(1, Ordering::SeqCst);
        Open(Arc::clone(activity))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves one accepted stream until it ends: drained when the listener stops, and when it has no request open
/// for the idle time (or starts none within the head's read time).
async fn serve_routed<D>(
    stream: tokio::net::TcpStream,
    _peer: SocketAddr,
    routed: Routed<D>,
    settings: Settings,
    mut stopped: watch::Receiver<bool>,
) where
    D: Dispatcher,
{
    let activity = Arc::new(Activity::default());
    let routed = Arc::new(routed);
    let requests = Arc::clone(&activity);
    let svc = hyper::service::service_fn(move |request: Request<Incoming>| {
        let open = Open::new(&requests);
        let routed = Arc::clone(&routed);
        async move {
            let _open = open;
            Ok::<_, std::convert::Infallible>(CatchUnwind(Box::pin(routed.route(request))).await)
        }
    });
    let builder = configure_builder(settings.header_read_timeout);
    let stream = PreSniffTimeoutIo::new(stream, settings.header_read_timeout);
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
    tokio::pin!(connection);
    let mut draining = false;
    let mut seen = 0;
    let mut wait = settings.header_read_timeout;
    loop {
        let timer = tokio::time::sleep(wait);
        tokio::select! {
            _ = connection.as_mut() => return,
            _ = stopped.wait_for(|stopped| *stopped), if !draining => {
                connection.as_mut().graceful_shutdown();
                draining = true;
            }
            () = timer, if !draining => {
                let started = activity.started.load(Ordering::SeqCst);
                if activity.open.load(Ordering::SeqCst) == 0 && started == seen {
                    connection.as_mut().graceful_shutdown();
                    draining = true;
                }
                seen = started;
                wait = settings.connection_idle;
            }
        }
    }
}

impl<D: Dispatcher> Routed<D> {
    /// One request's answer: `beside`'s for a path it claims, the Connect service's for any other.
    async fn route(&self, mut request: Request<Incoming>) -> Response<RoutedBody> {
        // Propagate HTTP/2 `:authority` into `Host` for both Connect RPCs and beside handlers
        // (such as plain HTTP routes and webhooks) so downstream origin/Host checks always see it.
        if request.version() == http::Version::HTTP_2
            && !request.headers().contains_key(header::HOST)
            && let Some(authority) = request.uri().authority().map(|a| a.as_str().to_owned())
            && let Ok(val) = HeaderValue::from_str(&authority)
        {
            request.headers_mut().insert(header::HOST, val);
        }
        if request.version() == http::Version::HTTP_11 && request.method() == http::Method::GET {
            let (head, body) = request.into_parts();
            let upgrade = self.beside.upgrade(&head);
            let matched = upgrade
                .as_ref()
                .is_some_and(|u| requests_upgrade(&head, u.token()));
            request = Request::from_parts(head, body);
            if let Some(upgrade) = upgrade {
                return if matched {
                    switch(request, upgrade)
                } else {
                    let mut resp = status(StatusCode::UPGRADE_REQUIRED);
                    if let Ok(val) = HeaderValue::from_str(upgrade.token()) {
                        resp.headers_mut().insert(header::UPGRADE, val);
                    }
                    plain(resp)
                };
            }
        }
        if !self.beside.claims(request.uri().path()) {
            let (head, body) = request.into_parts();
            if let Some(answer) = self.beside.intercept(&head) {
                return plain(answer);
            }
            let request = Request::from_parts(head, body);
            let mut service = self.service.clone();
            let answer = tower_call(&mut service, request).await;
            return answer.map(RoutedBody::Rpc);
        }
        let (head, body) = request.into_parts();
        let cap = match self.beside.admit(&head) {
            Ok(cap) => cap,
            Err(answer) => return plain(*answer),
        };
        let declared = head
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if declared.is_some_and(|length| length > cap as u64) {
            return plain(status(StatusCode::PAYLOAD_TOO_LARGE));
        }
        let read =
            tokio::time::timeout(self.settings.body_read_timeout, read_capped(body, cap)).await;
        match read {
            Ok(Ok(body)) => plain(self.beside.answer(head, body).await),
            Ok(Err(Unread::TooLarge)) => plain(status(StatusCode::PAYLOAD_TOO_LARGE)),
            Ok(Err(Unread::Broken)) => plain(status(StatusCode::BAD_REQUEST)),
            Err(_) => plain(status(StatusCode::REQUEST_TIMEOUT)),
        }
    }
}

/// The `101 Switching Protocols` to an upgrade [`Beside::upgrade`] took: once it is sent, `upgrade.handler`
/// gets the stream on a task of its own. A connection that ends before the switch never reaches it.
fn switch(request: Request<Incoming>, upgrade: Upgrade) -> Response<RoutedBody> {
    let Ok(token) = HeaderValue::from_str(upgrade.token()) else {
        return plain(status(StatusCode::INTERNAL_SERVER_ERROR));
    };
    let handler = upgrade.handler;
    let upgrading = hyper::upgrade::on(request);
    tokio::spawn(async move {
        if let Ok(upgraded) = upgrading.await {
            handler(Box::new(TokioIo::new(upgraded)));
        }
    });
    let mut response = Response::new(RoutedBody::Plain(None));
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    response.headers_mut().insert(header::UPGRADE, token);
    response
}

/// The Connect service's answer to one request.
async fn tower_call<D: Dispatcher>(
    service: &mut ConnectRpcService<D>,
    request: Request<Incoming>,
) -> Response<ConnectRpcBody> {
    use hyper::service::Service;
    match TowerToHyperService::new(service.clone())
        .call(request)
        .await
    {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// A bodyless answer with `code`.
fn status(code: StatusCode) -> Response<Bytes> {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = code;
    response
}

/// A plain answer, its length stated.
fn plain(answer: Response<Bytes>) -> Response<RoutedBody> {
    let (mut head, body) = answer.into_parts();
    head.headers.remove(header::TRANSFER_ENCODING);
    head.headers
        .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    Response::from_parts(head, RoutedBody::Plain(Some(body)))
}

/// Why a claimed body wasn't read.
enum Unread {
    TooLarge,
    Broken,
}

/// The whole of `body`, refused once it passes `cap` bytes.
async fn read_capped(mut body: Incoming, cap: usize) -> Result<Bytes, Unread> {
    let mut read = BytesMut::new();
    loop {
        let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        match frame {
            None => return Ok(read.freeze()),
            Some(Err(_)) => return Err(Unread::Broken),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if read.len() + data.len() > cap {
                        return Err(Unread::TooLarge);
                    }
                    read.extend_from_slice(&data);
                }
            }
        }
    }
}

/// A routed answer's body: the Connect service's, or a plain one.
pub enum RoutedBody {
    /// The Connect service's body.
    Rpc(ConnectRpcBody),
    /// A plain body, sent in one frame.
    Plain(Option<Bytes>),
}

impl Body for RoutedBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.get_mut() {
            RoutedBody::Rpc(inner) => Pin::new(inner).poll_frame(cx),
            RoutedBody::Plain(bytes) => Poll::Ready(
                bytes
                    .take()
                    .filter(|b| !b.is_empty())
                    .map(|b| Ok(Frame::data(b))),
            ),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            RoutedBody::Rpc(inner) => inner.is_end_stream(),
            RoutedBody::Plain(bytes) => bytes.as_ref().is_none_or(Bytes::is_empty),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            RoutedBody::Rpc(inner) => inner.size_hint(),
            RoutedBody::Plain(bytes) => {
                SizeHint::with_exact(bytes.as_ref().map_or(0, |b| b.len() as u64))
            }
        }
    }
}

/// A request's answer, or `500` when its handler panics.
struct CatchUnwind<F>(Pin<Box<F>>);

impl<F: Future<Output = Response<RoutedBody>>> Future for CatchUnwind<F> {
    type Output = Response<RoutedBody>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = self.0.as_mut();
        match std::panic::catch_unwind(AssertUnwindSafe(move || inner.poll(cx))) {
            Ok(polled) => polled,
            Err(_) => Poll::Ready(plain(status(StatusCode::INTERNAL_SERVER_ERROR))),
        }
    }
}

#[cfg(test)]
mod h2_tests;

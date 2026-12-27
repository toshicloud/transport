//! Security regression tests for `toshi_connect_transport::serve` pre-sniff timeouts, HTTP/2
//! `:authority` propagation into `Host`, local IPC vs network HTTP/2 keepalive handling, and
//! custom HTTP/1.1 upgrade protocol token negotiation.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode};
use hyper::client::conn::http2 as h2_client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use toshi_connect_transport::connectrpc::dispatcher::{
    RequestStream, StreamingResult, UnaryResult,
};
use toshi_connect_transport::connectrpc::{
    CodecFormat, ConnectError, ConnectRpcService, Dispatcher, EncodedBody, EncodedResponse,
    MethodDescriptor, Payload, RequestContext,
};
use toshi_connect_transport::dial::{Full, handshake};
use toshi_connect_transport::serve::{
    Answer, Beside, DEFAULT_MAX_CONNECTIONS, KeepAlive, Settings, Upgrade,
    serve_connection_with_keepalive_until, serve_listener, serve_local_connection_until,
};

struct NoBeside;

impl Beside for NoBeside {
    fn claims(&self, _path: &str) -> bool {
        false
    }

    fn admit(&self, _head: &http::request::Parts) -> Result<usize, Box<Response<Bytes>>> {
        Ok(0)
    }

    fn answer(&self, _head: http::request::Parts, _body: Bytes) -> Answer {
        Box::pin(async { Response::new(Bytes::new()) })
    }
}

#[derive(Clone, Default)]
struct CaptureHost {
    seen_hosts: Arc<Mutex<Vec<Option<String>>>>,
}

impl Dispatcher for CaptureHost {
    fn lookup(&self, path: &str) -> Option<MethodDescriptor> {
        (path == "test.Svc/Ping").then(|| MethodDescriptor::unary(false))
    }

    fn call_unary(
        &self,
        _path: &str,
        ctx: RequestContext,
        _request: Payload,
        _format: CodecFormat,
    ) -> UnaryResult {
        let host = ctx
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        self.seen_hosts.lock().unwrap().push(host);
        Box::pin(async move {
            Ok(EncodedResponse::new(EncodedBody::Contiguous(
                Bytes::from_static(b"{}"),
            )))
        })
    }

    fn call_server_streaming(
        &self,
        _path: &str,
        _ctx: RequestContext,
        _request: Bytes,
        _format: CodecFormat,
    ) -> StreamingResult {
        Box::pin(async move { Err(ConnectError::unimplemented("unused")) })
    }

    fn call_client_streaming(
        &self,
        _path: &str,
        _ctx: RequestContext,
        _requests: RequestStream,
        _format: CodecFormat,
    ) -> UnaryResult {
        Box::pin(async move { Err(ConnectError::unimplemented("unused")) })
    }

    fn call_bidi_streaming(
        &self,
        _path: &str,
        _ctx: RequestContext,
        _requests: RequestStream,
        _format: CodecFormat,
    ) -> StreamingResult {
        Box::pin(async move { Err(ConnectError::unimplemented("unused")) })
    }
}

#[tokio::test]
async fn listener_resumes_after_a_slot_opens_and_stops_at_capacity() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let server = tokio::spawn(serve_listener(
        listener,
        ConnectRpcService::new(CaptureHost::default()),
        Arc::new(NoBeside),
        Settings {
            header_read_timeout: Duration::from_secs(10),
            connection_idle: Duration::from_secs(10),
            body_read_timeout: Duration::from_secs(5),
        },
        async move { rx.await.unwrap() },
    ));
    let ping = async || {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut sender = handshake(tcp).await.unwrap();
        let req = Request::post("http://localhost/test.Svc/Ping")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(sender.send(req).await.unwrap().status(), StatusCode::OK);
        sender
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut active = Vec::new();
        for _ in 0..DEFAULT_MAX_CONNECTIONS {
            active.push(ping().await);
        }
        // A TCP connect can succeed in the backlog. Only a response proves admission.
        let waiting = ping();
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut waiting)
                .await
                .is_err()
        );
        drop(active.pop().unwrap());
        active.push(waiting.await);
        tx.send(()).unwrap();
        server.await.unwrap().unwrap();
    })
    .await
    .expect("saturated listener should resume and shut down with clients still open");
}

#[tokio::test]
async fn partial_http2_preface_slowloris_times_out_within_header_read_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = oneshot::channel::<()>();
    let settings = Settings {
        header_read_timeout: Duration::from_millis(120),
        connection_idle: Duration::from_secs(10),
        body_read_timeout: Duration::from_secs(5),
    };
    let server = tokio::spawn(serve_listener(
        listener,
        ConnectRpcService::new(CaptureHost::default()),
        Arc::new(NoBeside),
        settings,
        async move {
            let _ = rx.await;
        },
    ));

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let started = Instant::now();
    // Drip bytes of the HTTP/2 preface past the cumulative pre-sniff deadline: the server must abort instead of
    // keeping ReadVersion stuck before HTTP/1 or HTTP/2 engages.
    for byte in b"PRI * HTTP/2.0\r\n" {
        if stream.write_all(&[*byte]).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut buf = [0u8; 64];
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "pre-sniff slowloris connection must close cleanly"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "pre-sniff timeout took too long: {:?}",
        started.elapsed()
    );

    let _ = tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn http2_authority_is_propagated_to_host_header_for_connect_dispatch() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let capture = CaptureHost::default();
    let (tx, rx) = oneshot::channel::<()>();
    let settings = Settings {
        header_read_timeout: Duration::from_secs(2),
        connection_idle: Duration::from_secs(5),
        body_read_timeout: Duration::from_secs(5),
    };
    let service = ConnectRpcService::new(capture.clone());
    let server = tokio::spawn(serve_listener(
        listener,
        service,
        Arc::new(NoBeside),
        settings,
        async move {
            let _ = rx.await;
        },
    ));

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut sender = handshake(tcp).await.expect("h2 handshake");
    let req = Request::post("http://evil.example:7700/test.Svc/Ping")
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp = sender.send(req).await.expect("h2 response");
    assert_eq!(resp.status(), StatusCode::OK);

    let seen = capture.seen_hosts.lock().unwrap().clone();
    assert_eq!(seen, vec![Some("evil.example:7700".to_owned())]);

    let _ = tx.send(());
    let _ = server.await;
}

/// Request body that yields `{}` immediately, then keeps the HTTP/2 stream open until `finish` fires
/// (mirroring an active open stream while the peer is silent and cannot ACK HTTP/2 PING frames).
struct HeldBody {
    sent: bool,
    finish: oneshot::Receiver<()>,
}

impl http_body::Body for HeldBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if !self.sent {
            self.sent = true;
            return std::task::Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from_static(
                b"{}",
            )))));
        }
        match std::pin::Pin::new(&mut self.finish).poll(cx) {
            std::task::Poll::Ready(_) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// Regression test: on a local IPC connection (`serve_local_connection_until`), an active HTTP/2 stream whose peer
/// cannot answer keepalive PINGs during a silent CPU-saturated build survives and delivers its response, whereas a
/// keepalive-enabled network connection (`serve_connection_with_keepalive_until`) still reaps an unresponsive peer.
#[tokio::test]
async fn local_http2_stream_survives_unacked_silence_while_network_keepalive_drops() {
    // 1. Local IPC connection survives with the client connection task paused (no PING ACKs).
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let service = ConnectRpcService::new(CaptureHost::default());
    let server = tokio::spawn(serve_local_connection_until(
        server_io,
        service,
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let (mut sender, mut client_conn) = h2_client::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client_io))
        .await
        .expect("local h2 handshake");
    sender.ready().await.expect("local h2 sender ready");
    let (finish_tx, finish_rx) = oneshot::channel::<()>();
    let req = Request::post("http://localhost/test.Svc/Ping")
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(HeldBody {
            sent: false,
            finish: finish_rx,
        })
        .unwrap();
    let resp_fut = sender.send_request(req);
    tokio::pin!(resp_fut);

    // Pump client_conn + resp_fut briefly so HTTP/2 HEADERS + initial DATA reach the server.
    tokio::select! {
        _ = &mut client_conn => panic!("local client connection closed early"),
        res = &mut resp_fut => panic!("local response arrived before stream finished: {res:?}"),
        () = tokio::time::sleep(Duration::from_millis(30)) => {}
    }

    // Stall client_conn completely (zero reads/PING ACKs) past the keepalive window.
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert!(
        !server.is_finished(),
        "local connection must not tear down during silent CPU starvation"
    );

    // Release the held stream, resume pumping client_conn, and receive 200 OK cleanly.
    let _ = finish_tx.send(());
    let resp = tokio::select! {
        res = &mut resp_fut => res.expect("local response after silence"),
        res = &mut client_conn => panic!("local client_conn exited before response: {res:?}"),
    };
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = shutdown_tx.send(());
    let _ = server.await;

    // 2. Keepalive-enabled network connection still drops an un-ACKed HTTP/2 peer after interval + timeout.
    let (mut net_client_io, net_server_io) = tokio::io::duplex(64 * 1024);
    let (_net_shutdown_tx, net_shutdown_rx) = oneshot::channel::<()>();
    let net_service = ConnectRpcService::new(CaptureHost::default());
    let keep_alive = KeepAlive {
        interval: Duration::from_millis(50),
        timeout: Duration::from_millis(70),
    };
    let net_server = tokio::spawn(serve_connection_with_keepalive_until(
        net_server_io,
        net_service,
        Some(keep_alive),
        async move {
            let _ = net_shutdown_rx.await;
        },
    ));

    // Send raw HTTP/2 prior-knowledge preface + empty client SETTINGS frame, then never ACK the server's PINGs.
    net_client_io
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .expect("write h2 preface + settings");
    net_client_io.flush().await.expect("flush h2 preface");

    // Without answering server PINGs, keepalive (50ms + 70ms) must close the server connection with an error.
    let net_result = tokio::time::timeout(Duration::from_secs(2), net_server)
        .await
        .expect("network keepalive must finish server task promptly")
        .expect("server task join");
    assert!(
        net_result.is_err(),
        "unresponsive network peer must fail server task with keepalive error, got: {net_result:?}"
    );
}

struct EchoUpgrade {
    token: String,
    invoked: Arc<AtomicBool>,
}

impl Beside for EchoUpgrade {
    fn claims(&self, path: &str) -> bool {
        path == "/ws"
    }

    fn admit(&self, _head: &http::request::Parts) -> Result<usize, Box<Response<Bytes>>> {
        Ok(0)
    }

    fn answer(&self, _head: http::request::Parts, _body: Bytes) -> Answer {
        Box::pin(async { Response::new(Bytes::new()) })
    }

    fn upgrade(&self, head: &http::request::Parts) -> Option<Upgrade> {
        if head.uri.path() != "/ws" {
            return None;
        }
        let invoked = Arc::clone(&self.invoked);
        Some(Upgrade::new(
            self.token.clone(),
            Box::new(move |mut io| {
                invoked.store(true, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if io.read_exact(&mut buf).await.is_ok() {
                        let _ = io.write_all(&buf).await;
                        let _ = io.shutdown().await;
                    }
                });
            }),
        ))
    }
}

async fn read_http_head(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut byte = [0u8; 1];
    while !data.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.expect("read head byte");
        data.push(byte[0]);
    }
    String::from_utf8(data).expect("utf8 head")
}

#[tokio::test]
async fn custom_upgrade_token_accepts_matching_and_rejects_mismatched() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let invoked = Arc::new(AtomicBool::new(false));
    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(serve_listener(
        listener,
        ConnectRpcService::new(CaptureHost::default()),
        Arc::new(EchoUpgrade {
            token: "custom-proto".to_owned(),
            invoked: Arc::clone(&invoked),
        }),
        Settings {
            header_read_timeout: Duration::from_secs(2),
            connection_idle: Duration::from_secs(5),
            body_read_timeout: Duration::from_secs(5),
        },
        async move {
            let _ = rx.await;
        },
    ));

    // 1. Mismatched Upgrade token is rejected with 426 Upgrade Required and never invokes handler.
    let mut wrong = TcpStream::connect(addr).await.expect("connect wrong");
    wrong
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: other-proto\r\n\r\n",
        )
        .await
        .expect("write wrong");
    let wrong_head = read_http_head(&mut wrong).await;
    assert!(
        wrong_head.starts_with("HTTP/1.1 426 "),
        "expected 426 for mismatched token, got: {wrong_head:?}"
    );
    assert!(
        wrong_head
            .to_ascii_lowercase()
            .contains("upgrade: custom-proto\r\n"),
        "expected Upgrade header advertising required token, got: {wrong_head:?}"
    );
    assert!(!invoked.load(Ordering::SeqCst));

    // 2. Missing Connection: upgrade token is also rejected with 426 Upgrade Required.
    let mut no_conn = TcpStream::connect(addr).await.expect("connect no_conn");
    no_conn
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nUpgrade: custom-proto\r\n\r\n",
        )
        .await
        .expect("write no_conn");
    let no_conn_head = read_http_head(&mut no_conn).await;
    assert!(
        no_conn_head.starts_with("HTTP/1.1 426 "),
        "expected 426 without Connection: upgrade, got: {no_conn_head:?}"
    );
    assert!(!invoked.load(Ordering::SeqCst));

    // 3. Matching token (case-insensitive, comma-separated) switches to 101 and echoes raw bytes.
    let mut ok = TcpStream::connect(addr).await.expect("connect ok");
    ok.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, upgrade\r\nUpgrade: h2c, Custom-Proto\r\n\r\n",
    )
    .await
    .expect("write ok");
    let ok_head = read_http_head(&mut ok).await;
    assert!(
        ok_head.starts_with("HTTP/1.1 101 "),
        "expected 101 for matching token, got: {ok_head:?}"
    );
    assert!(
        ok_head
            .to_ascii_lowercase()
            .contains("upgrade: custom-proto\r\n"),
        "expected echoed custom upgrade token, got: {ok_head:?}"
    );
    ok.write_all(b"ping").await.expect("write payload");
    let mut echoed = [0u8; 4];
    ok.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, b"ping");
    assert!(invoked.load(Ordering::SeqCst));

    let _ = tx.send(());
    let _ = server.await;
}

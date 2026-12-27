# toshi-connect-transport

Connect, gRPC, gRPC-Web, and HTTP/2 serve and dial transport helpers over TCP and Unix domain sockets in Rust.

`toshi-connect-transport` wraps `connectrpc`, `hyper`, and `hyper-util` so applications that manage their own listeners or accepted streams (Unix domain sockets, loopback TCP ports, custom accept loops) can serve and dial HTTP/1.1 and HTTP/2 (prior knowledge) connections with bounded resource limits and zero `unsafe` code.

## Features

- **Unified HTTP/1.1 + HTTP/2 serving (`serve`)**: Serve a `connectrpc::ConnectRpcService<D>` on any `AsyncRead + AsyncWrite` stream with HTTP/1.1 keep-alive, HTTP/2 prior knowledge, and graceful shutdown (`GOAWAY` / drain).
- **Listener serving with plain HTTP routes (`serve::serve_listener`)**: Route Connect RPCs alongside plain HTTP endpoints and HTTP/1.1 protocol upgrades through the [`Beside`](crates/toshi-connect-transport/src/serve.rs) trait, with connection cap (`DEFAULT_MAX_CONNECTIONS`), idle timeouts, capped body reads, and panic isolation (`500`).
- **Parameterized HTTP/1.1 upgrade seam (`serve::Upgrade`)**: Handlers opt into custom upgrade protocol tokens per request via `Beside::upgrade` returning `Option<Upgrade>`. Incoming requests are validated case-insensitively against comma-separated `Upgrade` and `Connection: upgrade` tokens before switching protocols (`101 Switching Protocols`); mismatched tokens are rejected with `426 Upgrade Required`.
- **Client dialing (`dial`)**: Open HTTP/2 prior-knowledge connections over any caller-opened TCP or Unix stream with matching fixed flow-control budgets (`handshake`, `handshake_local`).
- **Security and reliability bounds**:
  - Cumulative pre-sniff timeout defending against partial HTTP/2 preface slowloris connections.
  - HTTP/1.1 `header_read_timeout` and capped `Beside` request body reads (`413` / `408`).
  - HTTP/2 `:authority` propagation into `Host` so downstream host/origin checks see the authority.
  - Fixed (non-adaptive) HTTP/2 stream/connection flow-control windows and bounded concurrent stream, header list, and reset-stream limits.
  - Distinct TCP (keepalive PING probes enabled) and local IPC / Unix socket (keepalive PING teardown disabled, larger receive windows) helpers.
- **`connectrpc` re-export**: `pub use connectrpc;` keeps wire, router, dispatcher, and error types aligned across callers.

## Usage

Add `toshi-connect-transport` to `Cargo.toml`:

```toml
[dependencies]
toshi-connect-transport = "0.1"
```

### Serving a listener with a custom HTTP/1.1 upgrade protocol

```rust,no_run
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode};
use tokio::net::TcpListener;
use toshi_connect_transport::connectrpc::{ConnectRpcService, Router};
use toshi_connect_transport::serve::{
    Answer, Beside, Settings, Upgrade, requests_upgrade, serve_listener,
};

struct AppBeside;

impl Beside for AppBeside {
    fn claims(&self, path: &str) -> bool {
        path == "/health" || path == "/stream"
    }

    fn admit(&self, head: &http::request::Parts) -> Result<usize, Box<Response<Bytes>>> {
        if head.uri.path() == "/stream" && !requests_upgrade(head, "my-proto") {
            let mut resp = Response::new(Bytes::new());
            *resp.status_mut() = StatusCode::UPGRADE_REQUIRED;
            return Err(Box::new(resp));
        }
        Ok(64 * 1024)
    }

    fn answer(&self, _head: http::request::Parts, _body: Bytes) -> Answer {
        Box::pin(async { Response::new(Bytes::from_static(b"ok")) })
    }

    fn upgrade(&self, head: &http::request::Parts) -> Option<Upgrade> {
        (head.uri.path() == "/stream").then(|| {
            Upgrade::new(
                "my-proto",
                Box::new(|_io| {
                    // Hand the raw upgraded stream to a task.
                }),
            )
        })
    }
}

# async fn example() -> std::io::Result<()> {
let listener = TcpListener::bind("127.0.0.1:0").await?;
let service = ConnectRpcService::new(Router::new());
let settings = Settings {
    header_read_timeout: Duration::from_secs(10),
    connection_idle: Duration::from_secs(60),
    body_read_timeout: Duration::from_secs(10),
};
serve_listener(listener, service, Arc::new(AppBeside), settings, std::future::pending()).await
# }
```

### Dialing over TCP or Unix domain sockets

```rust,no_run
use bytes::Bytes;
use http::Request;
use tokio::net::TcpStream;
use toshi_connect_transport::dial::{Full, handshake};

# async fn example(addr: &str) -> Result<(), Box<dyn std::error::Error>> {
let stream = TcpStream::connect(addr).await?;
let mut sender = handshake(stream).await?;
let request = Request::post("http://localhost/example.Service/Ping")
    .header("content-type", "application/json")
    .body(Full::new(Bytes::from_static(b"{}")))?;
let response = sender.send(request).await?;
println!("status: {}", response.status());
# Ok(())
# }
```

## Development

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo package -p toshi-connect-transport --list
```

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
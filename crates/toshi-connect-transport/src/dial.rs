//! Dialing a server: the client half of [`serve`](crate::serve), HTTP/2 with prior knowledge on a stream the
//! caller opened.
//!
//! A client that reaches a running server over a Unix socket or a loopback TCP port opens the stream itself and
//! hands it here, as a transport hands an accepted one to `serve`: hyper speaks HTTP/2 on it, and this crate is
//! where hyper sits. The served side answers HTTP/2 on every listener, so no HTTP/1.1 upgrade is tried.
//!
//! A request body is one buffer ([`Full`]): a unary call's message, or a server stream's one enveloped request.
//! The response body is hyper's [`Incoming`], read frame by frame through `http_body::Body`.

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::serve::{
    HTTP2_MAX_CONCURRENT_STREAMS, HTTP2_MAX_HEADER_LIST, HTTP2_MAX_LOCAL_ERROR_RESETS,
    HTTP2_MAX_PENDING_ACCEPT_RESETS, Http2Budget,
};

/// A response body as hyper reads it off the connection.
pub use hyper::body::Incoming;

/// A request body sent whole, in one data frame.
#[derive(Debug, Default)]
pub struct Full(Option<Bytes>);

impl Full {
    /// A body of `bytes`; an empty one sends no data frame.
    pub fn new(bytes: impl Into<Bytes>) -> Full {
        let bytes = bytes.into();
        Full((!bytes.is_empty()).then_some(bytes))
    }
}

impl http_body::Body for Full {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.get_mut().0.take().map(|bytes| Ok(Frame::data(bytes))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.as_ref().map_or(0, |bytes| bytes.len() as u64))
    }
}

/// One HTTP/2 connection's request half. A clone shares the connection, so calls run on it side by side, one
/// stream each.
#[derive(Clone, Debug)]
pub struct Sender(http2::SendRequest<Full>);

/// Speak HTTP/2 with prior knowledge on `io`, a stream to the server the caller opened. The connection runs as a
/// task of the current tokio runtime until the server closes it or every [`Sender`] is dropped, so the caller runs
/// inside one with I/O enabled.
///
/// # Errors
///
/// hyper's, when the handshake can't be written.
pub async fn handshake<IO>(io: IO) -> Result<Sender, hyper::Error>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handshake_with_budget(io, Http2Budget::TCP).await
}

/// Like [`handshake`], with the larger fixed receive budget for local IPC (Unix sockets).
///
/// # Errors
///
/// hyper's, when the handshake can't be written.
pub async fn handshake_local<IO>(io: IO) -> Result<Sender, hyper::Error>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handshake_with_budget(io, Http2Budget::LOCAL).await
}

async fn handshake_with_budget<IO>(io: IO, budget: Http2Budget) -> Result<Sender, hyper::Error>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // The client grants credit for response DATA (server -> client). Match the fixed
    // server budgets; the peer's SETTINGS governs outgoing concurrency after startup.
    let (sender, connection) = http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(budget.stream_window)
        .initial_connection_window_size(budget.connection_window)
        .max_frame_size(budget.max_frame)
        .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
        .initial_max_send_streams(HTTP2_MAX_CONCURRENT_STREAMS as usize)
        .max_header_list_size(HTTP2_MAX_HEADER_LIST)
        .max_pending_accept_reset_streams(HTTP2_MAX_PENDING_ACCEPT_RESETS)
        .max_local_error_reset_streams(HTTP2_MAX_LOCAL_ERROR_RESETS)
        .handshake(TokioIo::new(io))
        .await?;
    tokio::spawn(async move {
        // The connection's end is every open call's end: each one's response future or body fails with it.
        let _ = connection.await;
    });
    Ok(Sender(sender))
}

impl Sender {
    /// Send `request` on a stream of its own and wait for the response's head; its body follows as frames.
    ///
    /// # Errors
    ///
    /// hyper's, when the connection has ended or the server reset the stream before answering.
    pub async fn send(
        &mut self,
        request: http::Request<Full>,
    ) -> Result<http::Response<Incoming>, hyper::Error> {
        self.0.ready().await?;
        self.0.send_request(request).await
    }

    /// Whether the connection has ended, so no call can be sent on it again.
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

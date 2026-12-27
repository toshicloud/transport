use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn reset_limits_stay_bounded() {
    // Unlike the other limits these are local to h2, not advertised in SETTINGS.
    assert_eq!(HTTP2_MAX_PENDING_ACCEPT_RESETS, 20);
    assert_eq!(HTTP2_MAX_LOCAL_ERROR_RESETS, 1024);
}

async fn assert_receive_limits(io: &mut (impl AsyncRead + Unpin), budget: Http2Budget) {
    let mut settings = std::collections::BTreeMap::new();
    let mut credit = 65_535;
    // SETTINGS and the connection WINDOW_UPDATE can arrive in either order.
    while settings.is_empty() || credit == 65_535 {
        let mut head = [0; 9];
        io.read_exact(&mut head).await.unwrap();
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        assert!(length <= 16_384);
        let mut payload = vec![0; length as usize];
        io.read_exact(&mut payload).await.unwrap();
        match head[3] {
            4 => {
                let (pairs, remainder) = payload.as_chunks::<6>();
                assert!(remainder.is_empty());
                for pair in pairs {
                    let key = u16::from_be_bytes([pair[0], pair[1]]);
                    settings.insert(key, u32::from_be_bytes(pair[2..].try_into().unwrap()));
                }
            }
            8 => credit += u32::from_be_bytes(payload.try_into().unwrap()),
            kind => panic!("unexpected initial HTTP/2 frame: {kind}"),
        }
    }
    assert_eq!(settings[&3], 256); // MAX_CONCURRENT_STREAMS
    assert_eq!(settings[&4], budget.stream_window); // INITIAL_WINDOW_SIZE
    assert_eq!(settings[&5], budget.max_frame); // MAX_FRAME_SIZE
    assert_eq!(settings[&6], 16 * 1024); // MAX_HEADER_LIST_SIZE
    assert_eq!(credit, budget.connection_window);
    assert!(settings[&4] <= credit);
}

#[test]
fn fixed_receive_budgets() {
    assert_eq!(DEFAULT_MAX_CONNECTIONS, 64);
    assert_eq!(Http2Budget::TCP.stream_window, 512 * 1024);
    assert_eq!(Http2Budget::TCP.connection_window, 2 * 1024 * 1024);
    assert_eq!(Http2Budget::TCP.max_frame, 16 * 1024);
    assert_eq!(Http2Budget::LOCAL.stream_window, 2 * 1024 * 1024);
    assert_eq!(Http2Budget::LOCAL.connection_window, 8 * 1024 * 1024);
    assert_eq!(Http2Budget::LOCAL.max_frame, 64 * 1024);
}

async fn check_client(mut peer: impl AsyncRead + Unpin, budget: Http2Budget) {
    let mut preface = [0; H2_PREFACE.len()];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(preface, H2_PREFACE);
    assert_receive_limits(&mut peer, budget).await;
}

async fn check_server(
    connection: impl Future<Output = Result<(), ConnectionError>>,
    mut peer: impl AsyncRead + AsyncWrite + Unpin,
    budget: Http2Budget,
) {
    peer.write_all(H2_PREFACE).await.unwrap();
    peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    tokio::select! {
        result = connection => panic!("server stopped during handshake: {result:?}"),
        () = assert_receive_limits(&mut peer, budget) => {}
    }
}

#[tokio::test]
async fn client_and_server_advertise_fixed_windows_and_limits() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let _sender = crate::dial::handshake(client).await.unwrap();
        check_client(peer, Http2Budget::TCP).await;

        let peer = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let service = ConnectRpcService::new(connectrpc::Router::new());
        check_server(
            serve_connection_until(server, service, std::future::pending()),
            peer,
            Http2Budget::TCP,
        )
        .await;

        #[cfg(unix)]
        {
            let (client, peer) = tokio::net::UnixStream::pair().unwrap();
            let _sender = crate::dial::handshake_local(client).await.unwrap();
            check_client(peer, Http2Budget::LOCAL).await;

            let (server, peer) = tokio::net::UnixStream::pair().unwrap();
            let service = ConnectRpcService::new(connectrpc::Router::new());
            check_server(
                serve_local_connection_until(server, service, std::future::pending()),
                peer,
                Http2Budget::LOCAL,
            )
            .await;
        }
    })
    .await
    .expect("HTTP/2 settings and connection credit");
}

#[test]
fn requests_upgrade_matches_tokens_case_insensitively_and_rejects_empty() {
    let make = |connection: Option<&str>, upgrade: Option<&str>| {
        let mut builder = Request::get("/stream");
        if let Some(conn) = connection {
            builder = builder.header(header::CONNECTION, conn);
        }
        if let Some(up) = upgrade {
            builder = builder.header(header::UPGRADE, up);
        }
        builder.body(()).unwrap().into_parts().0
    };

    assert!(requests_upgrade(
        &make(Some("Upgrade"), Some("custom-link")),
        "custom-link"
    ));
    assert!(requests_upgrade(
        &make(Some("keep-alive, UPGRADE"), Some("other, Custom-Link")),
        "custom-link"
    ));
    assert!(!requests_upgrade(
        &make(Some("Upgrade"), Some("wrong-link")),
        "custom-link"
    ));
    assert!(!requests_upgrade(
        &make(Some("keep-alive"), Some("custom-link")),
        "custom-link"
    ));
    assert!(!requests_upgrade(&make(Some("Upgrade"), Some(", ")), ""));
}

//! Socket tests: a dropped `Connection` must close its TCP socket.
//!
//! A small mock listener on 127.0.0.1 plays the server side of the TNS
//! handshake. After the client side is dropped, the mock checks that it reads
//! end-of-file, which means the client really closed its socket. A leaked
//! connection keeps the socket open, so the read times out instead.

use std::time::Duration;

use oracle_thin_rs::constants::PacketType;
use oracle_thin_rs::messages::ConnectMessage;
use oracle_thin_rs::{Config, Connection, ConnectionState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PACKET_HEADER_SIZE: usize = 8;

/// How long the mock waits for the client to close its socket.
const CLOSE_WAIT_LIMIT: Duration = Duration::from_secs(2);

/// Protocol version the mock accepts with: the oldest one the driver supports.
/// It turns on 4-byte packet lengths, but no OOB check and no end-of-response
/// flag, which keeps the mock small.
const MOCK_PROTOCOL_VERSION: u16 = 315;

/// 11g password verifier type
const VERIFIER_11G: u32 = 0xb152;

/// Message types used in the mock answers
const MSG_PROTOCOL: u8 = 1;
const MSG_DATA_TYPES: u8 = 2;
const MSG_PARAMETER: u8 = 8;
const MSG_STATUS: u8 = 9;

/// Start a listener and a config that points the driver at it.
async fn mock_listener() -> (TcpListener, Config) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Config::new("127.0.0.1", port, "MOCKSVC", "mock_user", "mock_password");
    (listener, config)
}

/// Build one packet. Before ACCEPT the length takes 2 bytes, after it 4 bytes.
fn packet(packet_type: PacketType, payload: &[u8], large_sdu: bool) -> Vec<u8> {
    let len = PACKET_HEADER_SIZE + payload.len();
    let mut out = Vec::with_capacity(len);
    if large_sdu {
        out.extend_from_slice(&(len as u32).to_be_bytes());
    } else {
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0]);
    }
    out.push(packet_type as u8);
    out.extend_from_slice(&[0, 0, 0]); // flags + header checksum
    out.extend_from_slice(payload);
    out
}

/// Read one whole packet from the client and return its type byte.
async fn read_packet(sock: &mut TcpStream, large_sdu: bool) -> std::io::Result<u8> {
    let mut header = [0u8; PACKET_HEADER_SIZE];
    sock.read_exact(&mut header).await?;
    let len = if large_sdu {
        u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize
    } else {
        u16::from_be_bytes([header[0], header[1]]) as usize
    };
    let mut payload = vec![0u8; len.saturating_sub(PACKET_HEADER_SIZE)];
    sock.read_exact(&mut payload).await?;
    Ok(header[4])
}

/// Read the CONNECT packet, plus the DATA packet that carries the connect
/// string when it is too long for the CONNECT packet itself.
async fn read_connect(sock: &mut TcpStream, config: &Config) -> std::io::Result<()> {
    let (_, continuation) = ConnectMessage::from_config(config)
        .build_with_continuation()
        .unwrap();
    assert_eq!(read_packet(sock, false).await?, PacketType::Connect as u8);
    if continuation.is_some() {
        assert_eq!(read_packet(sock, false).await?, PacketType::Data as u8);
    }
    Ok(())
}

/// Write a string the way the server sends auth key/value strings.
fn auth_string(out: &mut Vec<u8>, value: &str) {
    out.push(1); // present
    out.push(value.len() as u8);
    out.push(value.len() as u8);
    out.extend_from_slice(value.as_bytes());
}

/// Play the server side of a full, successful login.
async fn mock_successful_login(sock: &mut TcpStream, config: &Config) -> std::io::Result<()> {
    // CONNECT -> ACCEPT
    read_connect(sock, config).await?;
    let mut accept = Vec::new();
    accept.extend_from_slice(&MOCK_PROTOCOL_VERSION.to_be_bytes());
    accept.extend_from_slice(&[0, 0]); // service options: no OOB
    accept.extend_from_slice(&8192u16.to_be_bytes()); // SDU
    accept.extend_from_slice(&65535u16.to_be_bytes()); // TDU
    accept.extend_from_slice(&[0, 0]); // hardware byte order
    accept.extend_from_slice(&[0, 0, 0, 0]); // accept data length + offset
    accept.extend_from_slice(&[0x04, 0x04]); // connect flags
    accept.extend_from_slice(&[0; 8]); // reserved
    accept.extend_from_slice(&8192u32.to_be_bytes()); // 32-bit SDU
    sock.write_all(&packet(PacketType::Accept, &accept, false))
        .await?;

    // Protocol negotiation
    assert_eq!(read_packet(sock, true).await?, PacketType::Data as u8);
    let mut proto = vec![0, 0, MSG_PROTOCOL, 6, 0];
    proto.extend_from_slice(b"mock\0"); // banner
    proto.extend_from_slice(&873u16.to_le_bytes()); // charset
    proto.push(0); // server flags
    proto.extend_from_slice(&[0, 0]); // no elements
    proto.extend_from_slice(&[0, 0]); // no FDO data
    proto.extend_from_slice(&[255, 255]); // no compile / runtime caps
    sock.write_all(&packet(PacketType::Data, &proto, true))
        .await?;

    // Data types negotiation (the driver only checks the packet type)
    assert_eq!(read_packet(sock, true).await?, PacketType::Data as u8);
    sock.write_all(&packet(PacketType::Data, &[0, 0, MSG_DATA_TYPES], true))
        .await?;

    // Auth phase one: send session key data. Any bytes decrypt without a
    // padding check, so the values do not need to be real.
    assert_eq!(read_packet(sock, true).await?, PacketType::Data as u8);
    let mut phase_one = vec![0, 0, MSG_PARAMETER, 1, 2]; // 2 key/value pairs
    auth_string(&mut phase_one, "AUTH_SESSKEY");
    auth_string(&mut phase_one, &"AB".repeat(48));
    phase_one.push(0); // flags
    auth_string(&mut phase_one, "AUTH_VFR_DATA");
    auth_string(&mut phase_one, &"CD".repeat(10));
    phase_one.push(2);
    phase_one.extend_from_slice(&(VERIFIER_11G as u16).to_be_bytes());
    phase_one.extend_from_slice(&[MSG_STATUS, 0, 0]);
    sock.write_all(&packet(PacketType::Data, &phase_one, true))
        .await?;

    // Auth phase two: accept the password, no server proof to check
    assert_eq!(read_packet(sock, true).await?, PacketType::Data as u8);
    let phase_two = [0, 0, MSG_PARAMETER, 0, MSG_STATUS, 0, 0];
    sock.write_all(&packet(PacketType::Data, &phase_two, true))
        .await?;

    Ok(())
}

/// Wait until the client closes its socket. Fails if it is still open after
/// `CLOSE_WAIT_LIMIT`, which is what a leaked connection looks like.
async fn assert_client_closed(sock: &mut TcpStream) {
    let mut buf = [0u8; 64];
    match tokio::time::timeout(CLOSE_WAIT_LIMIT, sock.read(&mut buf)).await {
        Ok(Ok(0)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Ok(Ok(n)) => panic!("expected the client to close, got {n} more bytes"),
        Ok(Err(e)) => panic!("expected the client to close, got error: {e}"),
        Err(_) => panic!(
            "client socket still open {:?} after the connection was dropped (leaked)",
            CLOSE_WAIT_LIMIT
        ),
    }
}

/// The most common case: a connection that logged in fine and is
/// later dropped without `close()`.
#[tokio::test]
async fn dropped_connection_closes_socket() {
    let (listener, config) = mock_listener().await;
    let server_config = config.clone();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        mock_successful_login(&mut sock, &server_config)
            .await
            .unwrap();
        sock
    });

    let conn = Connection::connect_with_config(config)
        .await
        .expect("login against the mock should work");
    assert_eq!(conn.state().await, ConnectionState::Ready);
    let mut sock = server.await.unwrap();

    drop(conn);

    assert_client_closed(&mut sock).await;
}

/// A login that fails part way (here the listener refuses the CONNECT) must
/// not leave the socket open either.
#[tokio::test]
async fn failed_connect_closes_socket() {
    let (listener, config) = mock_listener().await;
    let server_config = config.clone();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        read_connect(&mut sock, &server_config).await.unwrap();
        let refuse = [0, 0, 0, 0]; // reasons + empty refuse text
        sock.write_all(&packet(PacketType::Refuse, &refuse, false))
            .await
            .unwrap();
        sock
    });

    let result = Connection::connect_with_config(config).await;
    assert!(result.is_err(), "the mock refused the connection");
    drop(result);
    let mut sock = server.await.unwrap();

    assert_client_closed(&mut sock).await;
}

/// A connect attempt cancelled by a caller timeout (the server never answers
/// the CONNECT) must not leave the socket open.
#[tokio::test]
async fn cancelled_connect_closes_socket() {
    let (listener, config) = mock_listener().await;
    let server_config = config.clone();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        read_connect(&mut sock, &server_config).await.unwrap();
        sock // no answer
    });

    let attempt = tokio::time::timeout(
        Duration::from_millis(300),
        Connection::connect_with_config(config),
    )
    .await;
    assert!(attempt.is_err(), "the connect attempt should time out");
    let mut sock = server.await.unwrap();

    assert_client_closed(&mut sock).await;
}

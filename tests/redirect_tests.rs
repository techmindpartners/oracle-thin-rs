//! Tests for connection redirect functionality
//!
//! These tests verify the Oracle connection redirect protocol used by:
//! - Oracle RAC (Real Application Clusters)
//! - SCAN (Single Client Access Name) listeners
//! - Oracle Connection Manager (CMAN)

use oracle_thin_rs::error::Error;

// Note: These are unit tests for the redirect logic. Integration tests with
// actual Oracle RAC/SCAN listeners would require a test environment.

#[test]
fn test_redirect_message_parsing() {
    // Test that RedirectMessage can be parsed from a REDIRECT packet
    // This test ensures the redirect message parsing from src/messages/redirect.rs works correctly
    use bytes::Bytes;
    use oracle_thin_rs::constants::PacketType;
    use oracle_thin_rs::messages::RedirectMessage;
    use oracle_thin_rs::packet::{Packet, PacketHeader};

    // Build a sample redirect packet
    let address = "(ADDRESS=(PROTOCOL=TCP)(HOST=192.168.1.100)(PORT=1521))";
    let connect_str = "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=ORCL)))";

    let redirect_data = format!("{}\0{}", address, connect_str);
    let data_length = redirect_data.len() as u16;

    let mut payload = Vec::new();
    payload.extend_from_slice(&data_length.to_be_bytes());
    payload.extend_from_slice(redirect_data.as_bytes());

    let header = PacketHeader::new(PacketType::Redirect, (8 + payload.len()) as u32);
    let packet = Packet::new(header, Bytes::from(payload));

    let redirect = RedirectMessage::parse(&packet).expect("Failed to parse redirect");

    assert_eq!(redirect.address, address);
    assert_eq!(redirect.connect_string, Some(connect_str.to_string()));
    assert_eq!(redirect.host, Some("192.168.1.100".to_string()));
    assert_eq!(redirect.port, Some(1521));
    assert!(redirect.is_valid());
}

#[test]
fn test_redirect_message_without_connect_string() {
    // Test redirect with only address (no connect string)
    use bytes::Bytes;
    use oracle_thin_rs::constants::PacketType;
    use oracle_thin_rs::messages::RedirectMessage;
    use oracle_thin_rs::packet::{Packet, PacketHeader};

    let address = "(ADDRESS=(PROTOCOL=TCP)(HOST=192.168.1.200)(PORT=1522))";
    let data_length = address.len() as u16;

    let mut payload = Vec::new();
    payload.extend_from_slice(&data_length.to_be_bytes());
    payload.extend_from_slice(address.as_bytes());

    let header = PacketHeader::new(PacketType::Redirect, (8 + payload.len()) as u32);
    let packet = Packet::new(header, Bytes::from(payload));

    let redirect = RedirectMessage::parse(&packet).expect("Failed to parse redirect");

    assert_eq!(redirect.address, address);
    assert_eq!(redirect.connect_string, None);
    assert_eq!(redirect.host, Some("192.168.1.200".to_string()));
    assert_eq!(redirect.port, Some(1522));
    assert!(redirect.is_valid());
}

#[test]
fn test_redirect_message_invalid_data() {
    // Test redirect with empty data
    use bytes::Bytes;
    use oracle_thin_rs::constants::PacketType;
    use oracle_thin_rs::messages::RedirectMessage;
    use oracle_thin_rs::packet::{Packet, PacketHeader};

    let data_length = 0u16;

    let mut payload = Vec::new();
    payload.extend_from_slice(&data_length.to_be_bytes());

    let header = PacketHeader::new(PacketType::Redirect, (8 + payload.len()) as u32);
    let packet = Packet::new(header, Bytes::from(payload));

    // Empty redirect data should cause an error
    let result = RedirectMessage::parse(&packet);
    assert!(result.is_err());
}

#[test]
fn test_redirect_host_port_extraction() {
    // Test various address formats for host/port extraction through RedirectMessage parsing
    use bytes::Bytes;
    use oracle_thin_rs::constants::PacketType;
    use oracle_thin_rs::messages::RedirectMessage;
    use oracle_thin_rs::packet::{Packet, PacketHeader};

    let test_cases = vec![
        (
            "(ADDRESS=(PROTOCOL=TCP)(HOST=server1)(PORT=1521))",
            Some("server1".to_string()),
            Some(1521),
        ),
        (
            "(ADDRESS=(PROTOCOL=TCP)(HOST=192.168.0.1)(PORT=1522))",
            Some("192.168.0.1".to_string()),
            Some(1522),
        ),
        (
            "(ADDRESS=(HOST=myhost)(PORT=2000)(PROTOCOL=TCP))",
            Some("myhost".to_string()),
            Some(2000),
        ),
        (
            "(ADDRESS=(PROTOCOL=TCP)(HOST=server.example.com)(PORT=1521))",
            Some("server.example.com".to_string()),
            Some(1521),
        ),
        // Missing port (should be None, not default)
        (
            "(ADDRESS=(PROTOCOL=TCP)(HOST=server2))",
            Some("server2".to_string()),
            None,
        ),
    ];

    for (address, expected_host, expected_port) in test_cases {
        // Build a redirect packet
        let data_length = address.len() as u16;
        let mut payload = Vec::new();
        payload.extend_from_slice(&data_length.to_be_bytes());
        payload.extend_from_slice(address.as_bytes());

        let header = PacketHeader::new(PacketType::Redirect, (8 + payload.len()) as u32);
        let packet = Packet::new(header, Bytes::from(payload));

        let redirect = RedirectMessage::parse(&packet).expect("Failed to parse redirect");
        assert_eq!(
            redirect.host, expected_host,
            "Failed for address: {}",
            address
        );
        assert_eq!(
            redirect.port, expected_port,
            "Failed for address: {}",
            address
        );
    }
}

#[test]
fn test_too_many_redirects_error() {
    // Verify that TooManyRedirects error exists and can be created
    // This error covers both redirect and resend retries being exhausted
    let error = Error::TooManyRedirects(5);
    let error_msg = format!("{}", error);
    assert!(error_msg.contains("too many connection retries"));
    assert!(error_msg.contains("5"));
}

#[test]
fn test_invalid_redirect_data_error() {
    // Verify that InvalidRedirectData error exists and can be created
    let error = Error::InvalidRedirectData("test error message".to_string());
    let error_msg = format!("{}", error);
    assert!(error_msg.contains("invalid redirect data"));
    assert!(error_msg.contains("test error message"));
}

#[test]
fn test_redirect_socket_addr() {
    // Test socket_addr generation from redirect
    use bytes::Bytes;
    use oracle_thin_rs::constants::PacketType;
    use oracle_thin_rs::messages::RedirectMessage;
    use oracle_thin_rs::packet::{Packet, PacketHeader};

    let address = "(ADDRESS=(PROTOCOL=TCP)(HOST=testhost)(PORT=1999))";
    let data_length = address.len() as u16;

    let mut payload = Vec::new();
    payload.extend_from_slice(&data_length.to_be_bytes());
    payload.extend_from_slice(address.as_bytes());

    let header = PacketHeader::new(PacketType::Redirect, (8 + payload.len()) as u32);
    let packet = Packet::new(header, Bytes::from(payload));

    let redirect = RedirectMessage::parse(&packet).expect("Failed to parse redirect");

    let socket_addr = redirect.socket_addr();
    assert_eq!(socket_addr, Some("testhost:1999".to_string()));
}

#[test]
fn test_redirect_socket_addr_default_port() {
    // Test socket_addr with missing port (should default to 1521)
    use bytes::Bytes;
    use oracle_thin_rs::constants::PacketType;
    use oracle_thin_rs::messages::RedirectMessage;
    use oracle_thin_rs::packet::{Packet, PacketHeader};

    let address = "(ADDRESS=(PROTOCOL=TCP)(HOST=testhost))";
    let data_length = address.len() as u16;

    let mut payload = Vec::new();
    payload.extend_from_slice(&data_length.to_be_bytes());
    payload.extend_from_slice(address.as_bytes());

    let header = PacketHeader::new(PacketType::Redirect, (8 + payload.len()) as u32);
    let packet = Packet::new(header, Bytes::from(payload));

    let redirect = RedirectMessage::parse(&packet).expect("Failed to parse redirect");

    let socket_addr = redirect.socket_addr();
    assert_eq!(socket_addr, Some("testhost:1521".to_string()));
}

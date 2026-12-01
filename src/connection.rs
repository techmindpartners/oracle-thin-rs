//! Oracle database connection
//!
//! This module provides the main `Connection` type for interacting with Oracle databases.
//!
//! The implementation follows python-oracledb's thin mode design, implementing the
//! Oracle TNS protocol directly without external dependencies.
//!
//! # Architecture
//!
//! - Connection setup: TNS handshake, protocol negotiation, authentication
//! - Query execution: SQL queries with bind parameters and result fetching
//! - DML operations: INSERT, UPDATE, DELETE with transaction management
//! - PL/SQL: Procedure calls with IN/OUT/INOUT parameters
//! - LOB handling: CLOB, BLOB, BFILE operations
//! - Advanced features: Scrollable cursors, batch operations, implicit results
//!
//! # Example
//!
//! ```rust,ignore
//! use oracle_thin_rs::{Connection, Config};
//!
//! #[tokio::main]
//! async fn main() -> oracle_thin_rs::Result<()> {
//!     // Create a connection
//!     let conn = Connection::connect("localhost:1521/ORCLPDB1", "user", "password").await?;
//!
//!     // Execute a query
//!     let rows = conn.query("SELECT * FROM employees WHERE department_id = :1", &[&10]).await?;
//!
//!     for row in rows {
//!         println!("{:?}", row);
//!     }
//!
//!     // Commit and close
//!     conn.commit().await?;
//!     conn.close().await?;
//!     Ok(())
//! }
//! ```

use bytes::Bytes;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::batch::{BatchBinds, BatchResult};
use crate::buffer::{ReadBuffer, WriteBuffer};
use crate::capabilities::Capabilities;
use crate::config::{Config, ServiceMethod};
use crate::constants::{
    BindDirection, FetchOrientation, FunctionCode, MessageType, OracleType, PACKET_HEADER_SIZE,
    PacketType, packet_flags, redirect,
};
use crate::cursor::{ScrollResult, ScrollableCursor};
use crate::error::{Error, Result};
use crate::implicit::ImplicitResult;
use crate::messages::{
    AcceptMessage, AuthMessage, AuthPhase, ConnectMessage, ExecuteMessage, ExecuteOptions,
    FetchMessage, LobOpMessage, RedirectMessage, SessionState,
};
use crate::packet::Packet;
use crate::protocol::Protocol;
use crate::response_parser::{PlsqlResult, QueryResult, ResponseParser};
use crate::row::Value;
use crate::statement::{BindParam, ColumnInfo, Statement, StatementType};
use crate::statement_cache::StatementCache;
use crate::transport::{TlsOracleStream, Transport, connect_tls};
use crate::types::{LobData, LobLocator};

/// Connection state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Not connected
    Disconnected,
    /// TCP connection established
    Connected,
    /// Negotiating protocol and data types
    Negotiating,
    /// Fully authenticated and ready
    Ready,
    /// Connection is closed
    Closed,
}

/// Server information obtained during connection
#[derive(Debug, Clone, Default)]
pub struct ServerInfo {
    /// Oracle version string
    pub version: String,
    /// Server banner
    pub banner: String,
    /// Session ID (SID)
    pub session_id: u32,
    /// Serial number
    pub serial_number: u32,
    /// Instance name
    pub instance_name: Option<String>,
    /// Service name
    pub service_name: Option<String>,
    /// Database name
    pub database_name: Option<String>,
    /// Negotiated protocol version
    pub protocol_version: u16,
    /// Whether server supports OOB (out of band) data
    pub supports_oob: bool,
}

/// Stream type that can be either plain TCP or TLS-encrypted
enum OracleStream {
    /// Plain TCP connection
    Plain(TcpStream),
    /// TLS-encrypted connection
    Tls(Box<TlsOracleStream>),
}

impl OracleStream {
    async fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        match self {
            OracleStream::Plain(stream) => {
                AsyncReadExt::read_exact(stream, buf).await?;
                Ok(())
            }
            OracleStream::Tls(stream) => {
                AsyncReadExt::read_exact(stream, buf).await?;
                Ok(())
            }
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            OracleStream::Plain(stream) => stream.write_all(buf).await,
            OracleStream::Tls(stream) => stream.write_all(buf).await,
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            OracleStream::Plain(stream) => stream.flush().await,
            OracleStream::Tls(stream) => stream.flush().await,
        }
    }

    /// Gracefully shutdown the stream
    async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            OracleStream::Plain(stream) => tokio::io::AsyncWriteExt::shutdown(stream).await,
            OracleStream::Tls(stream) => tokio::io::AsyncWriteExt::shutdown(stream).await,
        }
    }
}

/// Transport implementation that wraps ConnectionInner for use with Protocol
///
/// The Protocol that owns this transport is stored inside ConnectionInner, so
/// the handle back to ConnectionInner must be weak. A strong one would make a
/// cycle (ConnectionInner -> Protocol -> transport -> ConnectionInner): a
/// dropped Connection would never be freed and its socket would stay open.
struct ConnectionTransport {
    inner: Weak<Mutex<ConnectionInner>>,
}

impl ConnectionTransport {
    fn new(inner: Weak<Mutex<ConnectionInner>>) -> Self {
        Self { inner }
    }

    /// Get a strong handle for the length of one call.
    ///
    /// Fails with `ConnectionClosed` once the Connection has been dropped.
    fn inner(&self) -> Result<Arc<Mutex<ConnectionInner>>> {
        self.inner.upgrade().ok_or(Error::ConnectionClosed)
    }
}

#[async_trait::async_trait]
impl Transport for ConnectionTransport {
    async fn send(&mut self, data: &[u8]) -> Result<()> {
        let inner = self.inner()?;
        let mut inner = inner.lock().await;
        inner.send(data).await
    }

    async fn send_packet(&mut self, packet: Bytes) -> Result<()> {
        self.send(&packet).await
    }

    async fn receive_packet(&mut self) -> Result<Packet> {
        let inner = self.inner()?;
        let mut inner = inner.lock().await;

        // Read large_sdu flag before borrowing stream
        let large_sdu = inner.large_sdu;
        let stream = inner.stream.as_mut().ok_or(Error::ConnectionClosed)?;

        // Read packet header
        let mut header_buf = vec![0u8; PACKET_HEADER_SIZE];
        stream.read_exact(&mut header_buf).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::ConnectionClosed
            } else {
                Error::Io(e)
            }
        })?;

        let header = if large_sdu {
            crate::packet::PacketHeader::parse_large_sdu(&header_buf)?
        } else {
            crate::packet::PacketHeader::parse(&header_buf)?
        };

        // Read payload
        let payload_len = header.length as usize - PACKET_HEADER_SIZE;
        let payload = if payload_len > 0 {
            let mut payload_buf = vec![0u8; payload_len];
            stream.read_exact(&mut payload_buf).await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    Error::ConnectionClosed
                } else {
                    Error::Io(e)
                }
            })?;
            Bytes::from(payload_buf)
        } else {
            Bytes::new()
        };

        Ok(Packet::new(header, payload))
    }

    fn is_connected(&self) -> bool {
        self.inner.strong_count() > 0
    }

    async fn close(&mut self) -> Result<()> {
        // Once the Connection is gone, its socket was closed when it was freed.
        let Some(inner) = self.inner.upgrade() else {
            return Ok(());
        };
        let mut inner = inner.lock().await;
        if let Some(mut stream) = inner.stream.take() {
            stream.shutdown().await.map_err(Error::Io)?;
        }
        Ok(())
    }

    fn sdu(&self) -> u32 {
        // We'll update this synchronously via the Protocol/ConnectionInner
        // For now return a placeholder - actual value stored in ConnectionInner
        8192
    }

    fn set_sdu(&mut self, _sdu: u32) {
        // SDU is managed via ConnectionInner directly
    }

    fn uses_large_sdu(&self) -> bool {
        // Placeholder - actual value in ConnectionInner
        false
    }

    fn set_large_sdu(&mut self, _large_sdu: bool) {
        // Managed via ConnectionInner
    }
}

/// Internal connection state shared across async operations
struct ConnectionInner {
    stream: Option<OracleStream>,
    capabilities: Capabilities,
    state: ConnectionState,
    server_info: ServerInfo,
    sdu_size: u16,
    large_sdu: bool,
    /// Sequence number for TTC messages (increments per message)
    sequence_number: u8,
    /// Statement cache for prepared statement reuse
    statement_cache: Option<StatementCache>,
    /// Protocol layer for message processing (initialized after connection)
    protocol: Option<Protocol>,
}

impl ConnectionInner {
    fn new_with_cache(cache_size: usize) -> Self {
        Self {
            stream: None,
            capabilities: Capabilities::default(),
            state: ConnectionState::Disconnected,
            server_info: ServerInfo::default(),
            sdu_size: 8192,
            large_sdu: false,
            sequence_number: 0,
            statement_cache: if cache_size > 0 {
                Some(StatementCache::new(cache_size))
            } else {
                None
            },
            protocol: None,
        }
    }

    /// Put the state behind its shared handle and set up the Protocol layer.
    ///
    /// The Protocol's transport gets only a weak handle back to the state
    /// (see `ConnectionTransport`), so dropping the last `Connection` frees
    /// the state and closes the socket.
    fn into_shared(mut self) -> Arc<Mutex<ConnectionInner>> {
        Arc::new_cyclic(|weak| {
            let transport = ConnectionTransport::new(weak.clone());
            self.protocol = Some(Protocol::new(
                Arc::new(Mutex::new(transport)),
                self.capabilities.clone(),
            ));
            Mutex::new(self)
        })
    }

    /// Get the next sequence number (auto-increments, wraps at 255 to 1)
    fn next_sequence_number(&mut self) -> u8 {
        self.sequence_number = self.sequence_number.wrapping_add(1);
        if self.sequence_number == 0 {
            self.sequence_number = 1;
        }
        self.sequence_number
    }

    /// Apply session state updates received from a message
    ///
    /// This updates the connection's server_info with any session state
    /// changes received from ServerSidePiggyback operations.
    fn apply_session_state(&mut self, state: SessionState) {
        if let Some(session_id) = state.session_id {
            self.server_info.session_id = session_id;
        }
        if let Some(serial_num) = state.serial_num {
            self.server_info.serial_number = serial_num as u32;
        }
        // Future: could add current_schema, edition, ltxid to ServerInfo
        // or a separate SessionState field on Connection
    }

    async fn send(&mut self, data: &[u8]) -> Result<()> {
        if let Some(stream) = &mut self.stream {
            stream.write_all(data).await?;
            stream.flush().await?;
            Ok(())
        } else {
            Err(Error::ConnectionClosed)
        }
    }

    /// Send a payload that may need to be split across multiple packets.
    ///
    /// This is used for large LOB writes and other operations where the payload
    /// exceeds the SDU size. The payload is split into multiple DATA packets,
    /// each with proper headers.
    ///
    /// # Arguments
    /// * `payload` - The raw message payload (without packet header or data flags)
    /// * `data_flags` - The data flags for the first packet (typically 0)
    async fn send_multi_packet(&mut self, payload: &[u8], data_flags: u16) -> Result<()> {
        let stream = self.stream.as_mut().ok_or(Error::ConnectionClosed)?;

        // Calculate max payload per packet: SDU - header (8) - data flags (2)
        let max_payload_per_packet = self.sdu_size as usize - PACKET_HEADER_SIZE - 2;

        let mut offset = 0;
        let mut is_first = true;

        while offset < payload.len() {
            let remaining = payload.len() - offset;
            let chunk_size = std::cmp::min(remaining, max_payload_per_packet);
            let is_last = offset + chunk_size >= payload.len();

            // Build packet
            let packet_len = PACKET_HEADER_SIZE + 2 + chunk_size; // header + data flags + payload
            let mut packet = Vec::with_capacity(packet_len);

            // Header
            if self.large_sdu {
                packet.extend_from_slice(&(packet_len as u32).to_be_bytes());
            } else {
                packet.extend_from_slice(&(packet_len as u16).to_be_bytes());
                packet.extend_from_slice(&[0, 0]); // Checksum
            }
            packet.push(PacketType::Data as u8);
            packet.push(0); // Flags
            packet.extend_from_slice(&[0, 0]); // Header checksum

            // Data flags - only include on first packet
            if is_first {
                packet.extend_from_slice(&data_flags.to_be_bytes());
                is_first = false;
            } else {
                // Continuation packets still need data flags position but value is 0
                packet.extend_from_slice(&0u16.to_be_bytes());
            }

            // Payload chunk
            packet.extend_from_slice(&payload[offset..offset + chunk_size]);

            // Send this packet
            stream.write_all(&packet).await?;

            offset += chunk_size;

            // Don't flush until the last packet to improve performance
            if is_last {
                stream.flush().await?;
            }
        }

        Ok(())
    }

    async fn receive(&mut self) -> Result<bytes::Bytes> {
        if let Some(stream) = &mut self.stream {
            // Read packet header first (always 8 bytes)
            // large_sdu only affects how the length field is interpreted, not header size
            let mut header_buf = vec![0u8; PACKET_HEADER_SIZE];
            stream.read_exact(&mut header_buf).await?;

            // Parse header to get payload length
            // In large_sdu mode, first 4 bytes are length; otherwise first 2 bytes
            let packet_len = if self.large_sdu {
                u32::from_be_bytes([header_buf[0], header_buf[1], header_buf[2], header_buf[3]])
                    as usize
            } else {
                u16::from_be_bytes([header_buf[0], header_buf[1]]) as usize
            };

            // Read remaining payload
            let payload_len = packet_len.saturating_sub(PACKET_HEADER_SIZE);
            let mut payload_buf = vec![0u8; payload_len];
            if payload_len > 0 {
                stream.read_exact(&mut payload_buf).await?;
            }

            // Combine header and payload
            let mut full_packet = header_buf.clone();
            full_packet.extend(payload_buf);

            Ok(bytes::Bytes::from(full_packet))
        } else {
            Err(Error::ConnectionClosed)
        }
    }

    /// Receive a complete response that may span multiple packets
    ///
    /// This method accumulates packets until the response is complete.
    /// For Oracle 23+ (with supports_end_of_response), it uses the END_OF_RESPONSE
    /// data flag. For older Oracle, it parses the message stream to detect when
    /// Error/Status/EndOfResponse messages are fully received.
    ///
    /// Returns the combined payload of all packets (excluding headers).
    async fn receive_response(&mut self) -> Result<bytes::Bytes> {
        self.receive_response_with_caps(self.capabilities.supports_end_of_response)
            .await
    }

    /// Receive a complete response with explicit capability flag
    ///
    /// For Oracle 23+: Uses END_OF_RESPONSE flag to detect completion.
    /// For Oracle 19c: Returns after EACH packet - the caller must handle
    /// OutOfPackets by calling this again and retrying parsing.
    ///
    /// This matches python-oracledb's behavior where:
    /// - For Oracle 23+: _check_request_boundary=True, waits for END_OF_RESPONSE
    /// - For Oracle 19c: _check_request_boundary=False, returns after any packet
    async fn receive_response_with_caps(
        &mut self,
        supports_end_of_response: bool,
    ) -> Result<bytes::Bytes> {
        use crate::constants::{MessageType, data_flags};

        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let packet = self.receive().await?;

            if packet.len() < PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Packet too small".to_string()));
            }

            // Check packet type - only DATA packets can be accumulated
            let packet_type = packet[4];
            if packet_type != PacketType::Data as u8 {
                // Non-DATA packet (e.g., MARKER) - return as-is for special handling
                return Ok(packet);
            }

            // Get payload (everything after the 8-byte header)
            let payload = &packet[PACKET_HEADER_SIZE..];

            if payload.len() < 2 {
                return Err(Error::Protocol("DATA packet payload too small".to_string()));
            }

            // Read data flags (first 2 bytes of payload)
            let data_flags_value = u16::from_be_bytes([payload[0], payload[1]]);

            // Check for end of response using data flags
            let has_end_flag = (data_flags_value & data_flags::END_OF_RESPONSE) != 0;
            let has_eof_flag = (data_flags_value & data_flags::EOF) != 0;

            // Also check for EndOfResponse message type (payload = data flags + msg type 29)
            let has_end_message =
                payload.len() == 3 && payload[2] == MessageType::EndOfResponse as u8;

            // Accumulate payload
            if is_first_packet {
                // First packet: include data flags in accumulated payload
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else {
                // Subsequent packets: skip the data flags, append only the message data
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            // Check if response is complete
            // CRITICAL: For Oracle 19c, we do NOT try to detect completion here.
            // Instead, we break after EACH packet. The caller (execute_query_with_params
            // or similar) will use parse-on-demand with OutOfPackets handling.
            // This matches python-oracledb's behavior exactly.
            let is_complete = if supports_end_of_response {
                // Oracle 23+: use END_OF_RESPONSE flag
                has_end_flag || has_eof_flag || has_end_message
            } else {
                // Oracle 19c: break after receiving EACH packet
                // The parsing loop will request more packets via OutOfPackets
                true
            };

            if is_complete {
                break;
            }
        }

        // Build a synthetic packet with combined payload
        let total_len = PACKET_HEADER_SIZE + accumulated_payload.len();
        let mut result = Vec::with_capacity(total_len);

        // Build header
        if self.large_sdu {
            result.extend_from_slice(&(total_len as u32).to_be_bytes());
        } else {
            result.extend_from_slice(&(total_len as u16).to_be_bytes());
            result.extend_from_slice(&[0, 0]); // Checksum
        }
        result.push(PacketType::Data as u8);
        result.push(0); // Flags
        result.extend_from_slice(&[0, 0]); // Header checksum

        // Add combined payload
        result.extend_from_slice(&accumulated_payload);

        Ok(bytes::Bytes::from(result))
    }
    /// Send a marker packet with the specified marker type
    async fn send_marker(&mut self, marker_type: u8) -> Result<()> {
        let mut buf = WriteBuffer::with_capacity(16);

        // Build marker packet header
        // Marker packet structure: [length][0x00][0x00][0x00][0x0c][flags][0x00][0x00] + payload
        // Payload: [0x01][0x00][marker_type]
        let payload_len = 3; // 0x01, 0x00, marker_type
        let total_len = (PACKET_HEADER_SIZE + payload_len) as u16;

        // Header
        buf.write_u16_be(total_len)?;
        buf.write_u16_be(0)?; // zeros in large_sdu position
        buf.write_u8(PacketType::Marker as u8)?;
        buf.write_u8(0)?; // flags
        buf.write_u16_be(0)?; // reserved

        // Payload
        buf.write_u8(0x01)?; // constant
        buf.write_u8(0x00)?; // constant
        buf.write_u8(marker_type)?;

        self.send(buf.as_slice()).await
    }

    /// Handle the reset protocol after receiving a MARKER packet
    /// This sends a reset marker, waits for the reset response, then returns the error packet
    /// Returns Err if the connection is closed after reset (some Oracle versions do this)
    async fn handle_marker_reset(&mut self) -> Result<bytes::Bytes> {
        const MARKER_TYPE_RESET: u8 = 2;

        // Send reset marker
        self.send_marker(MARKER_TYPE_RESET).await?;

        // Read packets until we get a reset marker back
        loop {
            let packet = self.receive().await?;
            if packet.len() < PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Invalid packet received".to_string()));
            }

            let packet_type = packet[4];

            if packet_type == PacketType::Marker as u8 {
                // Check if it's a reset marker
                if packet.len() >= PACKET_HEADER_SIZE + 3 {
                    let marker_type = packet[PACKET_HEADER_SIZE + 2];
                    if marker_type == MARKER_TYPE_RESET {
                        break;
                    }
                }
            } else {
                // Non-marker packet received unexpectedly during reset wait
                return Ok(packet);
            }
        }

        // Try to read the error packet (may need to skip additional marker packets first)
        // Note: Some Oracle versions (like Oracle Free) may close the connection after reset
        // instead of sending an error packet
        loop {
            match self.receive().await {
                Ok(packet) => {
                    let packet_type = packet[4];

                    if packet_type != PacketType::Marker as u8 {
                        // This should be the error data packet
                        return Ok(packet);
                    }
                    // Skip additional marker packets
                }
                Err(_) => {
                    // Connection closed after reset - Oracle Free and some versions
                    // close the connection instead of sending the error details.
                    // This typically happens when:
                    // - Table or view doesn't exist
                    // - Insufficient privileges to access the object
                    // - Invalid SQL syntax
                    return Err(Error::ConnectionClosedByServer(
                        "Query failed - Oracle closed the connection without providing error details. \
                         This typically indicates insufficient privileges or the object doesn't exist.".to_string()
                    ));
                }
            }
        }
    }
}

/// An Oracle database connection.
///
/// This is the main type for interacting with Oracle databases. It provides
/// methods for executing queries, DML statements, PL/SQL blocks, and managing
/// transactions.
///
/// Connections are created using [`Connection::connect`] or
/// [`Connection::connect_with_config`]. For connection pooling, use the
/// `deadpool-oracle` crate.
///
/// # Example
///
/// ```rust,no_run
/// use oracle_thin_rs::{Config, Connection, Value};
///
/// # async fn example() -> oracle_thin_rs::Result<()> {
/// // Create a connection
/// let config = Config::new("localhost", 1521, "FREEPDB1", "user", "password");
/// let conn = Connection::connect_with_config(config).await?;
///
/// // Execute a query
/// let result = conn.query("SELECT * FROM employees WHERE dept_id = :1", &[10.into()]).await?;
/// for row in &result.rows {
///     let name = row.get_by_name("name").and_then(|v| v.as_str()).unwrap_or("");
///     println!("Employee: {}", name);
/// }
///
/// // Execute DML with transaction
/// conn.execute("INSERT INTO logs (msg) VALUES (:1)", &["Hello".into()]).await?;
/// conn.commit().await?;
///
/// // Close the connection
/// conn.close().await?;
/// # Ok(())
/// # }
/// ```
/// Used internally for handling connection redirects (Oracle RAC/SCAN listeners).
#[derive(Debug)]
enum ConnectionResponse {
    /// Server accepted the connection
    Accept(AcceptMessage),
    /// Server is redirecting to a different address
    Redirect(RedirectMessage),
    /// Server refused the connection
    Refuse {
        error_code: Option<u32>,
        message: Option<String>,
    },
    /// Server requests client to resend the CONNECT packet
    /// This is a normal part of TNS protocol handshake, particularly with SCAN listeners
    Resend,
}

/// Oracle database connection
///
/// `Connection` represents an active connection to an Oracle database.
/// It handles the TNS protocol, authentication, and provides methods for
/// executing SQL statements and managing transactions.
///
/// # Example
///
/// ```rust,no_run
/// use oracle_thin_rs::Connection;
///
/// # async fn example() -> oracle_thin_rs::Result<()> {
/// // Connect to database
/// let conn = Connection::connect("localhost:1521/FREEPDB1", "user", "password").await?;
///
/// // Execute a query
/// let result = conn.query("SELECT * FROM employees", &[]).await?;
///
/// // Commit and close
/// conn.commit().await?;
/// conn.close().await?;
/// # Ok(())
/// # }
/// ```
///
/// # Thread Safety
///
/// `Connection` is `Send` and `Sync`, but operations are serialized internally
/// via a mutex. For parallel query execution, use multiple connections (e.g.,
/// via a connection pool).
pub struct Connection {
    inner: Arc<Mutex<ConnectionInner>>,
    config: Config,
    closed: AtomicBool,
    id: u32,
}

// Connection ID counter
static CONNECTION_ID_COUNTER: AtomicU32 = AtomicU32::new(1);

impl Connection {
    /// Create a new connection to an Oracle database
    ///
    /// # Arguments
    ///
    /// * `connect_string` - Connection string in EZConnect format (e.g., "host:port/service")
    /// * `username` - Database username
    /// * `password` - Database password
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let conn = Connection::connect("localhost:1521/ORCLPDB1", "scott", "tiger").await?;
    /// ```
    pub async fn connect(connect_string: &str, username: &str, password: &str) -> Result<Self> {
        let mut config: Config = connect_string.parse()?;
        config.username = username.to_string();
        config.set_password(password);
        Self::connect_with_config(config).await
    }

    /// Create a new connection using a [`Config`].
    ///
    /// This is the preferred way to create connections as it gives full control
    /// over connection parameters including TLS, timeouts, and statement caching.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use oracle_thin_rs::{Config, Connection};
    ///
    /// # async fn example() -> oracle_thin_rs::Result<()> {
    /// let config = Config::new("localhost", 1521, "FREEPDB1", "user", "password")
    ///     .with_statement_cache_size(50);
    ///
    /// let conn = Connection::connect_with_config(config).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connect_with_config(config: Config) -> Result<Self> {
        let id = CONNECTION_ID_COUNTER.fetch_add(1, Ordering::Relaxed);

        // Create TCP connection
        let addr = config.socket_addr();
        let tcp_stream = TcpStream::connect(&addr).await?;

        // Set TCP options
        tcp_stream.set_nodelay(true)?;

        // Wrap with TLS if configured
        let stream = if config.is_tls_enabled() {
            let tls_config = config.tls_config.as_ref().cloned().unwrap_or_default();

            let tls_stream = connect_tls(tcp_stream, &config.host, &tls_config).await?;
            OracleStream::Tls(Box::new(tls_stream))
        } else {
            OracleStream::Plain(tcp_stream)
        };

        let mut inner = ConnectionInner::new_with_cache(config.stmtcachesize);
        inner.stream = Some(stream);
        inner.state = ConnectionState::Connected;

        let conn = Connection {
            inner: inner.into_shared(),
            config,
            closed: AtomicBool::new(false),
            id,
        };

        // Perform connection handshake
        conn.perform_handshake().await?;

        Ok(conn)
    }

    /// Get the connection ID
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Check if the connection is closed
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Mark the connection as closed
    ///
    /// This should be called when the underlying connection is detected as broken.
    /// Once marked closed, `is_closed()` returns true and operations will fail fast.
    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    /// Helper to mark connection as closed if the result is a connection error
    fn handle_result<T>(&self, result: Result<T>) -> Result<T> {
        if let Err(ref e) = result
            && e.is_connection_error()
        {
            self.mark_closed();
        }
        result
    }

    /// Get server information
    pub async fn server_info(&self) -> ServerInfo {
        let inner = self.inner.lock().await;
        inner.server_info.clone()
    }

    /// Get the current connection state
    pub async fn state(&self) -> ConnectionState {
        let inner = self.inner.lock().await;
        inner.state
    }

    /// Perform the connection handshake
    async fn perform_handshake(&self) -> Result<()> {
        // Step 1: Handle connection with redirect support
        self.perform_connection_with_redirects().await?;

        // Step 2: OOB check (required for protocol version >= 318 AND server supports OOB)
        // Both conditions must be met - server must have indicated OOB support in ACCEPT
        let needs_oob_check = {
            let inner = self.inner.lock().await;
            inner.server_info.protocol_version >= crate::constants::version::MIN_OOB_CHECK
                && inner.server_info.supports_oob
        };
        if needs_oob_check {
            self.send_oob_check().await?;
        }

        // Step 3: Protocol negotiation
        self.negotiate_protocol().await?;

        // Step 4: Data types negotiation
        self.negotiate_data_types().await?;

        // Step 5: Authentication
        self.authenticate().await?;

        Ok(())
    }

    /// Perform connection with redirect and resend support
    ///
    /// This method implements the Oracle connection redirect protocol used by:
    /// - Oracle RAC (Real Application Clusters) for load balancing
    /// - SCAN (Single Client Access Name) listeners
    /// - Oracle Connection Manager (CMAN)
    ///
    /// The method loops until an ACCEPT is received, handling:
    /// - REDIRECT: Opens a new connection to the specified address
    /// - RESEND: Retransmits the CONNECT packet on the same connection
    ///
    /// Both redirect and resend count towards MAX_REDIRECTS to prevent infinite loops.
    /// Reference: python-oracledb protocol.pyx lines 247-305
    async fn perform_connection_with_redirects(&self) -> Result<()> {
        let mut retry_count = 0; // Tracks both redirects and resends
        let mut header_flags = 0u8;
        let mut connect_string_override: Option<String> = None;

        loop {
            let response = self
                .send_connect_packet(header_flags, connect_string_override.as_deref())
                .await?;

            match response {
                ConnectionResponse::Accept(_accept) => {
                    // Connection accepted - we're done
                    return Ok(());
                }
                ConnectionResponse::Redirect(redirect) => {
                    if retry_count >= redirect::MAX_REDIRECTS {
                        return Err(Error::TooManyRedirects(redirect::MAX_REDIRECTS));
                    }
                    retry_count += 1;

                    tracing::debug!(
                        "Connection redirected to: {} (attempt {}/{})",
                        redirect.address,
                        retry_count,
                        redirect::MAX_REDIRECTS
                    );

                    // Store connect string from redirect for the next CONNECT packet
                    // This is important as the redirect may include updated service info
                    connect_string_override = redirect.connect_string.clone();

                    // Handle the redirect by reconnecting to the new address
                    self.handle_redirect(redirect).await?;

                    // Set redirect flag for the retry
                    header_flags = packet_flags::REDIRECT;

                    // Loop continues to retry connection
                }
                ConnectionResponse::Resend => {
                    // Server requests retransmission of CONNECT packet
                    // This is normal in SCAN/RAC environments during listener coordination
                    if retry_count >= redirect::MAX_REDIRECTS {
                        return Err(Error::TooManyRedirects(redirect::MAX_REDIRECTS));
                    }
                    retry_count += 1;

                    tracing::debug!(
                        "Server requested RESEND of CONNECT packet (attempt {}/{})",
                        retry_count,
                        redirect::MAX_REDIRECTS
                    );

                    // Keep same header_flags and connect_string_override
                    // Loop continues to resend the CONNECT packet
                }
                ConnectionResponse::Refuse {
                    error_code,
                    message,
                } => {
                    return Err(Error::ConnectionRefused {
                        error_code,
                        message,
                    });
                }
            }
        }
    }

    /// Handle a connection redirect by closing the current connection and opening a new one
    ///
    /// This method:
    /// 1. Extracts the new host and port from the redirect message
    /// 2. Gracefully closes the current TCP/TLS connection (with timeout)
    /// 3. Opens a new TCP connection to the redirected address
    /// 4. Handles TLS if configured or required by redirect
    /// 5. Disables OOB for TCPS connections (per python-oracledb behavior)
    ///
    /// Reference: python-oracledb protocol.pyx lines 275-300
    async fn handle_redirect(&self, redirect: RedirectMessage) -> Result<()> {
        let mut inner = self.inner.lock().await;

        // Gracefully close current connection with timeout to prevent blocking
        if let Some(mut stream) = inner.stream.take() {
            // Best effort graceful shutdown with 2 second timeout
            match tokio::time::timeout(std::time::Duration::from_secs(2), stream.shutdown()).await {
                Ok(Ok(())) => tracing::trace!("Stream closed successfully during redirect"),
                Ok(Err(e)) => tracing::debug!("Stream shutdown error during redirect: {}", e),
                Err(_) => tracing::debug!("Stream shutdown timed out after 2s during redirect"),
            }
        }

        // Extract new connection parameters
        let new_host = redirect.host.clone().ok_or_else(|| {
            Error::InvalidRedirectData(format!("missing host in redirect: {}", redirect.address))
        })?;
        let new_port = redirect.port.unwrap_or(redirect::DEFAULT_PORT);

        // Establish new TCP connection
        let tcp_stream = TcpStream::connect((new_host.as_str(), new_port)).await?;
        tcp_stream.set_nodelay(true)?;

        // Determine if TLS is needed - from config OR if redirect specifies TCPS protocol
        let use_tls = self.config.is_tls_enabled() || redirect.requires_tls();

        let new_stream = if use_tls {
            // Use provided TLS config or create default
            // Default works for servers with public CA certs but may fail for self-signed
            let tls_config = self.config.tls_config.clone().unwrap_or_default();

            let tls_stream = connect_tls(tcp_stream, &new_host, &tls_config).await?;

            // Disable OOB for TCPS connections (asyncio doesn't support OOB processing)
            // Reference: python-oracledb protocol.pyx - sets supports_oob = False for TCPS
            inner.server_info.supports_oob = false;

            OracleStream::Tls(Box::new(tls_stream))
        } else {
            OracleStream::Plain(tcp_stream)
        };

        inner.stream = Some(new_stream);

        Ok(())
    }

    /// Send OOB (Out of Band) check
    /// Required for protocol version >= 318
    async fn send_oob_check(&self) -> Result<()> {
        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        // Step 1: Send raw byte "!" (0x21) for OOB check
        inner.send(&[0x21]).await?;

        // Step 2: Send MARKER packet with Reset
        let marker_payload = [1u8, 0u8, crate::constants::MarkerType::Reset as u8];
        let mut packet_buf = WriteBuffer::new();

        if large_sdu {
            packet_buf.write_u32_be((PACKET_HEADER_SIZE + marker_payload.len()) as u32)?;
        } else {
            packet_buf.write_u16_be((PACKET_HEADER_SIZE + marker_payload.len()) as u16)?;
            packet_buf.write_u16_be(0)?; // Checksum
        }
        packet_buf.write_u8(PacketType::Marker as u8)?;
        packet_buf.write_u8(0)?; // Flags
        packet_buf.write_u16_be(0)?; // Header checksum
        packet_buf.write_bytes(&marker_payload)?;

        inner.send(&packet_buf.freeze()).await?;

        // Step 3: Wait for OOB reset response
        // The server sends back a MARKER packet or reset acknowledgment
        let response = inner.receive().await?;

        // Validate response - should be a MARKER packet type (12)
        if response.len() > 4 && response[4] == PacketType::Marker as u8 {
            Ok(())
        } else {
            // Server might just acknowledge without a specific packet
            // This is acceptable in some Oracle versions
            Ok(())
        }
    }

    /// Send the initial CONNECT packet
    ///
    /// # Arguments
    /// * `header_flags` - Flags to set in the packet header (e.g., REDIRECT flag after redirect)
    /// * `connect_string_override` - Optional connect string from a redirect to use instead of config
    ///
    /// Returns a ConnectionResponse indicating whether the server accepted, redirected, or refused the connection.
    async fn send_connect_packet(
        &self,
        header_flags: u8,
        connect_string_override: Option<&str>,
    ) -> Result<ConnectionResponse> {
        // Create ConnectMessage
        let mut connect_msg = if let Some(connect_str) = connect_string_override {
            ConnectMessage::from_config_with_connect_string(&self.config, connect_str)
        } else {
            ConnectMessage::from_config(&self.config)
        };

        // Set packet flags (REDIRECT flag after a redirect)
        connect_msg.packet_flags = header_flags;

        // Build and send CONNECT packet
        let (connect_packet, continuation) =
            connect_msg.build_with_continuation_and_flags(header_flags)?;

        {
            let mut inner = self.inner.lock().await;
            inner.send(&connect_packet).await?;
            if let Some(data_packet) = continuation {
                inner.send(&data_packet).await?;
            }
        }

        // Wait for response
        let response_bytes = {
            let mut inner = self.inner.lock().await;
            inner.receive().await?
        };

        // Parse response packet type
        if response_bytes.len() < PACKET_HEADER_SIZE {
            return Err(Error::PacketTooShort {
                expected: PACKET_HEADER_SIZE,
                actual: response_bytes.len(),
            });
        }

        let packet_type = response_bytes[4];

        match packet_type {
            2 => {
                // ACCEPT - parse the accept message
                let packet = crate::packet::Packet::from_bytes(response_bytes)?;
                let accept = crate::messages::AcceptMessage::parse(&packet)?;

                let mut inner = self.inner.lock().await;

                // Set large_sdu mode if protocol version >= 315
                let large_sdu = accept.uses_large_sdu();
                inner.large_sdu = large_sdu;

                // Update server info
                inner.server_info.protocol_version = accept.protocol_version;
                inner.server_info.supports_oob = accept.supports_oob;
                inner.sdu_size = accept.sdu.min(65535) as u16;

                // Update capabilities with protocol info
                inner.capabilities.adjust_for_protocol(
                    accept.protocol_version,
                    accept.service_options,
                    accept.flags2,
                );

                // Clone capabilities before borrowing protocol
                let updated_caps = inner.capabilities.clone();

                // Update protocol with large_sdu and new capabilities
                if let Some(ref mut protocol) = inner.protocol {
                    protocol.set_large_sdu(large_sdu);
                    protocol.set_capabilities(updated_caps);
                }

                inner.state = ConnectionState::Connected;
                Ok(ConnectionResponse::Accept(accept))
            }
            4 => {
                // REFUSE
                Ok(ConnectionResponse::Refuse {
                    error_code: None,
                    message: Some("Connection refused by server".to_string()),
                })
            }
            5 => {
                // REDIRECT
                let packet = crate::packet::Packet::from_bytes(response_bytes)?;
                let redirect = crate::messages::RedirectMessage::parse(&packet)?;
                Ok(ConnectionResponse::Redirect(redirect))
            }
            11 => {
                // RESEND
                Ok(ConnectionResponse::Resend)
            }
            9 => {
                // ABORT - server aborted the connection
                Err(Error::ConnectionClosedByServer(
                    "server aborted connection during handshake".to_string(),
                ))
            }
            12 => {
                // MARKER packet received during connect
                // Per python-oracledb: perform reset and then read actual response
                // The server sends MARKER to signal a break, we must reset and continue
                self.handle_marker_and_read_response().await
            }
            14 => {
                // CONTROL - treat as resend (server coordination)
                Ok(ConnectionResponse::Resend)
            }
            _ => Err(Error::ProtocolError(format!(
                "Unexpected packet type during connect: {}",
                packet_type
            ))),
        }
    }

    /// Handle MARKER packet during connect by performing reset and reading actual response
    ///
    /// When a MARKER packet is received during connection setup, we must:
    /// 1. Send a RESET marker to the server
    /// 2. Wait for the server's RESET acknowledgment
    /// 3. Read the actual response packet (ACCEPT, REFUSE, REDIRECT, etc.)
    ///
    /// This follows python-oracledb's behavior in protocol.pyx `_reset` method.
    async fn handle_marker_and_read_response(&self) -> Result<ConnectionResponse> {
        let mut inner = self.inner.lock().await;

        // Send RESET marker
        let marker_payload = [1u8, 0u8, crate::constants::MarkerType::Reset as u8];
        let mut packet_buf = WriteBuffer::new();

        // Build RESET marker packet
        if inner.large_sdu {
            packet_buf.write_u32_be((PACKET_HEADER_SIZE + marker_payload.len()) as u32)?;
        } else {
            packet_buf.write_u16_be((PACKET_HEADER_SIZE + marker_payload.len()) as u16)?;
            packet_buf.write_u16_be(0)?; // Checksum
        }
        packet_buf.write_u8(PacketType::Marker as u8)?;
        packet_buf.write_u8(0)?; // Flags
        packet_buf.write_u16_be(0)?; // Header checksum
        packet_buf.write_bytes(&marker_payload)?;

        inner.send(&packet_buf.freeze()).await?;

        // Read and discard packets until we receive RESET marker back
        loop {
            let response = inner.receive().await?;

            if response.len() < PACKET_HEADER_SIZE {
                return Err(Error::PacketTooShort {
                    expected: PACKET_HEADER_SIZE,
                    actual: response.len(),
                });
            }

            let pkt_type = response[4];

            if pkt_type == PacketType::Marker as u8 {
                // Check if it's a RESET marker (marker type at offset 10)
                if response.len() >= PACKET_HEADER_SIZE + 3 {
                    let marker_type = response[PACKET_HEADER_SIZE + 2];
                    if marker_type == crate::constants::MarkerType::Reset as u8 {
                        break;
                    }
                }
            }
        }

        // Skip any additional MARKER packets and read actual response
        let response_bytes = loop {
            let response = inner.receive().await?;

            if response.len() < PACKET_HEADER_SIZE {
                return Err(Error::PacketTooShort {
                    expected: PACKET_HEADER_SIZE,
                    actual: response.len(),
                });
            }

            let pkt_type = response[4];

            // Skip additional MARKER packets
            if pkt_type != PacketType::Marker as u8 {
                break response;
            }
        };

        // Release lock before processing response (we may need it again for ACCEPT)
        drop(inner);

        // Parse the actual response packet
        let packet_type = response_bytes[4];

        match packet_type {
            2 => {
                // ACCEPT
                let packet = crate::packet::Packet::from_bytes(response_bytes)?;
                let accept = crate::messages::AcceptMessage::parse(&packet)?;

                let mut inner = self.inner.lock().await;

                let large_sdu = accept.uses_large_sdu();
                inner.large_sdu = large_sdu;
                inner.server_info.protocol_version = accept.protocol_version;
                inner.server_info.supports_oob = accept.supports_oob;
                inner.sdu_size = accept.sdu.min(65535) as u16;
                inner.capabilities.adjust_for_protocol(
                    accept.protocol_version,
                    accept.service_options,
                    accept.flags2,
                );

                let updated_caps = inner.capabilities.clone();
                if let Some(ref mut protocol) = inner.protocol {
                    protocol.set_large_sdu(large_sdu);
                    protocol.set_capabilities(updated_caps);
                }

                inner.state = ConnectionState::Connected;
                Ok(ConnectionResponse::Accept(accept))
            }
            4 => {
                // REFUSE
                let packet = crate::packet::Packet::from_bytes(response_bytes)?;
                let refuse = crate::messages::RefuseMessage::parse(&packet).map_err(|_| {
                    Error::ConnectionRefused {
                        error_code: None,
                        message: Some("Connection refused by server".into()),
                    }
                })?;

                Ok(ConnectionResponse::Refuse {
                    error_code: refuse.error_code,
                    message: refuse.data,
                })
            }
            5 => {
                // REDIRECT
                let packet = crate::packet::Packet::from_bytes(response_bytes)?;
                let redirect = crate::messages::RedirectMessage::parse(&packet)?;
                Ok(ConnectionResponse::Redirect(redirect))
            }
            11 => {
                // RESEND
                Ok(ConnectionResponse::Resend)
            }
            _ => Err(Error::ProtocolError(format!(
                "Unexpected packet type after MARKER reset: {}",
                packet_type
            ))),
        }
    }

    /// Negotiate protocol version and capabilities
    ///
    /// Uses direct send/receive (not the Protocol layer) because Protocol
    /// negotiation responses don't set boundary flags like EOF or END_OF_RESPONSE.
    async fn negotiate_protocol(&self) -> Result<()> {
        use crate::messages::ProtocolMessage;

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        // Build protocol request (includes header)
        let protocol_msg = ProtocolMessage::new();
        let packet = protocol_msg.build_request(large_sdu)?;
        inner.send(&packet).await?;

        // Receive response (single packet, no boundary checking)
        let response = inner.receive().await?;

        // Validate packet type (at offset 4 for both SDU modes)
        if response.len() <= 4 || response[4] != PacketType::Data as u8 {
            return Err(Error::ProtocolError(
                "Protocol negotiation failed".to_string(),
            ));
        }

        // Parse the Protocol response to extract server capabilities
        // The payload starts after the 8-byte header
        let payload = &response[PACKET_HEADER_SIZE..];
        let mut protocol_msg = ProtocolMessage::new();
        protocol_msg.parse_response(payload, &mut inner.capabilities)?;

        // Update server info with banner
        if let Some(banner) = &protocol_msg.server_banner {
            inner.server_info.banner = banner.clone();
        }

        // Update the Protocol layer with the new capabilities
        let updated_caps = inner.capabilities.clone();
        if let Some(ref mut protocol) = inner.protocol {
            protocol.set_capabilities(updated_caps);
        }

        inner.state = ConnectionState::Negotiating;
        Ok(())
    }

    /// Negotiate data types
    ///
    /// Uses direct send/receive like negotiate_protocol because DataTypes
    /// responses also don't set boundary flags.
    async fn negotiate_data_types(&self) -> Result<()> {
        use crate::messages::DataTypesMessage;

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        // Build data types request using DataTypesMessage (includes all ~320 data types)
        let data_types_msg = DataTypesMessage::new();
        let packet = data_types_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&packet).await?;

        // Receive response (single packet, no boundary checking)
        let response = inner.receive().await?;

        // Basic validation - packet type is at offset 4 regardless of large_sdu
        if response.len() > 4 && response[4] == PacketType::Data as u8 {
            inner.state = ConnectionState::Negotiating;
            Ok(())
        } else {
            Err(Error::ProtocolError(
                "Data types negotiation failed".to_string(),
            ))
        }
    }

    /// Perform authentication
    async fn authenticate(&self) -> Result<()> {
        let service_name = match &self.config.service {
            ServiceMethod::ServiceName(name) => name.clone(),
            ServiceMethod::Sid(sid) => sid.clone(),
        };

        // Get capabilities and protocol for authentication
        let (capabilities, large_sdu) = {
            let inner = self.inner.lock().await;
            (
                inner.capabilities.clone(),
                inner.capabilities.protocol_version >= 318,
            )
        };

        let mut auth = AuthMessage::with_capabilities(
            &self.config.username,
            self.config.password().as_bytes(),
            &service_name,
            capabilities,
            large_sdu,
        );

        // Phase one: send username and session info
        // IMPORTANT: We must release inner lock before calling Protocol methods,
        // because Protocol's transport needs to acquire inner lock for I/O.
        {
            // Extract protocol (take ownership temporarily)
            let mut protocol = {
                let mut inner = self.inner.lock().await;
                inner
                    .protocol
                    .take()
                    .ok_or(Error::Internal("Protocol not initialized".into()))?
            };

            // Use Protocol to process phase one (no lock held)
            protocol.process_single_message(&mut auth).await?;

            // Re-acquire lock to restore protocol and apply session state
            let mut inner = self.inner.lock().await;
            if let Some(state) = protocol.take_last_session_state() {
                inner.apply_session_state(state);
            }
            inner.protocol = Some(protocol);
        }

        // Phase two: send encrypted password (if needed)
        if auth.phase() == AuthPhase::Two {
            // Extract protocol again
            let mut protocol = {
                let mut inner = self.inner.lock().await;
                inner
                    .protocol
                    .take()
                    .ok_or(Error::Internal("Protocol not initialized".into()))?
            };

            // Use Protocol to process phase two (no lock held)
            protocol.process_single_message(&mut auth).await?;

            // Re-acquire lock to restore protocol and apply session state
            let mut inner = self.inner.lock().await;
            if let Some(state) = protocol.take_last_session_state() {
                inner.apply_session_state(state);
            }
            inner.protocol = Some(protocol);
        }

        // Verify authentication completed
        if !auth.is_complete() {
            return Err(Error::AuthenticationFailed(
                "Authentication did not complete".to_string(),
            ));
        }

        // Store combo key for later use (encrypted data)
        let mut inner = self.inner.lock().await;
        if let Some(combo_key) = auth.combo_key() {
            inner.capabilities.combo_key = Some(combo_key.to_vec());
        }
        // Auth used sequence numbers 1 and 2, set to 2 so next is 3
        inner.sequence_number = 2;
        inner.state = ConnectionState::Ready;

        Ok(())
    }

    /// Execute a SQL statement and return the result
    ///
    /// # Arguments
    ///
    /// * `sql` - SQL statement to execute
    /// * `params` - Bind parameters (use `Value::Integer`, `Value::String`, etc.)
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use oracle_thin_rs::Value;
    ///
    /// // Query with bind parameters
    /// let result = conn.execute(
    ///     "SELECT * FROM employees WHERE department_id = :1",
    ///     &[Value::Integer(10)]
    /// ).await?;
    ///
    /// // DML with bind parameters
    /// let result = conn.execute(
    ///     "UPDATE employees SET salary = :1 WHERE employee_id = :2",
    ///     &[Value::Integer(50000), Value::Integer(100)]
    /// ).await?;
    /// println!("Rows affected: {}", result.rows_affected);
    /// ```
    pub async fn execute(&self, sql: &str, params: &[Value]) -> Result<QueryResult> {
        self.ensure_ready().await?;

        // Check statement cache for existing prepared statement
        let (statement, from_cache) = {
            let mut inner = self.inner.lock().await;
            if let Some(ref mut cache) = inner.statement_cache {
                if let Some(cached_stmt) = cache.get(sql) {
                    tracing::trace!(
                        sql = sql,
                        cursor_id = cached_stmt.cursor_id(),
                        "Using cached statement (execute)"
                    );
                    (cached_stmt, true)
                } else {
                    (Statement::new(sql), false)
                }
            } else {
                (Statement::new(sql), false)
            }
        };

        let result = match statement.statement_type() {
            StatementType::Query => self.execute_query_with_params(&statement, params).await,
            _ => self.execute_dml_with_params(&statement, params).await,
        };

        // Return statement to cache or cache it for the first time
        match &result {
            Ok(query_result) => {
                let mut inner = self.inner.lock().await;
                if let Some(ref mut cache) = inner.statement_cache {
                    // Determine if cursor should be marked closed based on statement type
                    let should_close_cursor = if statement.statement_type() == StatementType::Query
                    {
                        // Queries: close only if all rows fetched
                        !query_result.has_more_rows
                    } else {
                        // DML/DDL/PL-SQL: always close (no fetch phase)
                        true
                    };

                    if from_cache {
                        cache.return_statement(sql);
                        if should_close_cursor {
                            cache.mark_cursor_closed(sql);
                        }
                    } else if query_result.cursor_id > 0 && !statement.is_ddl() {
                        let mut stmt_to_cache = statement.clone();
                        stmt_to_cache.set_cursor_id(query_result.cursor_id);
                        stmt_to_cache.set_executed(true);
                        cache.put(sql.to_string(), stmt_to_cache);
                        if should_close_cursor {
                            cache.mark_cursor_closed(sql);
                        }
                    }
                }
            }
            Err(_) => {
                // On error, return to cache and mark cursor closed (unknown state)
                if from_cache {
                    let mut inner = self.inner.lock().await;
                    if let Some(ref mut cache) = inner.statement_cache {
                        cache.return_statement(sql);
                        cache.mark_cursor_closed(sql);
                    }
                }
            }
        }

        result
    }

    /// Execute a query and return rows
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use oracle_thin_rs::Value;
    ///
    /// let result = conn.query(
    ///     "SELECT * FROM employees WHERE salary > :1",
    ///     &[Value::Integer(50000)]
    /// ).await?;
    /// ```
    pub async fn query(&self, sql: &str, params: &[Value]) -> Result<QueryResult> {
        self.ensure_ready().await?;

        // Check statement cache for existing prepared statement
        let (statement, from_cache) = {
            let mut inner = self.inner.lock().await;
            if let Some(ref mut cache) = inner.statement_cache {
                if let Some(cached_stmt) = cache.get(sql) {
                    tracing::trace!(
                        sql = sql,
                        cursor_id = cached_stmt.cursor_id(),
                        "Using cached statement"
                    );
                    (cached_stmt, true)
                } else {
                    (Statement::new(sql), false)
                }
            } else {
                (Statement::new(sql), false)
            }
        };

        // If using cached statement, save the columns (Oracle won't resend on reexecute)
        let cached_columns = if from_cache {
            Some(statement.columns().to_vec())
        } else {
            None
        };

        let mut result = self.execute_query_with_params(&statement, params).await;

        // For cached statements, restore columns if Oracle didn't send them
        if let (Ok(query_result), Some(columns)) = (&mut result, cached_columns)
            && query_result.columns.is_empty()
            && !columns.is_empty()
        {
            query_result.columns = columns;
        }

        // Return statement to cache or cache it for the first time
        match &result {
            Ok(query_result) => {
                let mut inner = self.inner.lock().await;
                if let Some(ref mut cache) = inner.statement_cache {
                    if from_cache {
                        // Return to cache
                        cache.return_statement(sql);

                        // Mark cursor as closed if query completed
                        // Following python-oracledb: closed cursors cannot be reexecuted
                        if !query_result.has_more_rows {
                            cache.mark_cursor_closed(sql);
                            tracing::trace!(
                                sql = sql,
                                cursor_id = query_result.cursor_id,
                                "Query completed, cursor closed by Oracle"
                            );
                        }
                    } else if query_result.cursor_id > 0 && !statement.is_ddl() {
                        // Cache the newly prepared statement with cursor_id and columns
                        let mut stmt_to_cache = statement.clone();
                        stmt_to_cache.set_cursor_id(query_result.cursor_id);
                        stmt_to_cache.set_executed(true);
                        stmt_to_cache.set_columns(query_result.columns.clone());
                        cache.put(sql.to_string(), stmt_to_cache);

                        // If query completed immediately, mark cursor as closed
                        if !query_result.has_more_rows {
                            cache.mark_cursor_closed(sql);
                        }
                    }
                }
            }
            Err(_) => {
                // On error, still return statement to cache if it came from there
                // Mark cursor as closed since state is unknown after error
                if from_cache {
                    let mut inner = self.inner.lock().await;
                    if let Some(ref mut cache) = inner.statement_cache {
                        cache.return_statement(sql);
                        cache.mark_cursor_closed(sql);
                    }
                }
            }
        }

        self.handle_result(result)
    }

    /// Execute DML (INSERT, UPDATE, DELETE) and return rows affected
    pub async fn execute_dml_sql(&self, sql: &str, params: &[Value]) -> Result<u64> {
        self.ensure_ready().await?;

        // Check statement cache for existing prepared statement
        let (statement, from_cache) = {
            let mut inner = self.inner.lock().await;
            if let Some(ref mut cache) = inner.statement_cache {
                if let Some(cached_stmt) = cache.get(sql) {
                    tracing::trace!(
                        sql = sql,
                        cursor_id = cached_stmt.cursor_id(),
                        "Using cached DML statement"
                    );
                    (cached_stmt, true)
                } else {
                    (Statement::new(sql), false)
                }
            } else {
                (Statement::new(sql), false)
            }
        };

        let result = self.execute_dml_with_params(&statement, params).await;

        // Return statement to cache or cache it for the first time
        match &result {
            Ok(query_result) => {
                let mut inner = self.inner.lock().await;
                if let Some(ref mut cache) = inner.statement_cache {
                    if from_cache {
                        cache.return_statement(sql);
                        // DML cursors are always closed after execution (no fetch)
                        // Mark cursor as closed to get a fresh cursor on next execution
                        cache.mark_cursor_closed(sql);
                    } else if query_result.cursor_id > 0 && !statement.is_ddl() {
                        let mut stmt_to_cache = statement.clone();
                        stmt_to_cache.set_cursor_id(query_result.cursor_id);
                        stmt_to_cache.set_executed(true);
                        cache.put(sql.to_string(), stmt_to_cache);
                        // Mark cursor as closed immediately for DML
                        cache.mark_cursor_closed(sql);
                    }
                }
            }
            Err(_) => {
                // On error, return to cache and mark cursor closed (unknown state)
                if from_cache {
                    let mut inner = self.inner.lock().await;
                    if let Some(ref mut cache) = inner.statement_cache {
                        cache.return_statement(sql);
                        cache.mark_cursor_closed(sql);
                    }
                }
            }
        }

        self.handle_result(result).map(|r| r.rows_affected)
    }

    /// Execute a PL/SQL block with IN/OUT/INOUT parameters
    ///
    /// This method allows execution of PL/SQL anonymous blocks or procedure calls
    /// that have OUT or IN OUT parameters. The `params` slice specifies the direction
    /// and type of each bind parameter.
    ///
    /// # Arguments
    ///
    /// * `sql` - The PL/SQL block or procedure call
    /// * `params` - The bind parameters with direction information
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use oracle_thin_rs::{Connection, BindParam, OracleType, Value};
    ///
    /// // Call a procedure with IN and OUT parameters
    /// let result = conn.execute_plsql(
    ///     "BEGIN get_employee_name(:1, :2); END;",
    ///     &[
    ///         BindParam::input(Value::Integer(100)),           // IN: employee_id
    ///         BindParam::output(OracleType::Varchar, 100),     // OUT: employee_name
    ///     ]
    /// ).await?;
    ///
    /// // Get the OUT parameter value
    /// let name = result.get_string(0).unwrap_or("Unknown");
    /// println!("Employee name: {}", name);
    /// ```
    ///
    /// # REF CURSOR Example
    ///
    /// ```rust,ignore
    /// use oracle_thin_rs::{Connection, BindParam, Value};
    ///
    /// // Call a procedure that returns a REF CURSOR
    /// let result = conn.execute_plsql(
    ///     "BEGIN OPEN :1 FOR SELECT * FROM employees; END;",
    ///     &[BindParam::output_cursor()]
    /// ).await?;
    ///
    /// // Get the cursor ID and fetch rows
    /// if let Some(cursor_id) = result.get_cursor_id(0) {
    ///     let rows = conn.fetch_cursor(cursor_id, 100).await?;
    ///     for row in rows {
    ///         println!("{:?}", row);
    ///     }
    /// }
    /// ```
    pub async fn execute_plsql(&self, sql: &str, params: &[BindParam]) -> Result<PlsqlResult> {
        self.ensure_ready().await?;

        let statement = Statement::new(sql);

        // Build values for bind parameters
        // IN params: use provided value or Null
        // OUT params: use placeholder value (required for metadata, server ignores actual value)
        // INOUT params: use provided value or Null
        let bind_values: Vec<Value> = params
            .iter()
            .map(|p| {
                if p.direction == BindDirection::Output {
                    // OUT params get a placeholder based on their type
                    // Oracle still needs a value sent in the request (even though it's ignored)
                    p.placeholder_value()
                } else {
                    // IN and INOUT params use the provided value or Null
                    p.value.clone().unwrap_or(Value::Null)
                }
            })
            .collect();

        // Build bind metadata for proper buffer sizes
        // For OUTPUT params, use the user-specified buffer_size
        // For INPUT params, derive buffer_size from the actual value
        let bind_metadata: Vec<crate::messages::BindMetadata> = params
            .iter()
            .zip(bind_values.iter())
            .map(|(p, v)| {
                let buffer_size = if p.buffer_size > 0 {
                    p.buffer_size
                } else {
                    // Derive from value
                    match v {
                        Value::String(s) => std::cmp::max(s.len() as u32, 1),
                        Value::Bytes(b) => std::cmp::max(b.len() as u32, 1),
                        Value::Integer(_) | Value::Number(_) => 22, // Oracle NUMBER max size
                        Value::Float(_) => 8,                       // BINARY_DOUBLE
                        Value::Boolean(_) => 1,
                        Value::Timestamp(_) => 13,
                        Value::Date(_) => 7,
                        Value::RowId(_) => 18,
                        _ => 100, // Default fallback
                    }
                };
                crate::messages::BindMetadata {
                    oracle_type: p.oracle_type,
                    buffer_size,
                }
            })
            .collect();

        // Create execute message with PL/SQL options
        let options = ExecuteOptions::for_plsql();
        let mut execute_msg = ExecuteMessage::new(&statement, options);
        execute_msg.set_bind_values(bind_values);
        execute_msg.set_bind_metadata(bind_metadata);

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;
        let seq_num = inner.next_sequence_number();
        execute_msg.set_sequence_number(seq_num);
        let request = execute_msg.build_request_with_sdu(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive response with OutOfPackets handling for multi-packet support
        // PL/SQL OUT parameters can contain CLOB data spanning multiple packets
        let caps = inner.capabilities.clone();
        let params_clone = params.to_vec();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty PL/SQL response".to_string()));
            }

            // Check for MARKER packet (indicates error - requires reset protocol)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                // Handle marker reset protocol and get the error packet
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                // Parse error response to extract the actual Oracle error
                let _: QueryResult = ResponseParser::parse_error_response(payload)?;
                return Err(Error::Protocol("PL/SQL execution failed".to_string()));
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            match ResponseParser::parse_plsql_response(&accumulated_payload, &caps, &params_clone) {
                Ok(result) => return Ok(result),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Execute a batch of DML statements with multiple rows of bind values
    ///
    /// This method efficiently executes the same SQL statement multiple times
    /// with different bind values (executemany pattern).
    ///
    /// # Arguments
    ///
    /// * `batch` - The batch containing SQL and rows of bind values
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use oracle_thin_rs::{Connection, BatchBuilder, Value};
    ///
    /// let batch = BatchBuilder::new("INSERT INTO users (id, name) VALUES (:1, :2)")
    ///     .add_row(vec![Value::Integer(1), Value::String("Alice".to_string())])
    ///     .add_row(vec![Value::Integer(2), Value::String("Bob".to_string())])
    ///     .with_row_counts()
    ///     .build();
    ///
    /// let result = conn.execute_batch(&batch).await?;
    /// println!("Total rows affected: {}", result.total_rows_affected);
    /// ```
    pub async fn execute_batch(&self, batch: &BatchBinds) -> Result<BatchResult> {
        self.ensure_ready().await?;

        // Validate the batch
        batch.validate()?;

        if batch.rows.is_empty() {
            return Ok(BatchResult::new());
        }

        // Build execute options for batch DML
        let mut options = ExecuteOptions::for_dml(batch.options.auto_commit);
        options.num_execs = batch.rows.len() as u32;
        options.batch_errors = batch.options.batch_errors;
        options.dml_row_counts = batch.options.array_dml_row_counts;

        // Create execute message with batch bind values
        let mut execute_msg = ExecuteMessage::new(&batch.statement, options);
        execute_msg.set_batch_bind_values(batch.rows.clone());

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;
        let seq_num = inner.next_sequence_number();
        execute_msg.set_sequence_number(seq_num);
        let request = execute_msg.build_request_with_sdu(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive response with OutOfPackets handling for multi-packet support
        let ttc_field_version = inner.capabilities.ttc_field_version;
        let batch_size = batch.rows.len();
        let array_dml_row_counts = batch.options.array_dml_row_counts;
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty batch response".to_string()));
            }

            // Check packet type - handle MARKER packets
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                // Handle BREAK/RESET protocol and use the returned data response
                let marker_response = self.handle_marker_protocol(&mut inner, response).await?;
                let payload = &marker_response[PACKET_HEADER_SIZE..];
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else {
                // Accumulate normal data payload
                let payload = &response[PACKET_HEADER_SIZE..];
                if is_first_packet {
                    accumulated_payload.extend_from_slice(payload);
                    is_first_packet = false;
                } else if payload.len() > 2 {
                    accumulated_payload.extend_from_slice(&payload[2..]);
                }
            }

            match self.parse_batch_response(
                &accumulated_payload,
                batch_size,
                array_dml_row_counts,
                ttc_field_version,
            ) {
                Ok(result) => return Ok(result),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Handle MARKER packet protocol (BREAK/RESET)
    async fn handle_marker_protocol(
        &self,
        inner: &mut ConnectionInner,
        initial_response: Bytes,
    ) -> Result<Bytes> {
        // Extract marker type from packet
        let marker_type = if initial_response.len() >= PACKET_HEADER_SIZE + 3 {
            initial_response[PACKET_HEADER_SIZE + 2]
        } else {
            1 // Assume BREAK
        };

        if marker_type == 1 {
            // BREAK marker - send RESET and wait for response
            self.send_marker(inner, 2).await?;

            // Wait for RESET marker back
            loop {
                match inner.receive().await {
                    Ok(pkt) => {
                        if pkt.len() < PACKET_HEADER_SIZE + 1 {
                            break;
                        }
                        let pkt_type = pkt[4];
                        if pkt_type == PacketType::Marker as u8 {
                            if pkt.len() >= PACKET_HEADER_SIZE + 3 {
                                let mk_type = pkt[PACKET_HEADER_SIZE + 2];
                                if mk_type == 2 {
                                    // Got RESET marker, break out
                                    break;
                                }
                            }
                        } else if pkt_type == PacketType::Data as u8 {
                            // Got DATA packet - return it as the response
                            return Ok(pkt);
                        } else {
                            break;
                        }
                    }
                    Err(e) => {
                        inner.state = ConnectionState::Closed;
                        return Err(e);
                    }
                }
            }

            // After RESET, continue receiving until we get DATA packet
            loop {
                match inner.receive().await {
                    Ok(pkt) => {
                        let pkt_type = pkt[4];
                        if pkt_type == PacketType::Marker as u8 {
                            continue;
                        } else if pkt_type == PacketType::Data as u8 {
                            return Ok(pkt);
                        } else {
                            return Err(Error::Protocol(format!(
                                "Unexpected packet type {} after reset",
                                pkt_type
                            )));
                        }
                    }
                    Err(e) => {
                        inner.state = ConnectionState::Closed;
                        return Err(e);
                    }
                }
            }
        }

        Ok(initial_response)
    }

    /// Parse batch execution response
    fn parse_batch_response(
        &self,
        payload: &[u8],
        batch_size: usize,
        want_row_counts: bool,
        ttc_field_version: u8,
    ) -> Result<BatchResult> {
        if payload.len() < 3 {
            return Err(Error::Protocol("Batch response too short".to_string()));
        }

        let mut buf = ReadBuffer::from_slice(payload);

        // Skip data flags
        buf.skip(2)?;

        let mut rows_affected: u64 = 0;
        let mut row_counts: Option<Vec<u64>> = None;
        let mut end_of_response = false;

        // Process messages until end_of_response or out of data
        while !end_of_response && buf.remaining() > 0 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                // Error (4) - may contain error or success info
                x if x == MessageType::Error as u8 => {
                    let (error_code, error_msg, _cid, row_count) =
                        self.parse_error_info_with_rowcount(&mut buf, ttc_field_version)?;
                    rows_affected = row_count;
                    if error_code != 0 && error_code != 1403 {
                        return Err(Error::OracleError {
                            code: error_code,
                            message: error_msg.unwrap_or_default(),
                        });
                    }
                    // Error is terminal for Oracle 19c
                    end_of_response = true;
                }

                // Parameter (8) - return parameters (may contain row counts)
                x if x == MessageType::Parameter as u8 => {
                    if let Some(counts) =
                        self.parse_return_parameters_internal(&mut buf, want_row_counts)?
                    {
                        row_counts = Some(counts);
                    }
                }

                // Status (9) - call status
                x if x == MessageType::Status as u8 => {
                    let _call_status = buf.read_ub4()?;
                    let _end_to_end_seq = buf.read_ub2()?;
                    // Status is terminal for Oracle 19c
                    end_of_response = true;
                }

                // BitVector (21)
                21 => {
                    let _num_columns_sent = buf.read_ub2()?;
                    if buf.remaining() > 0 {
                        let _byte = buf.read_u8()?;
                    }
                }

                // End of Response (29) - explicit end marker
                29 => {
                    end_of_response = true;
                }

                _ => {
                    // Unknown message type - continue processing
                }
            }
        }

        // If we exited the loop without finding a terminal message, we need more data
        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        let mut result = BatchResult::new();
        result.total_rows_affected = rows_affected;
        result.success_count = batch_size;
        result.row_counts = row_counts;

        Ok(result)
    }

    // ==================== Cursor Operations ====================

    /// Fetch more rows from an open cursor
    ///
    /// This method is used when a query result has `has_more_rows == true`
    /// to retrieve additional rows from the server.
    ///
    /// # Arguments
    ///
    /// * `cursor_id` - The cursor ID from a previous query result
    /// * `columns` - Column information from the original query
    /// * `fetch_size` - Number of rows to fetch
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let mut result = conn.query("SELECT * FROM large_table", &[]).await?;
    /// let mut all_rows = result.rows.clone();
    ///
    /// while result.has_more_rows {
    ///     result = conn.fetch_more(result.cursor_id, &result.columns, 100).await?;
    ///     all_rows.extend(result.rows);
    /// }
    /// ```
    pub async fn fetch_more(
        &self,
        cursor_id: u16,
        columns: &[ColumnInfo],
        fetch_size: u32,
    ) -> Result<QueryResult> {
        self.ensure_ready().await?;

        // Build fetch message
        let fetch_msg = FetchMessage::new(cursor_id, fetch_size);

        let mut inner = self.inner.lock().await;
        let request = fetch_msg.build_request(&inner.capabilities)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling for multi-packet support
        let caps = inner.capabilities.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty fetch response".to_string()));
            }

            // Check for MARKER packet (indicates error)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                return ResponseParser::parse_error_response(payload);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            match ResponseParser::parse_fetch_response(&accumulated_payload, columns, &caps) {
                Ok(result) => return Ok(result),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Fetch rows from a REF CURSOR
    ///
    /// This method fetches rows from a REF CURSOR that was returned from a
    /// PL/SQL procedure or function. The cursor contains the column metadata
    /// and cursor ID needed to fetch the rows.
    ///
    /// # Arguments
    ///
    /// * `cursor` - The REF CURSOR returned from PL/SQL
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use oracle_thin_rs::{Connection, BindParam, Value};
    ///
    /// // Call a procedure that returns a REF CURSOR
    /// let result = conn.execute_plsql(
    ///     "BEGIN OPEN :1 FOR SELECT id, name FROM employees; END;",
    ///     &[BindParam::output_cursor()]
    /// ).await?;
    ///
    /// // Get the cursor and fetch rows
    /// if let Value::Cursor(cursor) = &result.out_values[0] {
    ///     let rows = conn.fetch_cursor(cursor).await?;
    ///     println!("Fetched {} rows", rows.row_count());
    ///     for row in &rows.rows {
    ///         println!("{:?}", row);
    ///     }
    /// }
    /// ```
    pub async fn fetch_cursor(&self, cursor: &crate::types::RefCursor) -> Result<QueryResult> {
        self.fetch_cursor_with_size(cursor, 100).await
    }

    /// Fetch rows from a REF CURSOR with a specified fetch size
    ///
    /// This is the same as `fetch_cursor` but allows specifying how many
    /// rows to fetch at once.
    ///
    /// REF CURSORs use an ExecuteMessage with only the FETCH option because
    /// the cursor is already open from the PL/SQL execution. The cursor_id
    /// and column metadata were obtained when the REF CURSOR was returned.
    ///
    /// # Arguments
    ///
    /// * `cursor` - The REF CURSOR returned from PL/SQL
    /// * `fetch_size` - Number of rows to fetch (default is 100)
    pub async fn fetch_cursor_with_size(
        &self,
        cursor: &crate::types::RefCursor,
        fetch_size: u32,
    ) -> Result<QueryResult> {
        use crate::messages::ExecuteMessage;

        if cursor.cursor_id() == 0 {
            return Err(Error::InvalidCursor(
                "Cursor ID is 0 (not initialized)".to_string(),
            ));
        }

        self.ensure_ready().await?;

        // REF CURSOR uses ExecuteMessage with FETCH only (no SQL, no EXECUTE)
        // Create a statement with the cursor's metadata
        let mut stmt = Statement::new(""); // No SQL for REF CURSOR
        stmt.set_cursor_id(cursor.cursor_id());
        stmt.set_columns(cursor.columns().to_vec());
        stmt.set_executed(true); // Already executed by Oracle
        stmt.set_statement_type(crate::statement::StatementType::Query); // This is a query cursor

        // Build execute message with only FETCH option
        let options = crate::messages::ExecuteOptions::for_ref_cursor(fetch_size);
        let mut execute_msg = ExecuteMessage::new(&stmt, options);

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;
        let seq_num = inner.next_sequence_number();
        execute_msg.set_sequence_number(seq_num);

        let request = execute_msg.build_request_with_sdu(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive response with OutOfPackets handling for multi-packet support
        let caps = inner.capabilities.clone();
        let cursor_columns = cursor.columns().to_vec();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty cursor response".to_string()));
            }

            // Check for MARKER packet (indicates error)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                return ResponseParser::parse_error_response(payload);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            match ResponseParser::parse_fetch_response(&accumulated_payload, &cursor_columns, &caps)
            {
                Ok(result) => return Ok(result),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Fetch rows from an implicit result set
    ///
    /// Implicit results are returned via `DBMS_SQL.RETURN_RESULT` from PL/SQL.
    /// They contain cursor metadata but no rows until fetched.
    ///
    /// # Arguments
    ///
    /// * `result` - The implicit result from PL/SQL execution
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let plsql_result = conn.execute_plsql(r#"
    ///     declare
    ///         c sys_refcursor;
    ///     begin
    ///         open c for select * from employees;
    ///         dbms_sql.return_result(c);
    ///     end;
    /// "#, &[]).await?;
    ///
    /// for implicit in plsql_result.implicit_results.iter() {
    ///     let rows = conn.fetch_implicit_result(implicit).await?;
    ///     println!("Fetched {} rows", rows.row_count());
    /// }
    /// ```
    pub async fn fetch_implicit_result(&self, result: &ImplicitResult) -> Result<QueryResult> {
        self.fetch_implicit_result_with_size(result, 100).await
    }

    /// Fetch rows from an implicit result set with a specified fetch size
    pub async fn fetch_implicit_result_with_size(
        &self,
        result: &ImplicitResult,
        fetch_size: u32,
    ) -> Result<QueryResult> {
        // Convert implicit result to RefCursor and use fetch_cursor mechanism
        let cursor = crate::types::RefCursor::new(result.cursor_id, result.columns.clone());
        self.fetch_cursor_with_size(&cursor, fetch_size).await
    }

    /// Open a scrollable cursor for bidirectional navigation
    ///
    /// Scrollable cursors allow moving forward and backward through result sets,
    /// jumping to specific positions, and fetching from various locations.
    ///
    /// # Arguments
    ///
    /// * `sql` - SQL query to execute
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let mut cursor = conn.open_scrollable_cursor("SELECT * FROM employees").await?;
    ///
    /// // Move to different positions
    /// let first = conn.scroll(&mut cursor, FetchOrientation::First, 0).await?;
    /// let last = conn.scroll(&mut cursor, FetchOrientation::Last, 0).await?;
    /// let row5 = conn.scroll(&mut cursor, FetchOrientation::Absolute, 5).await?;
    ///
    /// conn.close_cursor(&mut cursor).await?;
    /// ```
    pub async fn open_scrollable_cursor(&self, sql: &str) -> Result<ScrollableCursor> {
        self.ensure_ready().await?;

        let statement = Statement::new(sql);

        // For scrollable cursors, execute with scrollable flag and prefetch 1 row
        // to get column metadata. The scroll() method will fetch actual rows at
        // specific positions.
        let mut options = ExecuteOptions::for_query(1); // prefetch 1 row for column info

        options.scrollable = true;

        let mut execute_msg = ExecuteMessage::new(&statement, options);

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;
        let seq_num = inner.next_sequence_number();
        execute_msg.set_sequence_number(seq_num);
        let request = execute_msg.build_request_with_sdu(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive response with OutOfPackets handling for multi-packet support
        let caps = inner.capabilities.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        let result = loop {
            let response = inner.receive_response().await?;

            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol(
                    "Empty scrollable cursor response".to_string(),
                ));
            }

            // Check for MARKER packet (indicates error - requires reset protocol)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                // Handle marker reset protocol and get the error packet
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                // Parse error response to extract the actual Oracle error
                let _: QueryResult = ResponseParser::parse_error_response(payload)?;
                // If we get here without error, something unexpected happened
                return Err(Error::Protocol(
                    "Unexpected successful response after MARKER".to_string(),
                ));
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            match ResponseParser::parse_query_response(&accumulated_payload, &caps, &[]) {
                Ok(result) => break result,
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        };

        Ok(ScrollableCursor::new(result.cursor_id, result.columns))
    }

    /// Scroll to a position in a scrollable cursor and fetch rows
    ///
    /// # Arguments
    ///
    /// * `cursor` - The scrollable cursor to scroll
    /// * `orientation` - The direction/mode of scrolling
    /// * `offset` - Position offset (used for Absolute and Relative modes)
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// // Go to first row
    /// let first = conn.scroll(&mut cursor, FetchOrientation::First, 0).await?;
    ///
    /// // Go to absolute position 10
    /// let row10 = conn.scroll(&mut cursor, FetchOrientation::Absolute, 10).await?;
    ///
    /// // Move 5 rows forward from current position
    /// let plus5 = conn.scroll(&mut cursor, FetchOrientation::Relative, 5).await?;
    ///
    /// // Move 3 rows backward
    /// let minus3 = conn.scroll(&mut cursor, FetchOrientation::Relative, -3).await?;
    /// ```
    pub async fn scroll(
        &self,
        cursor: &mut ScrollableCursor,
        orientation: FetchOrientation,
        offset: i64,
    ) -> Result<ScrollResult> {
        self.ensure_ready().await?;

        if !cursor.is_open() {
            return Err(Error::CursorClosed);
        }

        // Create a statement for the scroll operation (uses the existing cursor)
        let mut stmt = Statement::new("");
        stmt.set_cursor_id(cursor.cursor_id);
        stmt.set_columns(cursor.columns.clone());
        stmt.set_executed(true);
        stmt.set_statement_type(crate::statement::StatementType::Query);

        // Build execute message with scroll_operation=true
        let mut options = ExecuteOptions::for_query(1);
        options.scrollable = true;
        options.scroll_operation = true;
        options.fetch_orientation = orientation as u32;
        // Calculate fetch_pos based on orientation
        // Note: Oracle uses signed 32-bit for scroll positions, so we clamp to i32 range
        // then cast to u32 for the wire format (preserving two's complement for negatives)
        let clamp_to_u32 = |val: i64| -> u32 {
            if val > i32::MAX as i64 {
                i32::MAX as u32
            } else if val < i32::MIN as i64 {
                i32::MIN as u32
            } else {
                (val as i32) as u32
            }
        };
        options.fetch_pos = match orientation {
            FetchOrientation::First => 1,
            FetchOrientation::Last => 0, // Server calculates
            FetchOrientation::Absolute => clamp_to_u32(offset.max(0)),
            FetchOrientation::Relative => clamp_to_u32(cursor.position.saturating_add(offset)),
            FetchOrientation::Next => clamp_to_u32(cursor.position.saturating_add(1).max(0)),
            FetchOrientation::Prior => clamp_to_u32(cursor.position.saturating_sub(1).max(0)),
            FetchOrientation::Current => clamp_to_u32(cursor.position.max(0)),
        };

        let mut execute_msg = ExecuteMessage::new(&stmt, options);

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;
        let seq_num = inner.next_sequence_number();
        execute_msg.set_sequence_number(seq_num);
        let request = execute_msg.build_request_with_sdu(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive response with OutOfPackets handling for multi-packet support
        let caps = inner.capabilities.clone();
        let cursor_columns = cursor.columns.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        let query_result = loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty scroll response".to_string()));
            }

            // Check for MARKER packet
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let _: QueryResult = ResponseParser::parse_error_response(payload)?;
                return Err(Error::Protocol("Scroll operation failed".to_string()));
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            match ResponseParser::parse_query_response(&accumulated_payload, &caps, &cursor_columns)
            {
                Ok(result) => break result,
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        };

        // Use position from Oracle's response (rows_affected contains the row position)
        // For scrollable cursors, Oracle returns the row number in error_info.rowcount
        let new_position = if !query_result.rows.is_empty() {
            // Position is the actual row number from Oracle
            query_result.rows_affected as i64
        } else {
            // No rows returned - calculate position based on orientation
            match orientation {
                FetchOrientation::First => 0, // Before first
                FetchOrientation::Last => cursor.row_count.unwrap_or(0) as i64 + 1, // After last
                FetchOrientation::Next => cursor.position + 1,
                FetchOrientation::Prior => cursor.position - 1,
                FetchOrientation::Absolute => offset,
                FetchOrientation::Relative => cursor.position + offset,
                FetchOrientation::Current => cursor.position,
            }
        };

        cursor.update_position(new_position);

        let mut result = ScrollResult::new(query_result.rows, new_position);
        result.at_end = !query_result.has_more_rows;
        result.at_beginning = new_position <= 1;

        Ok(result)
    }

    /// Close a scrollable cursor
    ///
    /// # Arguments
    ///
    /// * `cursor` - The scrollable cursor to close
    pub async fn close_cursor(&self, cursor: &mut ScrollableCursor) -> Result<()> {
        if !cursor.is_open() {
            return Ok(());
        }

        // Send close cursor message
        // For now, just mark it as closed - the cursor will be cleaned up
        // when the connection is closed or reused
        cursor.mark_closed();
        Ok(())
    }

    // ==================== Database Object Operations ====================

    /// Get type information for a database object or collection type
    ///
    /// This method queries Oracle's data dictionary to retrieve type metadata
    /// for collections (VARRAY, Nested Table) and user-defined object types.
    ///
    /// # Arguments
    ///
    /// * `type_name` - Fully qualified type name (e.g., "SCHEMA.TYPE_NAME" or just "TYPE_NAME")
    ///
    /// # Returns
    ///
    /// A `DbObjectType` containing the type metadata, including:
    /// - Schema and type name
    /// - Whether it's a collection
    /// - Collection type (VARRAY, Nested Table, etc.)
    /// - Element type for collections
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let number_array = conn.get_type("MY_NUMBER_ARRAY").await?;
    /// assert!(number_array.is_collection);
    /// ```
    pub async fn get_type(&self, type_name: &str) -> Result<crate::dbobject::DbObjectType> {
        use crate::dbobject::{CollectionType, DbObjectType};

        self.ensure_ready().await?;

        // Parse type name into schema and name
        let (schema, name) = parse_type_name(type_name, &self.config.username);

        // First, query ALL_TYPES to get basic type info
        let type_info = self
            .query(
                "SELECT typecode, type_oid FROM all_types WHERE owner = :1 AND type_name = :2",
                &[Value::String(schema.clone()), Value::String(name.clone())],
            )
            .await?;

        if type_info.rows.is_empty() {
            return Err(Error::OracleError {
                code: 4043, // ORA-04043: object does not exist
                message: format!("Type {}.{} not found", schema, name),
            });
        }

        let row = &type_info.rows[0];
        let typecode = row.get(0).and_then(|v| v.as_str()).unwrap_or("");
        let type_oid = row.get(1).and_then(|v| v.as_bytes()).map(|b| b.to_vec());

        // Check if it's a collection
        if typecode == "COLLECTION" {
            // Query ALL_COLL_TYPES for collection details
            let coll_info = self.query(
                "SELECT coll_type, elem_type_name, elem_type_owner, upper_bound FROM all_coll_types WHERE owner = :1 AND type_name = :2",
                &[Value::String(schema.clone()), Value::String(name.clone())],
            ).await?;

            if coll_info.rows.is_empty() {
                return Err(Error::OracleError {
                    code: 4043,
                    message: format!("Collection type {}.{} metadata not found", schema, name),
                });
            }

            let coll_row = &coll_info.rows[0];
            let coll_type_str = coll_row.get(0).and_then(|v| v.as_str()).unwrap_or("");
            let elem_type_name = coll_row
                .get(1)
                .and_then(|v| v.as_str())
                .unwrap_or("VARCHAR2");
            let _elem_type_owner = coll_row.get(2).and_then(|v| v.as_str());

            let collection_type = match coll_type_str {
                "VARYING ARRAY" => CollectionType::Varray,
                "TABLE" => CollectionType::NestedTable,
                _ => CollectionType::Varray, // Default
            };

            let element_type = oracle_type_from_name(elem_type_name);

            let mut obj_type =
                DbObjectType::collection(schema, name, collection_type, element_type);
            obj_type.oid = type_oid;
            Ok(obj_type)
        } else {
            // Regular object type (not yet fully implemented)
            let mut obj_type = DbObjectType::new(schema, name);
            obj_type.oid = type_oid;
            Ok(obj_type)
        }
    }

    /// Internal: Execute a query statement with optional bind parameters
    async fn execute_query_with_params(
        &self,
        statement: &Statement,
        params: &[Value],
    ) -> Result<QueryResult> {
        let prefetch_rows = 100; // Default prefetch

        // For first execution, check if we might have LOBs (no prefetch for safety)
        // This can be optimized later with describe-only first
        let options = ExecuteOptions::for_query(prefetch_rows);
        let mut execute_msg = ExecuteMessage::new(statement, options);

        // Set bind values if provided
        if !params.is_empty() {
            execute_msg.set_bind_values(params.to_vec());
        }

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;
        let supports_eor = inner.capabilities.supports_end_of_response;
        let seq_num = inner.next_sequence_number();
        execute_msg.set_sequence_number(seq_num);
        let request = execute_msg.build_request_with_sdu(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        // For Oracle 19c, receive_response returns after each packet, so we need
        // to loop until we have enough data to parse the complete response.
        // This matches python-oracledb's message.process() + OutOfPackets pattern.
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        let result = loop {
            // Receive next packet
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty query response".to_string()));
            }

            // Check for MARKER packet (indicates error - requires reset protocol)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                // Handle marker reset protocol and get the error packet
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                return ResponseParser::parse_error_response(payload);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else {
                // Skip data flags (2 bytes) for continuation packets
                if payload.len() > 2 {
                    accumulated_payload.extend_from_slice(&payload[2..]);
                }
            }

            // Try to parse the accumulated data
            match ResponseParser::parse_query_response(
                &accumulated_payload,
                &inner.capabilities,
                &[],
            ) {
                Ok(result) => break result,
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => {
                    // Need more data - continue receiving
                    // For Oracle 23+, this should not happen because receive_response
                    // waits for END_OF_RESPONSE flag
                    if supports_eor {
                        return Err(Error::Protocol(
                            "Unexpected OutOfPackets with END_OF_RESPONSE support".to_string(),
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        };

        let mut result = result;

        // Check if any columns are LOB types that require defines
        let has_lob_columns = result.columns.iter().any(|col| col.is_lob());

        if has_lob_columns && !statement.requires_define() {
            // We need to re-execute with column defines
            // Create a modified statement with the define flag set
            let mut stmt_with_define = statement.clone();
            stmt_with_define.set_columns(result.columns.clone());
            stmt_with_define.set_cursor_id(result.cursor_id);
            stmt_with_define.set_requires_define(true);
            stmt_with_define.set_no_prefetch(true);
            stmt_with_define.set_executed(true);

            // Re-execute with defines
            let define_options = ExecuteOptions::for_query(prefetch_rows);
            let mut define_msg = ExecuteMessage::new(&stmt_with_define, define_options);
            let seq_num = inner.next_sequence_number();
            define_msg.set_sequence_number(seq_num);

            let define_request =
                define_msg.build_request_with_sdu(&inner.capabilities, large_sdu)?;
            inner.send(&define_request).await?;

            // Receive and parse re-execute response with OutOfPackets handling
            let mut accumulated_payload = Vec::new();
            let mut is_first_packet = true;

            result = loop {
                let define_response = inner.receive_response().await?;
                if define_response.len() <= PACKET_HEADER_SIZE {
                    return Err(Error::Protocol("Empty define response".to_string()));
                }

                // Check for MARKER packet
                let packet_type = define_response[4];
                if packet_type == PacketType::Marker as u8 {
                    let error_response = inner.handle_marker_reset().await?;
                    let payload = &error_response[PACKET_HEADER_SIZE..];
                    return ResponseParser::parse_error_response(payload);
                }

                // Accumulate payload
                let payload = &define_response[PACKET_HEADER_SIZE..];
                if is_first_packet {
                    accumulated_payload.extend_from_slice(payload);
                    is_first_packet = false;
                } else if payload.len() > 2 {
                    accumulated_payload.extend_from_slice(&payload[2..]);
                }

                // Try to parse with known columns
                match ResponseParser::parse_query_response(
                    &accumulated_payload,
                    &inner.capabilities,
                    stmt_with_define.columns(),
                ) {
                    Ok(result) => break result,
                    Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => {
                        if supports_eor {
                            return Err(Error::Protocol(
                                "Unexpected OutOfPackets with END_OF_RESPONSE support".to_string(),
                            ));
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            };
        }

        Ok(result)
    }

    /// Internal: Execute a DML statement with optional bind parameters
    async fn execute_dml_with_params(
        &self,
        statement: &Statement,
        params: &[Value],
    ) -> Result<QueryResult> {
        let options = ExecuteOptions::for_dml(false); // Don't auto-commit
        let mut execute_msg = ExecuteMessage::new(statement, options);

        // Set bind values if provided
        if !params.is_empty() {
            execute_msg.set_bind_values(params.to_vec());
        }

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;
        let seq_num = inner.next_sequence_number();
        execute_msg.set_sequence_number(seq_num);
        let request = execute_msg.build_request_with_sdu(&inner.capabilities, large_sdu)?;

        inner.send(&request).await?;

        // Receive response
        // RETURNING clauses with CLOB data may span multiple packets
        let mut response = inner.receive_response().await?;
        if response.len() <= PACKET_HEADER_SIZE {
            return Err(Error::Protocol("Empty DML response".to_string()));
        }

        // Check packet type - handle MARKER packets
        let packet_type = response[4];
        if packet_type == PacketType::Marker as u8 {
            // Need to do reset protocol and then get the actual response
            // Extract marker type from packet: after header (8 bytes) + data flags (2 bytes) + marker type (1 byte)
            let marker_type = if response.len() >= PACKET_HEADER_SIZE + 3 {
                response[PACKET_HEADER_SIZE + 2]
            } else {
                1 // Assume BREAK
            };

            if marker_type == 1 {
                // BREAK marker - send RESET and wait for response
                self.send_marker(&mut inner, 2).await?;

                // Wait for RESET marker back or DATA packet with error
                // The server may send: RESET marker, or BREAK marker followed by DATA, or just close
                let mut got_reset = false;
                let mut max_attempts = 5;
                loop {
                    match inner.receive().await {
                        Ok(pkt) => {
                            if pkt.len() < PACKET_HEADER_SIZE + 1 {
                                break;
                            }
                            let pkt_type = pkt[4];
                            if pkt_type == PacketType::Marker as u8 {
                                if pkt.len() >= PACKET_HEADER_SIZE + 3 {
                                    let mk_type = pkt[PACKET_HEADER_SIZE + 2];
                                    if mk_type == 2 {
                                        // Got RESET marker, break out
                                        got_reset = true;
                                        break;
                                    }
                                    // Got another BREAK marker - server may be acknowledging
                                    // Keep trying a few times
                                    max_attempts -= 1;
                                    if max_attempts == 0 {
                                        // Give up and return a generic error
                                        return Err(Error::Protocol(
                                            "Server rejected operation (multiple BREAK markers)"
                                                .to_string(),
                                        ));
                                    }
                                    continue;
                                }
                            } else if pkt_type == PacketType::Data as u8 {
                                // Got DATA packet - use this as the response (may contain error)
                                let payload = &pkt[PACKET_HEADER_SIZE..];
                                return ResponseParser::parse_dml_response(
                                    payload,
                                    inner.capabilities.ttc_field_version,
                                );
                            } else {
                                break;
                            }
                        }
                        Err(e) => {
                            // If we get EOF, the server may have closed the connection
                            // This can happen with temp LOB binding issues
                            inner.state = ConnectionState::Closed;
                            return Err(Error::Protocol(format!(
                                "Server closed connection during error handling: {}",
                                e
                            )));
                        }
                    }
                }

                // After RESET, try to receive DATA packet with error response
                // Note: Some Oracle servers "quit immediately" after reset without sending
                // an error packet. In that case, we'll get EOF which is handled below.
                if got_reset {
                    loop {
                        match inner.receive().await {
                            Ok(pkt) => {
                                if pkt.len() < PACKET_HEADER_SIZE + 1 {
                                    // Too short, connection may be closing
                                    break;
                                }
                                let pkt_type = pkt[4];
                                if pkt_type == PacketType::Marker as u8 {
                                    // More markers, keep reading
                                    continue;
                                } else if pkt_type == PacketType::Data as u8 {
                                    // Got DATA packet, use this as the response
                                    response = pkt;
                                    break;
                                } else {
                                    // Unknown packet type, return error
                                    return Err(Error::Protocol(format!(
                                        "Unexpected packet type {} after reset",
                                        pkt_type
                                    )));
                                }
                            }
                            Err(_e) => {
                                // EOF after reset is normal - server may close connection
                                // without sending error details. Return a descriptive error.
                                inner.state = ConnectionState::Closed;
                                return Err(Error::OracleError {
                                    code: 0,
                                    message: "Server rejected the operation and closed the connection. \
                                              This may happen when binding a temporary LOB to an INSERT statement. \
                                              Try using a different approach (e.g., DBMS_LOB procedures).".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }

        // Parse the response to extract rows affected (or error)
        // For Oracle 19c, if we get OutOfPackets, receive more data and retry
        let ttc_field_version = inner.capabilities.ttc_field_version;
        let mut accumulated_payload = response[PACKET_HEADER_SIZE..].to_vec();

        loop {
            match ResponseParser::parse_dml_response(&accumulated_payload, ttc_field_version) {
                Ok(result) => return Ok(result),
                Err(Error::OutOfPackets) => {
                    // Need more data - receive another packet
                    let next_packet = inner.receive_response().await?;
                    if next_packet.len() <= PACKET_HEADER_SIZE {
                        return Err(Error::Protocol("Incomplete DML response".to_string()));
                    }
                    // Skip data flags (2 bytes) from subsequent packets
                    accumulated_payload.extend_from_slice(&next_packet[PACKET_HEADER_SIZE + 2..]);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Parse return parameters with optional row counts extraction
    /// When `want_row_counts` is true, attempts to read arraydmlrowcounts from the response.
    fn parse_return_parameters_internal(
        &self,
        buf: &mut ReadBuffer,
        want_row_counts: bool,
    ) -> Result<Option<Vec<u64>>> {
        // Per Python's _process_return_parameters
        let num_params = buf.read_ub2()?; // al8o4l (ignored)
        for _ in 0..num_params {
            buf.skip_ub4()?;
        }

        let al8txl = buf.read_ub2()?; // al8txl (ignored)
        if al8txl > 0 {
            buf.skip(al8txl as usize)?;
        }

        // Key/value pairs for session properties (e.g., current_schema, edition)
        // Session state is tracked via server-side piggyback (SYNC op code) rather than
        // from return parameters, so these values are read only to advance buffer position.
        let num_pairs = buf.read_ub2()?;
        for _ in 0..num_pairs {
            buf.read_bytes_with_length()?; // text value
            buf.read_bytes_with_length()?; // binary value
            buf.skip_ub2()?; // keyword num
        }

        // registration
        let num_bytes = buf.read_ub2()?;
        if num_bytes > 0 {
            buf.skip(num_bytes as usize)?;
        }

        // If arraydmlrowcounts was requested, parse the row counts
        if want_row_counts && buf.remaining() >= 4 {
            let num_rows = buf.read_ub4()? as usize;
            let mut row_counts = Vec::with_capacity(num_rows);
            for _ in 0..num_rows {
                let count = buf.read_ub8()?;
                row_counts.push(count);
            }
            Ok(Some(row_counts))
        } else {
            Ok(None)
        }
    }

    /// Parse error info message and extract cursor_id
    /// Format per Python's _process_error_info in base.pyx
    fn parse_error_info(&self, buf: &mut ReadBuffer) -> Result<(u32, Option<String>, u16)> {
        // End of call status
        let _call_status = buf.read_ub4()?;
        // End to end seq#
        buf.skip_ub2()?;
        // Current row number
        buf.skip_ub4()?;
        // Error number (short form)
        buf.skip_ub2()?;
        // Array elem error
        buf.skip_ub2()?;
        // Array elem error
        buf.skip_ub2()?;
        // Cursor ID
        let cursor_id = buf.read_ub2()?;
        // Error position
        let _error_pos = buf.read_sb2()?;
        // SQL type (19c and earlier)
        buf.skip_ub1()?;
        // Fatal?
        buf.skip_ub1()?;
        // Flags
        buf.skip_ub1()?;
        // User cursor options
        buf.skip_ub1()?;
        // UPI parameter
        buf.skip_ub1()?;
        // Flags (second)
        buf.skip_ub1()?;
        // Rowid (rba, partition_id, skip 1, block_num, slot_num)
        buf.skip_ub4()?; // rba
        buf.skip_ub2()?; // partition_id
        buf.skip_ub1()?; // skip
        buf.skip_ub4()?; // block_num
        buf.skip_ub2()?; // slot_num
        // OS error
        buf.skip_ub4()?;
        // Statement number
        buf.skip_ub1()?;
        // Call number
        buf.skip_ub1()?;
        // Padding
        buf.skip_ub2()?;
        // Success iters
        buf.skip_ub4()?;
        // oerrdd (logical rowid)
        let oerrdd_len = buf.read_ub4()?;
        if oerrdd_len > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        // Batch error codes array
        let num_batch_errors = buf.read_ub2()?;
        if num_batch_errors > 0 {
            buf.skip_ub1()?; // first byte
            for _ in 0..num_batch_errors {
                buf.skip_ub2()?; // error code
            }
        }

        // Batch error row offset array
        let num_offsets = buf.read_ub4()?;
        if num_offsets > 0 {
            buf.skip_ub1()?; // first byte
            for _ in 0..num_offsets {
                buf.skip_ub4()?; // offset
            }
        }

        // Batch error messages array
        let num_batch_msgs = buf.read_ub2()?;
        if num_batch_msgs > 0 {
            buf.skip_ub1()?; // packed size
            for _ in 0..num_batch_msgs {
                buf.skip_ub2()?; // chunk length
                buf.read_string_with_length()?; // message
                buf.skip(2)?; // end marker
            }
        }

        // Extended error number (UB4)
        let error_code = buf.read_ub4()?;
        // Row count (UB8)
        let _row_count = buf.read_ub8()?;

        // Error message
        let error_msg = if error_code != 0 {
            buf.read_string_with_length()?.map(|s| s.trim().to_string())
        } else {
            None
        };

        Ok((error_code, error_msg, cursor_id))
    }

    /// Parse error info and return (error_code, error_msg, cursor_id, row_count)
    fn parse_error_info_with_rowcount(
        &self,
        buf: &mut ReadBuffer,
        ttc_field_version: u8,
    ) -> Result<(u32, Option<String>, u16, u64)> {
        // End of call status
        let _call_status = buf.read_ub4()?;
        // End to end seq#
        buf.skip_ub2()?;
        // Current row number
        buf.skip_ub4()?;
        // Error number (short form)
        buf.skip_ub2()?;
        // Array elem error
        buf.skip_ub2()?;
        // Array elem error
        buf.skip_ub2()?;
        // Cursor ID
        let cursor_id = buf.read_ub2()?;
        // Error position
        let _error_pos = buf.read_sb2()?;
        // SQL type (19c and earlier)
        buf.skip_ub1()?;
        // Fatal?
        buf.skip_ub1()?;
        // Flags
        buf.skip_ub1()?;
        // User cursor options
        buf.skip_ub1()?;
        // UPI parameter
        buf.skip_ub1()?;
        // Flags (second)
        buf.skip_ub1()?;
        // Rowid (rba, partition_id, skip 1, block_num, slot_num)
        buf.skip_ub4()?; // rba
        buf.skip_ub2()?; // partition_id
        buf.skip_ub1()?; // skip
        buf.skip_ub4()?; // block_num
        buf.skip_ub2()?; // slot_num
        // OS error
        buf.skip_ub4()?;
        // Statement number
        buf.skip_ub1()?;
        // Call number
        buf.skip_ub1()?;
        // Padding
        buf.skip_ub2()?;
        // Success iters
        buf.skip_ub4()?;
        // oerrdd (logical rowid)
        let oerrdd_len = buf.read_ub4()?;
        if oerrdd_len > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        // Batch error codes array
        let num_batch_errors = buf.read_ub2()?;
        if num_batch_errors > 0 {
            buf.skip_ub1()?; // first byte
            for _ in 0..num_batch_errors {
                buf.skip_ub2()?; // error code
            }
        }

        // Batch error row offset array
        let num_offsets = buf.read_ub4()?;
        if num_offsets > 0 {
            buf.skip_ub1()?; // first byte
            for _ in 0..num_offsets {
                buf.skip_ub4()?; // offset
            }
        }

        // Batch error messages array
        let num_batch_msgs = buf.read_ub2()?;
        if num_batch_msgs > 0 {
            buf.skip_ub1()?; // packed size
            for _ in 0..num_batch_msgs {
                buf.skip_ub2()?; // chunk length
                buf.read_string_with_length()?; // message
                buf.skip(2)?; // end marker
            }
        }

        // Extended error number (UB4)
        let error_code = buf.read_ub4()?;
        // Row count (UB8) - this is the rows affected!
        let row_count = buf.read_ub8()?;

        // Fields added in Oracle Database 20c (TTC field version >= 16)
        // Only skip these for Oracle 20c+ (version 16+)
        if ttc_field_version >= 16 {
            buf.skip_ub4()?; // sql_type
            buf.skip_ub4()?; // server_checksum
        }

        // Error message
        let error_msg = if error_code != 0 {
            buf.read_string_with_length()?.map(|s| s.trim().to_string())
        } else {
            None
        };

        Ok((error_code, error_msg, cursor_id, row_count))
    }

    // ==================== Transaction Management ====================

    /// Commit the current transaction.
    ///
    /// Makes all changes in the current transaction permanent. After commit,
    /// a new transaction begins automatically.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use oracle_thin_rs::{Connection, Value};
    /// # async fn example(conn: Connection) -> oracle_thin_rs::Result<()> {
    /// conn.execute("INSERT INTO users (name) VALUES (:1)", &["Alice".into()]).await?;
    /// conn.execute("INSERT INTO users (name) VALUES (:1)", &["Bob".into()]).await?;
    /// conn.commit().await?; // Both inserts are now permanent
    /// # Ok(())
    /// # }
    /// ```
    pub async fn commit(&self) -> Result<()> {
        self.ensure_ready().await?;
        // Use SQL COMMIT statement instead of simple function
        // The simple function protocol triggers BREAK marker + connection close on Oracle Free 23ai
        self.execute("COMMIT", &[]).await?;
        Ok(())
    }

    /// Rollback the current transaction.
    ///
    /// Discards all changes made in the current transaction. After rollback,
    /// a new transaction begins automatically.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use oracle_thin_rs::{Connection, Value};
    /// # async fn example(conn: Connection) -> oracle_thin_rs::Result<()> {
    /// conn.execute("DELETE FROM users WHERE id = :1", &[1.into()]).await?;
    /// // Oops, wrong user!
    /// conn.rollback().await?; // Delete is undone
    /// # Ok(())
    /// # }
    /// ```
    pub async fn rollback(&self) -> Result<()> {
        self.ensure_ready().await?;
        // Use SQL ROLLBACK statement instead of simple function
        // The simple function protocol triggers BREAK marker + connection close on Oracle Free 23ai
        self.execute("ROLLBACK", &[]).await?;
        Ok(())
    }

    /// Create a savepoint within the current transaction
    ///
    /// Savepoints allow partial rollback of a transaction. You can create multiple
    /// savepoints and rollback to any of them without affecting work done before
    /// that savepoint.
    ///
    /// # Arguments
    /// * `name` - The savepoint name (must be a valid Oracle identifier)
    ///
    /// # Example
    /// ```rust,ignore
    /// conn.execute("INSERT INTO t VALUES (1)", &[]).await?;
    /// conn.savepoint("sp1").await?;
    /// conn.execute("INSERT INTO t VALUES (2)", &[]).await?;
    /// conn.rollback_to_savepoint("sp1").await?; // Undoes the second insert
    /// conn.commit().await?; // Commits only the first insert
    /// ```
    pub async fn savepoint(&self, name: &str) -> Result<()> {
        self.ensure_ready().await?;
        self.execute(&format!("SAVEPOINT {}", name), &[]).await?;
        Ok(())
    }

    /// Rollback to a previously created savepoint
    ///
    /// This undoes all changes made after the savepoint was created, but keeps
    /// the transaction active. Changes made before the savepoint are preserved.
    ///
    /// # Arguments
    /// * `name` - The savepoint name to rollback to
    pub async fn rollback_to_savepoint(&self, name: &str) -> Result<()> {
        self.ensure_ready().await?;
        self.execute(&format!("ROLLBACK TO SAVEPOINT {}", name), &[])
            .await?;
        Ok(())
    }

    /// Ping the server to check if the connection is still alive.
    ///
    /// This executes a lightweight query (`SELECT 1 FROM DUAL`) to verify
    /// the connection is responsive. Useful for connection health checks
    /// in pooling scenarios.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use oracle_thin_rs::Connection;
    /// # async fn example(conn: Connection) -> oracle_thin_rs::Result<()> {
    /// if conn.ping().await.is_ok() {
    ///     println!("Connection is alive");
    /// } else {
    ///     println!("Connection is dead");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn ping(&self) -> Result<()> {
        self.ensure_ready().await?;
        // Use SELECT FROM DUAL instead of simple function
        // The simple function protocol triggers BREAK marker + connection close on Oracle Free 23ai
        self.query("SELECT 1 FROM DUAL", &[]).await?;
        Ok(())
    }

    /// Clear the statement cache
    ///
    /// This should be called when recycling a connection in a pool to ensure
    /// that any stale cursor state is cleared. This is useful after errors
    /// or when the connection state may be inconsistent.
    pub async fn clear_statement_cache(&self) {
        let mut inner = self.inner.lock().await;
        if let Some(ref mut cache) = inner.statement_cache {
            cache.clear();
        }
    }

    // ==================== LOB Operations ====================

    /// Read data from a LOB (CLOB or BLOB)
    ///
    /// # Arguments
    /// * `locator` - The LOB locator obtained from a query result
    /// * `offset` - Starting position (1-based, in characters for CLOB, bytes for BLOB)
    /// * `amount` - Amount to read (0 for entire LOB)
    ///
    /// # Returns
    /// For CLOB: returns the text content as a String
    /// For BLOB: returns the binary content as bytes
    pub async fn read_lob(&self, locator: &LobLocator) -> Result<LobData> {
        self.ensure_ready().await?;

        // Read the entire LOB starting at offset 1
        let offset = 1u64;
        let amount = locator.size();

        self.read_lob_internal(locator, offset, amount).await
    }

    /// Read a portion of a LOB
    pub async fn read_lob_range(
        &self,
        locator: &LobLocator,
        offset: u64,
        amount: u64,
    ) -> Result<LobData> {
        self.ensure_ready().await?;
        self.read_lob_internal(locator, offset, amount).await
    }

    /// Read a CLOB and return as String
    ///
    /// This is a convenience method for reading CLOB data directly as a String.
    /// Returns an error if the LOB is not a CLOB.
    pub async fn read_clob(&self, locator: &LobLocator) -> Result<String> {
        if locator.is_blob() || locator.is_bfile() {
            return Err(Error::Protocol(
                "Cannot read BLOB/BFILE as string, use read_blob instead".to_string(),
            ));
        }

        let data = self.read_lob(locator).await?;
        match data {
            LobData::String(s) => Ok(s),
            LobData::Bytes(_) => Err(Error::Protocol(
                "Unexpected bytes from CLOB read".to_string(),
            )),
        }
    }

    /// Read a BLOB and return as bytes
    ///
    /// This is a convenience method for reading BLOB data directly as bytes.
    /// Returns an error if the LOB is a CLOB (use read_clob instead).
    pub async fn read_blob(&self, locator: &LobLocator) -> Result<bytes::Bytes> {
        if locator.is_clob() {
            return Err(Error::Protocol(
                "Cannot read CLOB as bytes, use read_clob instead".to_string(),
            ));
        }

        let data = self.read_lob(locator).await?;
        match data {
            LobData::Bytes(b) => Ok(b),
            LobData::String(_) => Err(Error::Protocol(
                "Unexpected string from BLOB read".to_string(),
            )),
        }
    }

    /// Read a LOB in chunks, calling a callback for each chunk
    ///
    /// This is useful for processing large LOBs without loading the entire
    /// content into memory. The callback receives each chunk as it's read.
    ///
    /// # Arguments
    /// * `locator` - The LOB locator
    /// * `chunk_size` - Size of each chunk to read (0 uses the LOB's natural chunk size)
    /// * `callback` - Async function called for each chunk
    ///
    /// # Example
    /// ```ignore
    /// let mut total_size = 0;
    /// conn.read_lob_chunked(&locator, 8192, |chunk| async move {
    ///     match chunk {
    ///         LobData::Bytes(b) => total_size += b.len(),
    ///         LobData::String(s) => total_size += s.len(),
    ///     }
    ///     Ok(())
    /// }).await?;
    /// ```
    pub async fn read_lob_chunked<F, Fut>(
        &self,
        locator: &LobLocator,
        chunk_size: u64,
        mut callback: F,
    ) -> Result<()>
    where
        F: FnMut(LobData) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        self.ensure_ready().await?;

        let total_size = locator.size();
        if total_size == 0 {
            return Ok(());
        }

        // Use LOB's natural chunk size if not specified
        let chunk_size = if chunk_size == 0 {
            self.lob_chunk_size(locator).await?.max(8192) as u64
        } else {
            chunk_size
        };

        let mut offset = 1u64;
        while offset <= total_size {
            let remaining = total_size - offset + 1;
            let amount = std::cmp::min(remaining, chunk_size);

            let chunk = self.read_lob_internal(locator, offset, amount).await?;
            callback(chunk).await?;

            offset += amount;
        }

        Ok(())
    }

    /// Get the optimal chunk size for a LOB
    ///
    /// This returns the chunk size that Oracle recommends for efficient
    /// reading and writing to this LOB.
    pub async fn lob_chunk_size(&self, locator: &LobLocator) -> Result<u32> {
        self.ensure_ready().await?;

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        // Create LOB operation message for get chunk size
        let mut lob_msg = LobOpMessage::new_get_chunk_size(locator);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        // Build and send the request
        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty LOB chunk size response".to_string()));
            }

            // Check for MARKER packet
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else {
                // Skip data flags on continuation packets
                if payload.len() > 2 {
                    accumulated_payload.extend_from_slice(&payload[2..]);
                }
            }

            // Try to parse - if incomplete, continue receiving
            match self.parse_lob_amount_response(&accumulated_payload, &locator_clone) {
                Ok(amount) => return Ok(amount as u32),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Internal LOB read implementation
    async fn read_lob_internal(
        &self,
        locator: &LobLocator,
        offset: u64,
        amount: u64,
    ) -> Result<LobData> {
        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        // Create LOB operation message for read
        let mut lob_msg = LobOpMessage::new_read(locator, offset, amount);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        // Build and send the request
        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling (may span multiple packets for large LOBs)
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty LOB read response".to_string()));
            }

            // Check for MARKER packet (indicates error)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                // Skip data flags
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            match self.parse_lob_read_response(&accumulated_payload, &locator_clone) {
                Ok(result) => return Ok(result),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Parse LOB read response
    fn parse_lob_read_response(&self, payload: &[u8], locator: &LobLocator) -> Result<LobData> {
        use crate::buffer::ReadBuffer;

        let mut buf = ReadBuffer::from_slice(payload);

        // Skip data flags
        buf.skip(2)?;

        let mut lob_data: Option<Vec<u8>> = None;
        let mut end_of_response = false;

        // Process messages until end of response
        while !end_of_response && buf.remaining() > 0 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                // LobData message (14)
                x if x == MessageType::LobData as u8 => {
                    // Read LOB data with length
                    let data = buf.read_raw_bytes_chunked()?;
                    lob_data = Some(data);
                }

                // Parameter return (8) - contains updated locator and amount
                x if x == MessageType::Parameter as u8 => {
                    // Skip the updated locator (same length as original)
                    let locator_len = locator.locator_bytes().len();
                    buf.skip(locator_len)?;

                    // Read back the amount (ub8)
                    let _returned_amount = buf.read_ub8()?;
                }

                // Error/Status message (4) - code 0 means success
                x if x == MessageType::Error as u8 => {
                    // Parse error info - code 0 means success
                    if let Ok((code, msg, _)) = self.parse_error_info(&mut buf)
                        && code != 0
                    {
                        let message = msg.unwrap_or_else(|| "LOB error".to_string());
                        return Err(Error::OracleError { code, message });
                    }
                    // code 0 = success, Error is terminal for Oracle 19c
                    end_of_response = true;
                }

                // Status message (9) - terminal for Oracle 19c
                x if x == MessageType::Status as u8 => {
                    let _call_status = buf.read_ub4()?;
                    let _end_to_end_seq = buf.read_ub2()?;
                    end_of_response = true;
                }

                // End of response (29)
                x if x == MessageType::EndOfResponse as u8 => {
                    end_of_response = true;
                }

                // Skip other message types
                _ => {
                    // Try to skip unknown messages
                    continue;
                }
            }
        }

        // If response is incomplete, return OutOfPackets
        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        // Convert to appropriate type based on LOB type
        match lob_data {
            Some(data) => {
                if locator.is_blob() || locator.is_bfile() {
                    Ok(LobData::Bytes(bytes::Bytes::from(data)))
                } else {
                    // CLOB - decode based on encoding
                    let text = if locator.uses_var_length_charset() {
                        // UTF-16 BE encoding
                        let chars: Vec<u16> = data
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_be_bytes(*c))
                            .collect();
                        String::from_utf16_lossy(&chars)
                    } else {
                        // UTF-8 encoding
                        String::from_utf8_lossy(&data).to_string()
                    };
                    Ok(LobData::String(text))
                }
            }
            None => {
                // Empty LOB
                if locator.is_blob() || locator.is_bfile() {
                    Ok(LobData::Bytes(bytes::Bytes::new()))
                } else {
                    Ok(LobData::String(String::new()))
                }
            }
        }
    }

    /// Write data to a LOB
    ///
    /// # Arguments
    /// * `locator` - The LOB locator obtained from a query result
    /// * `offset` - Starting position (1-based, in characters for CLOB, bytes for BLOB)
    /// * `data` - Data to write (bytes for BLOB, UTF-8 encoded bytes for CLOB)
    pub async fn write_lob(&self, locator: &LobLocator, offset: u64, data: &[u8]) -> Result<()> {
        self.ensure_ready().await?;

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;
        let sdu_size = inner.sdu_size as usize;

        // Encode data for CLOB if necessary
        let encoded_data: Vec<u8>;
        let write_data = if locator.is_clob() && locator.uses_var_length_charset() {
            // Convert UTF-8 to UTF-16 BE for CLOB with var length charset
            let text = String::from_utf8_lossy(data);
            encoded_data = text.encode_utf16().flat_map(|c| c.to_be_bytes()).collect();
            &encoded_data[..]
        } else {
            data
        };

        // Create LOB operation message for write
        let mut lob_msg = LobOpMessage::new_write(locator, offset, write_data);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        // Build message content (without packet header or data flags)
        let message = lob_msg.build_message_only(&inner.capabilities)?;

        // Calculate if this fits in a single packet
        // Single packet max payload = SDU - header (8) - data flags (2)
        let max_single_packet_payload = sdu_size.saturating_sub(PACKET_HEADER_SIZE + 2);

        let is_multi_packet = message.len() > max_single_packet_payload;

        if is_multi_packet {
            // Needs multiple packets - use multi-packet sender
            inner.send_multi_packet(&message, 0).await?;
        } else {
            // Fits in one packet - use standard send
            let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
            inner.send(&request).await?;
        }

        // Receive and parse response with OutOfPackets handling
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty LOB write response".to_string()));
            }

            // Check for MARKER packet (indicates error)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            // Try to parse - if incomplete, continue receiving
            match self.parse_lob_simple_response(&accumulated_payload, &locator_clone) {
                Ok(()) => return Ok(()),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Write string data to a CLOB
    pub async fn write_clob(&self, locator: &LobLocator, offset: u64, text: &str) -> Result<()> {
        if locator.is_blob() || locator.is_bfile() {
            return Err(Error::Protocol(
                "Cannot write string to BLOB/BFILE, use write_blob instead".to_string(),
            ));
        }
        self.write_lob(locator, offset, text.as_bytes()).await
    }

    /// Write binary data to a BLOB
    pub async fn write_blob(&self, locator: &LobLocator, offset: u64, data: &[u8]) -> Result<()> {
        if locator.is_clob() {
            return Err(Error::Protocol(
                "Cannot write bytes to CLOB, use write_clob instead".to_string(),
            ));
        }
        self.write_lob(locator, offset, data).await
    }

    /// Get the length of a LOB
    ///
    /// For CLOB: returns length in characters
    /// For BLOB: returns length in bytes
    pub async fn lob_length(&self, locator: &LobLocator) -> Result<u64> {
        self.ensure_ready().await?;

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        // Create LOB operation message for get length
        let mut lob_msg = LobOpMessage::new_get_length(locator);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        // Build and send the request
        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty LOB get_length response".to_string()));
            }

            // Check for MARKER packet (indicates error)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else {
                // Skip data flags on continuation packets
                if payload.len() > 2 {
                    accumulated_payload.extend_from_slice(&payload[2..]);
                }
            }

            // Try to parse - if incomplete, continue receiving
            match self.parse_lob_amount_response(&accumulated_payload, &locator_clone) {
                Ok(amount) => return Ok(amount),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Trim a LOB to a specified length
    ///
    /// # Arguments
    /// * `locator` - The LOB locator
    /// * `new_size` - The new size (in characters for CLOB, bytes for BLOB)
    pub async fn lob_trim(&self, locator: &LobLocator, new_size: u64) -> Result<()> {
        self.ensure_ready().await?;

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        // Create LOB operation message for trim
        let mut lob_msg = LobOpMessage::new_trim(locator, new_size);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        // Build and send the request
        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty LOB trim response".to_string()));
            }

            // Check for MARKER packet (indicates error)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else {
                // Skip data flags on continuation packets
                if payload.len() > 2 {
                    accumulated_payload.extend_from_slice(&payload[2..]);
                }
            }

            // Try to parse - if incomplete, continue receiving
            match self.parse_lob_simple_response(&accumulated_payload, &locator_clone) {
                Ok(()) => return Ok(()),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Create a temporary LOB on the server
    ///
    /// Creates a temporary LOB of the specified type that lives until the connection
    /// is closed or the LOB is explicitly freed.
    ///
    /// # Arguments
    /// * `oracle_type` - The LOB type to create (Clob or Blob)
    ///
    /// # Returns
    /// A `LobLocator` for the newly created temporary LOB
    ///
    /// # Example
    /// ```ignore
    /// use oracle_thin_rs::OracleType;
    ///
    /// let locator = conn.create_temp_lob(OracleType::Clob).await?;
    /// conn.write_clob(&locator, 1, "Hello, World!").await?;
    /// // Now bind the locator to insert into a CLOB column
    /// ```
    pub async fn create_temp_lob(&self, oracle_type: OracleType) -> Result<LobLocator> {
        use crate::buffer::ReadBuffer;

        // Validate oracle_type is a LOB type
        match oracle_type {
            OracleType::Clob | OracleType::Blob => {}
            _ => {
                return Err(Error::Protocol(format!(
                    "create_temp_lob: invalid type {:?}, must be Clob or Blob",
                    oracle_type
                )));
            }
        }

        self.ensure_ready().await?;

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        // Create the CREATE_TEMP message
        let mut lob_msg = LobOpMessage::new_create_temp(oracle_type);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        // Build and send the request
        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol(
                    "Empty CREATE_TEMP LOB response".to_string(),
                ));
            }

            // Check for MARKER packet (indicates error)
            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            // Try to parse response to extract the locator
            let mut buf = ReadBuffer::from_slice(&accumulated_payload);
            if buf.len() < 2 {
                continue; // Need more data
            }
            buf.skip(2)?; // Skip data flags

            let mut locator_bytes: Option<Vec<u8>> = None;
            let mut end_of_response = false;

            while !end_of_response && buf.remaining() > 0 {
                let msg_type = match buf.read_u8() {
                    Ok(t) => t,
                    Err(Error::BufferUnderflow { .. }) => break,
                    Err(e) => return Err(e),
                };

                match msg_type {
                    // Parameter return (8) - contains the populated locator
                    x if x == MessageType::Parameter as u8 => {
                        // Read the 40-byte locator
                        match buf.read_bytes_vec(40) {
                            Ok(loc_data) => {
                                locator_bytes = Some(loc_data);
                                // Skip charset (ub2) and trailing flags (ub1)
                                if buf.skip(2).is_err() || buf.skip(1).is_err() {
                                    break; // Need more data
                                }
                            }
                            Err(Error::BufferUnderflow { .. }) => break,
                            Err(e) => return Err(e),
                        }
                    }

                    // Error/Status message (4) - code 0 means success, terminal for Oracle 19c
                    x if x == MessageType::Error as u8 => {
                        if let Ok((code, msg, _)) = self.parse_error_info(&mut buf)
                            && code != 0
                        {
                            let message =
                                msg.unwrap_or_else(|| "CREATE_TEMP LOB error".to_string());
                            return Err(Error::OracleError { code, message });
                        }
                        end_of_response = true;
                    }

                    // Status message (9) - terminal for Oracle 19c
                    x if x == MessageType::Status as u8 => {
                        let _ = buf.read_ub4();
                        let _ = buf.read_ub2();
                        end_of_response = true;
                    }

                    // End of response (29)
                    x if x == MessageType::EndOfResponse as u8 => {
                        end_of_response = true;
                    }

                    _ => continue,
                }
            }

            // If we haven't seen end of response, continue receiving
            if !end_of_response {
                continue;
            }

            // Create the LobLocator from the returned bytes
            let loc_bytes = locator_bytes.ok_or_else(|| {
                Error::Protocol("CREATE_TEMP LOB response did not contain locator".to_string())
            })?;

            // Create LobLocator with size 0, chunk_size 0 (will be fetched if needed)
            let locator = LobLocator::new(
                bytes::Bytes::from(loc_bytes),
                0, // size - unknown for new temp LOB
                0, // chunk_size - unknown, can be fetched later
                oracle_type,
                1, // csfrm - 1 for CLOB, 0 for BLOB (but we store it on the locator type)
            );

            return Ok(locator);
        }
    }

    // ==================== BFILE Operations ====================

    /// Check if a BFILE exists on the server
    ///
    /// Returns true if the file referenced by the BFILE locator exists on the server.
    pub async fn bfile_exists(&self, locator: &LobLocator) -> Result<bool> {
        self.ensure_ready().await?;

        if !locator.is_bfile() {
            return Err(Error::Protocol(
                "bfile_exists called on non-BFILE locator".to_string(),
            ));
        }

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        let mut lob_msg = LobOpMessage::new_file_exists(locator);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty BFILE exists response".to_string()));
            }

            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            // Try to parse - if incomplete, continue receiving
            match self.parse_lob_bool_response(&accumulated_payload, &locator_clone) {
                Ok(exists) => return Ok(exists),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Open a BFILE for reading
    ///
    /// The BFILE must be opened before reading. After reading, close it with bfile_close.
    pub async fn bfile_open(&self, locator: &LobLocator) -> Result<()> {
        self.ensure_ready().await?;

        if !locator.is_bfile() {
            return Err(Error::Protocol(
                "bfile_open called on non-BFILE locator".to_string(),
            ));
        }

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        let mut lob_msg = LobOpMessage::new_file_open(locator);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty BFILE open response".to_string()));
            }

            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            // Try to parse - if incomplete, continue receiving
            match self.parse_lob_simple_response(&accumulated_payload, &locator_clone) {
                Ok(()) => return Ok(()),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Close a BFILE after reading
    pub async fn bfile_close(&self, locator: &LobLocator) -> Result<()> {
        self.ensure_ready().await?;

        if !locator.is_bfile() {
            return Err(Error::Protocol(
                "bfile_close called on non-BFILE locator".to_string(),
            ));
        }

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        let mut lob_msg = LobOpMessage::new_file_close(locator);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty BFILE close response".to_string()));
            }

            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            // Try to parse - if incomplete, continue receiving
            match self.parse_lob_simple_response(&accumulated_payload, &locator_clone) {
                Ok(()) => return Ok(()),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Check if a BFILE is currently open
    pub async fn bfile_is_open(&self, locator: &LobLocator) -> Result<bool> {
        self.ensure_ready().await?;

        if !locator.is_bfile() {
            return Err(Error::Protocol(
                "bfile_is_open called on non-BFILE locator".to_string(),
            ));
        }

        let mut inner = self.inner.lock().await;
        let large_sdu = inner.large_sdu;

        let mut lob_msg = LobOpMessage::new_file_is_open(locator);
        let seq_num = inner.next_sequence_number();
        lob_msg.set_sequence_number(seq_num);

        let request = lob_msg.build_request(&inner.capabilities, large_sdu)?;
        inner.send(&request).await?;

        // Receive and parse response with OutOfPackets handling
        let locator_clone = locator.clone();
        let mut accumulated_payload = Vec::new();
        let mut is_first_packet = true;

        loop {
            let response = inner.receive_response().await?;
            if response.len() <= PACKET_HEADER_SIZE {
                return Err(Error::Protocol("Empty BFILE is_open response".to_string()));
            }

            let packet_type = response[4];
            if packet_type == PacketType::Marker as u8 {
                let error_response = inner.handle_marker_reset().await?;
                let payload = &error_response[PACKET_HEADER_SIZE..];
                let mut buf = crate::buffer::ReadBuffer::from_slice(payload);
                buf.skip(2)?;
                return self.parse_lob_error(&mut buf);
            }

            // Accumulate payload
            let payload = &response[PACKET_HEADER_SIZE..];
            if is_first_packet {
                accumulated_payload.extend_from_slice(payload);
                is_first_packet = false;
            } else if payload.len() > 2 {
                accumulated_payload.extend_from_slice(&payload[2..]);
            }

            // Try to parse - if incomplete, continue receiving
            match self.parse_lob_bool_response(&accumulated_payload, &locator_clone) {
                Ok(is_open) => return Ok(is_open),
                Err(Error::OutOfPackets) | Err(Error::BufferUnderflow { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Read BFILE data
    ///
    /// This is a convenience method that opens the BFILE if needed, reads all content,
    /// and returns it as bytes. For large BFILEs, consider using read_lob_chunked.
    pub async fn read_bfile(&self, locator: &LobLocator) -> Result<bytes::Bytes> {
        if !locator.is_bfile() {
            return Err(Error::Protocol(
                "read_bfile called on non-BFILE locator".to_string(),
            ));
        }

        // Check if file is open, open if needed
        let should_close = if !self.bfile_is_open(locator).await? {
            self.bfile_open(locator).await?;
            true
        } else {
            false
        };

        // Read all data
        let result = self.read_blob(locator).await;

        // Close if we opened it
        if should_close {
            let _ = self.bfile_close(locator).await;
        }

        result
    }

    /// Parse a LOB operation response that returns a boolean (file_exists, is_open)
    fn parse_lob_bool_response(&self, payload: &[u8], locator: &LobLocator) -> Result<bool> {
        use crate::buffer::ReadBuffer;

        let mut buf = ReadBuffer::from_slice(payload);
        buf.skip(2)?; // Skip data flags

        let mut bool_result: bool = false;
        let mut end_of_response = false;

        while !end_of_response && buf.remaining() > 0 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                // Parameter return (8) - contains updated locator and bool flag
                x if x == MessageType::Parameter as u8 => {
                    let locator_len = locator.locator_bytes().len();
                    buf.skip(locator_len)?;
                    // Boolean flag is a single byte, > 0 means true
                    let flag = buf.read_u8()?;
                    bool_result = flag > 0;
                }

                // Error/Status message (4) - code 0 means success, terminal for Oracle 19c
                x if x == MessageType::Error as u8 => {
                    if let Ok((code, msg, _)) = self.parse_error_info(&mut buf)
                        && code != 0
                    {
                        let message = msg.unwrap_or_else(|| "LOB error".to_string());
                        return Err(Error::OracleError { code, message });
                    }
                    end_of_response = true;
                }

                // Status message (9) - terminal for Oracle 19c
                x if x == MessageType::Status as u8 => {
                    let _call_status = buf.read_ub4()?;
                    let _end_to_end_seq = buf.read_ub2()?;
                    end_of_response = true;
                }

                // End of response (29)
                x if x == MessageType::EndOfResponse as u8 => {
                    end_of_response = true;
                }

                _ => continue,
            }
        }

        // If response is incomplete, return OutOfPackets
        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        Ok(bool_result)
    }

    /// Parse a simple LOB operation response (write, trim)
    fn parse_lob_simple_response(&self, payload: &[u8], locator: &LobLocator) -> Result<()> {
        use crate::buffer::ReadBuffer;

        let mut buf = ReadBuffer::from_slice(payload);
        buf.skip(2)?; // Skip data flags

        let mut end_of_response = false;

        while !end_of_response && buf.remaining() > 0 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                // Parameter return (8) - contains updated locator and possibly amount
                x if x == MessageType::Parameter as u8 => {
                    let locator_len = locator.locator_bytes().len();
                    buf.skip(locator_len)?;
                    // After locator, there may be amount (ub8) if send_amount was true
                    // We just skip any remaining bytes until we hit Error or EndOfResponse
                }

                // Error/Status message (4) - code 0 means success, terminal for Oracle 19c
                x if x == MessageType::Error as u8 => {
                    if let Ok((code, msg, _)) = self.parse_error_info(&mut buf)
                        && code != 0
                    {
                        let message = msg.unwrap_or_else(|| "LOB error".to_string());
                        return Err(Error::OracleError { code, message });
                    }
                    end_of_response = true;
                }

                // Status message (9) - terminal for Oracle 19c
                x if x == MessageType::Status as u8 => {
                    let _call_status = buf.read_ub4()?;
                    let _end_to_end_seq = buf.read_ub2()?;
                    end_of_response = true;
                }

                // End of response (29)
                x if x == MessageType::EndOfResponse as u8 => {
                    end_of_response = true;
                }

                _ => continue,
            }
        }

        // If response is incomplete, return OutOfPackets
        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        Ok(())
    }

    /// Parse a LOB operation response that returns an amount (get_length, get_chunk_size)
    fn parse_lob_amount_response(&self, payload: &[u8], locator: &LobLocator) -> Result<u64> {
        use crate::buffer::ReadBuffer;

        let mut buf = ReadBuffer::from_slice(payload);
        buf.skip(2)?; // Skip data flags

        let mut returned_amount: u64 = 0;
        let mut end_of_response = false;

        while !end_of_response && buf.remaining() > 0 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                // Parameter return (8) - contains updated locator and amount
                x if x == MessageType::Parameter as u8 => {
                    let locator_len = locator.locator_bytes().len();
                    buf.skip(locator_len)?;
                    returned_amount = buf.read_ub8()?;
                }

                // Error/Status message (4) - code 0 means success, terminal for Oracle 19c
                x if x == MessageType::Error as u8 => {
                    if let Ok((code, msg, _)) = self.parse_error_info(&mut buf)
                        && code != 0
                    {
                        let message = msg.unwrap_or_else(|| "LOB error".to_string());
                        return Err(Error::OracleError { code, message });
                    }
                    end_of_response = true;
                }

                // Status message (9) - terminal for Oracle 19c
                x if x == MessageType::Status as u8 => {
                    let _call_status = buf.read_ub4()?;
                    let _end_to_end_seq = buf.read_ub2()?;
                    end_of_response = true;
                }

                // End of response (29)
                x if x == MessageType::EndOfResponse as u8 => {
                    end_of_response = true;
                }

                _ => continue,
            }
        }

        // If response is incomplete, return OutOfPackets
        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        Ok(returned_amount)
    }

    /// Parse LOB error response
    fn parse_lob_error<T>(&self, buf: &mut crate::buffer::ReadBuffer) -> Result<T> {
        // Try to extract error info
        if let Ok((code, msg, _)) = self.parse_error_info(buf) {
            let message = msg.unwrap_or_else(|| "Unknown LOB error".to_string());
            Err(Error::OracleError { code, message })
        } else {
            Err(Error::Protocol("LOB operation failed".to_string()))
        }
    }

    /// Close the connection.
    ///
    /// Sends a logoff message to the server and closes the underlying TCP
    /// connection. After calling close, the connection cannot be reused.
    ///
    /// If the connection is already closed, this method returns `Ok(())`
    /// without doing anything.
    ///
    /// # Note
    ///
    /// Any uncommitted transaction is rolled back by the server when the
    /// connection is closed.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use oracle_thin_rs::{Config, Connection};
    /// # async fn example() -> oracle_thin_rs::Result<()> {
    /// let config = Config::new("localhost", 1521, "FREEPDB1", "user", "password");
    /// let conn = Connection::connect_with_config(config).await?;
    ///
    /// // Do work...
    /// conn.commit().await?;
    ///
    /// // Explicitly close when done
    /// conn.close().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::Relaxed) {
            // Already closed
            return Ok(());
        }

        let mut inner = self.inner.lock().await;

        if inner.state == ConnectionState::Ready {
            // Send logoff - best effort, ignore errors
            let _ = self.send_logoff(&mut inner).await;
        }

        inner.state = ConnectionState::Closed;

        // Close the TCP stream
        if let Some(stream) = inner.stream.take() {
            drop(stream);
        }

        Ok(())
    }

    // ==================== Internal Helper Methods ====================

    /// Send a marker packet to the server
    /// marker_type: 1=BREAK, 2=RESET, 3=INTERRUPT
    async fn send_marker(&self, inner: &mut ConnectionInner, marker_type: u8) -> Result<()> {
        let mut packet_buf = WriteBuffer::new();

        // Build MARKER packet header
        let packet_len = PACKET_HEADER_SIZE + 3; // Header + 3 bytes payload
        packet_buf.write_u16_be(packet_len as u16)?;
        packet_buf.write_u16_be(0)?; // Checksum
        packet_buf.write_u8(PacketType::Marker as u8)?;
        packet_buf.write_u8(0)?; // Flags
        packet_buf.write_u16_be(0)?; // Header checksum

        // Marker payload: [1, 0, marker_type] per Python's _send_marker
        packet_buf.write_u8(1)?;
        packet_buf.write_u8(0)?;
        packet_buf.write_u8(marker_type)?;

        inner.send(&packet_buf.freeze()).await
    }

    /// Send a logoff message and handle response
    async fn send_logoff(&self, inner: &mut ConnectionInner) -> Result<()> {
        // Build function message for Logoff
        let mut buf = WriteBuffer::new();
        let seq_num = inner.next_sequence_number();

        // Data flags
        buf.write_u16_be(0)?;
        // Message type: Function
        buf.write_u8(MessageType::Function as u8)?;
        // Function code
        buf.write_u8(FunctionCode::Logoff as u8)?;
        // Sequence number
        buf.write_u8(seq_num)?;

        // Token number (required for TTC field version >= 18)
        if inner.capabilities.ttc_field_version >= 18 {
            buf.write_ub8(0)?;
        }

        // Build DATA packet
        let data_payload = buf.freeze();
        let mut packet_buf = WriteBuffer::new();
        let packet_len = PACKET_HEADER_SIZE + data_payload.len();
        packet_buf.write_u16_be(packet_len as u16)?;
        packet_buf.write_u16_be(0)?; // Checksum
        packet_buf.write_u8(PacketType::Data as u8)?;
        packet_buf.write_u8(0)?; // Flags
        packet_buf.write_u16_be(0)?; // Header checksum
        packet_buf.write_bytes(&data_payload)?;

        inner.send(&packet_buf.freeze()).await?;

        // For Logoff, server may close connection immediately - don't wait for response
        // This is expected behavior
        Ok(())
    }

    /// Ensure the connection is ready for operations
    async fn ensure_ready(&self) -> Result<()> {
        if self.is_closed() {
            return Err(Error::ConnectionClosed);
        }

        let inner = self.inner.lock().await;
        if inner.state != ConnectionState::Ready {
            return Err(Error::ConnectionNotReady);
        }

        Ok(())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // Note: Can't do async cleanup in Drop, so no logoff is sent here.
        // Users should call close() explicitly for a clean logoff. Dropping
        // the last handle still frees ConnectionInner, which closes the socket.
        self.closed.store(true, Ordering::Relaxed);
    }
}

// =============================================================================
// Helper functions for get_type()
// =============================================================================

/// Parse a type name into (schema, name) components
///
/// Handles formats like:
/// - "SCHEMA.TYPE_NAME" -> ("SCHEMA", "TYPE_NAME")
/// - "TYPE_NAME" -> (default_schema, "TYPE_NAME")
fn parse_type_name(type_name: &str, default_schema: &str) -> (String, String) {
    let parts: Vec<&str> = type_name.split('.').collect();
    match parts.len() {
        1 => (default_schema.to_uppercase(), parts[0].to_uppercase()),
        2 => (parts[0].to_uppercase(), parts[1].to_uppercase()),
        _ => {
            // Multiple dots - take first as schema, rest as name
            (parts[0].to_uppercase(), parts[1..].join(".").to_uppercase())
        }
    }
}

/// Convert an Oracle type name from data dictionary to OracleType enum
fn oracle_type_from_name(type_name: &str) -> crate::constants::OracleType {
    use crate::constants::OracleType;

    match type_name.to_uppercase().as_str() {
        "NUMBER" => OracleType::Number,
        "INTEGER" | "INT" | "SMALLINT" => OracleType::Number,
        "FLOAT" | "REAL" | "DOUBLE PRECISION" => OracleType::BinaryDouble,
        "BINARY_FLOAT" => OracleType::BinaryFloat,
        "BINARY_DOUBLE" => OracleType::BinaryDouble,
        "VARCHAR2" | "VARCHAR" | "NVARCHAR2" => OracleType::Varchar,
        "CHAR" | "NCHAR" => OracleType::Char,
        "DATE" => OracleType::Date,
        "TIMESTAMP" => OracleType::Timestamp,
        "TIMESTAMP WITH TIME ZONE" => OracleType::TimestampTz,
        "TIMESTAMP WITH LOCAL TIME ZONE" => OracleType::TimestampLtz,
        "RAW" => OracleType::Raw,
        "BLOB" => OracleType::Blob,
        "CLOB" | "NCLOB" => OracleType::Clob,
        "BOOLEAN" | "PL/SQL BOOLEAN" => OracleType::Boolean,
        "ROWID" | "UROWID" => OracleType::Rowid,
        "XMLTYPE" => OracleType::Varchar, // Treat XMLType as string for now
        _ => OracleType::Varchar,         // Default to VARCHAR for unknown types
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::{Row, Value};

    #[test]
    fn test_query_result_empty() {
        let result = QueryResult::empty();
        assert!(result.is_empty());
        assert_eq!(result.column_count(), 0);
        assert_eq!(result.row_count(), 0);
        assert!(result.first().is_none());
    }

    #[test]
    fn test_query_result_with_rows() {
        let columns = vec![ColumnInfo::new("ID", crate::constants::OracleType::Number)];
        let rows = vec![Row::new(vec![Value::Integer(1)])];

        let result = QueryResult {
            columns,
            rows,
            rows_affected: 0,
            has_more_rows: false,
            cursor_id: 1,
        };

        assert!(!result.is_empty());
        assert_eq!(result.column_count(), 1);
        assert_eq!(result.row_count(), 1);
        assert!(result.first().is_some());
        assert!(result.column_by_name("ID").is_some());
        assert!(result.column_by_name("id").is_some()); // Case insensitive
        assert_eq!(result.column_index("ID"), Some(0));
    }

    #[test]
    fn test_server_info_default() {
        let info = ServerInfo::default();
        assert!(info.version.is_empty());
        assert_eq!(info.session_id, 0);
    }

    /// Dropping the last handle must free the connection state (and with it
    /// the socket). The protocol layer lives inside that state, so its
    /// transport must not hold a strong handle back to it, or the two keep
    /// each other alive forever.
    #[test]
    fn test_connection_state_freed_after_last_handle_dropped() {
        let shared = ConnectionInner::new_with_cache(10).into_shared();
        assert!(
            shared.try_lock().unwrap().protocol.is_some(),
            "protocol layer should be set up"
        );

        let weak = Arc::downgrade(&shared);
        drop(shared);

        assert!(
            weak.upgrade().is_none(),
            "connection state is still alive after the last handle was dropped"
        );
    }

    /// The transport must fail cleanly, not panic or hang, once the
    /// connection state it points to is gone.
    #[tokio::test]
    async fn test_transport_after_connection_state_dropped() {
        let shared = Arc::new(Mutex::new(ConnectionInner::new_with_cache(0)));
        let mut transport = ConnectionTransport::new(Arc::downgrade(&shared));
        assert!(transport.is_connected());

        drop(shared);

        assert!(!transport.is_connected());
        assert!(matches!(
            transport.send(b"x").await,
            Err(Error::ConnectionClosed)
        ));
        assert!(matches!(
            transport.receive_packet().await,
            Err(Error::ConnectionClosed)
        ));
        assert!(transport.close().await.is_ok());
    }

    #[test]
    fn test_connection_state_transitions() {
        assert_eq!(ConnectionState::Disconnected, ConnectionState::Disconnected);
        assert_ne!(ConnectionState::Connected, ConnectionState::Ready);
    }

    #[test]
    fn test_query_result_iterator() {
        let rows = vec![
            Row::new(vec![Value::Integer(1)]),
            Row::new(vec![Value::Integer(2)]),
        ];
        let result = QueryResult {
            columns: vec![],
            rows,
            rows_affected: 0,
            has_more_rows: false,
            cursor_id: 0,
        };

        let collected: Vec<_> = result.iter().collect();
        assert_eq!(collected.len(), 2);
    }

    #[test]
    fn test_query_result_into_iterator() {
        let rows = vec![
            Row::new(vec![Value::Integer(1)]),
            Row::new(vec![Value::Integer(2)]),
        ];
        let result = QueryResult {
            columns: vec![],
            rows,
            rows_affected: 0,
            has_more_rows: false,
            cursor_id: 0,
        };

        let collected: Vec<Row> = result.into_iter().collect();
        assert_eq!(collected.len(), 2);
    }
}

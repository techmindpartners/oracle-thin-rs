//! Error types for the Oracle driver
//!
//! This module defines all error types that can occur during Oracle database
//! operations, from low-level protocol errors to high-level connection errors.

use std::io;
use thiserror::Error;

/// Result type alias using our Error type
pub type Result<T> = std::result::Result<T, Error>;

/// Warning code for PL/SQL compilation errors
///
/// This code is used when the server returns a compilation warning flag (0x20)
/// in the error message flags. It indicates that a PL/SQL object was created
/// with compilation errors but the operation was not aborted.
///
/// Reference: python-oracledb WRN_COMPILATION_ERROR
pub const WRN_COMPILATION_ERROR: u16 = 24344;

/// Oracle warning (non-fatal)
///
/// Warnings are returned by the server alongside results when non-fatal issues
/// occur. They don't interrupt execution but should be exposed to the caller.
///
/// Reference: python-oracledb `_Error` with `iswarning=True`
#[derive(Debug, Clone, PartialEq)]
pub struct Warning {
    /// Oracle warning error code
    pub code: u16,
    /// Warning message text
    pub message: String,
}

impl std::fmt::Display for Warning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ORA-{:05}: {}", self.code, self.message)
    }
}

/// Main error type for the Oracle driver
#[derive(Error, Debug)]
#[allow(missing_docs)]
pub enum Error {
    // =========================================================================
    // Protocol Errors
    // =========================================================================
    /// Invalid packet type received
    #[error("invalid packet type: {0}")]
    InvalidPacketType(u8),

    /// Invalid message type received
    #[error("invalid message type: {0}")]
    InvalidMessageType(u8),

    /// Packet too short to contain valid header
    #[error("packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    /// Unexpected packet type received
    #[error("unexpected packet type: expected {expected:?}, got {actual:?}")]
    UnexpectedPacketType {
        expected: crate::constants::PacketType,
        actual: crate::constants::PacketType,
    },

    /// Protocol version not supported
    #[error("server protocol version {0} not supported (minimum: {1})")]
    ProtocolVersionNotSupported(u16, u16),

    /// General protocol error
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Protocol error (alternate form)
    #[error("protocol error: {0}")]
    ProtocolError(String),

    /// More packets are needed to continue processing
    ///
    /// This error is used internally during message processing when the buffer
    /// runs out of data and additional packets need to be received from the server.
    /// It is not typically returned to users.
    #[error("out of packets - need more data to continue processing")]
    OutOfPackets,

    /// Marker packet detected during processing
    ///
    /// This error signals that a MARKER packet was received during normal processing,
    /// which typically requires a break/reset cycle. It is handled internally by the
    /// protocol layer.
    #[error("marker packet detected - break/reset required")]
    MarkerDetected,

    // =========================================================================
    // Buffer Errors
    // =========================================================================
    /// Buffer underflow - not enough data to read
    #[error("buffer underflow: need {needed} bytes but only {available} available")]
    BufferUnderflow { needed: usize, available: usize },

    /// Buffer overflow - not enough space to write
    #[error("buffer overflow: need {needed} bytes but only {available} available")]
    BufferOverflow { needed: usize, available: usize },

    /// Invalid length indicator
    #[error("invalid length indicator: {0}")]
    InvalidLengthIndicator(u8),

    // =========================================================================
    // Connection Errors
    // =========================================================================
    /// Connection refused by server
    #[error("connection refused{}: {}",
        error_code.map(|c| format!(" (error {})", c)).unwrap_or_default(),
        message.as_deref().unwrap_or("unknown reason"))]
    ConnectionRefused {
        error_code: Option<u32>,
        message: Option<String>,
    },

    /// Connection redirected
    #[error("connection redirected to: {address}")]
    ConnectionRedirected { address: String },

    /// Connection redirect (simple form)
    #[error("connection redirected to: {0}")]
    ConnectionRedirect(String),

    /// Too many connection retries (redirects + resends exceeded max limit)
    #[error("too many connection retries (max: {0})")]
    TooManyRedirects(usize),

    /// Invalid redirect data received from server
    #[error("invalid redirect data: {0}")]
    InvalidRedirectData(String),

    /// Connection closed unexpectedly
    #[error("connection closed unexpectedly")]
    ConnectionClosed,

    /// Connection closed by server with reason
    #[error("{0}")]
    ConnectionClosedByServer(String),

    /// Connection not ready for operations
    #[error("connection not ready")]
    ConnectionNotReady,

    /// Cursor is closed
    #[error("cursor is closed")]
    CursorClosed,

    /// Invalid cursor state
    #[error("invalid cursor: {0}")]
    InvalidCursor(String),

    /// Connection timeout
    #[error("connection timeout after {0:?}")]
    ConnectionTimeout(std::time::Duration),

    /// Invalid connection string
    #[error("invalid connection string: {0}")]
    InvalidConnectionString(String),

    /// Invalid service name (ORA-12514)
    #[error("invalid service name{}: {}",
        service_name.as_ref().map(|s| format!(": {}", s)).unwrap_or_default(),
        message.as_deref().unwrap_or("service not found"))]
    InvalidServiceName {
        service_name: Option<String>,
        message: Option<String>,
    },

    /// Invalid SID (ORA-12505)
    #[error("invalid SID{}: {}",
        sid.as_ref().map(|s| format!(": {}", s)).unwrap_or_default(),
        message.as_deref().unwrap_or("SID not found"))]
    InvalidSid {
        sid: Option<String>,
        message: Option<String>,
    },

    // =========================================================================
    // Authentication Errors
    // =========================================================================
    /// Authentication failed
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    /// Invalid credentials
    #[error("invalid username or password")]
    InvalidCredentials,

    /// Unsupported verifier type
    #[error("unsupported verifier type: {0:#x}")]
    UnsupportedVerifierType(u32),

    // =========================================================================
    // Database Errors
    // =========================================================================
    /// Oracle database error with error code
    #[error("ORA-{code:05}: {message}")]
    OracleError { code: u32, message: String },

    /// SQL execution error
    #[error("SQL execution error: {0}")]
    SqlError(String),

    /// No data found
    #[error("no data found")]
    NoDataFound,

    /// Server error with code and message
    #[error("server error ({code}): {message}")]
    ServerError { code: u32, message: String },

    // =========================================================================
    // Data Type Errors
    // =========================================================================
    /// Invalid data type
    #[error("invalid data type: {0}")]
    InvalidDataType(u16),

    /// Invalid Oracle type number
    #[error("invalid Oracle type: {0}")]
    InvalidOracleType(u8),

    /// Data conversion error
    #[error("data conversion error: {0}")]
    DataConversionError(String),

    /// NULL value encountered where not expected
    #[error("unexpected NULL value")]
    UnexpectedNull,

    // =========================================================================
    // I/O Errors
    // =========================================================================
    /// Underlying I/O error
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    // =========================================================================
    // Feature Errors
    // =========================================================================
    /// Feature not supported
    #[error("feature not supported: {0}")]
    FeatureNotSupported(String),

    /// Native network encryption required but not supported
    #[error("native network encryption and data integrity is required but not supported")]
    NativeNetworkEncryptionRequired,

    // =========================================================================
    // Internal Errors
    // =========================================================================
    /// Internal error (should not happen)
    #[error("internal error: {0}")]
    Internal(String),
}

impl Error {
    /// Create a new Oracle database error
    pub fn oracle(code: u32, message: impl Into<String>) -> Self {
        Error::OracleError {
            code,
            message: message.into(),
        }
    }

    /// Check if this is a "no data found" error
    pub fn is_no_data_found(&self) -> bool {
        matches!(self, Error::NoDataFound)
            || matches!(self, Error::OracleError { code, .. } if *code == crate::constants::error_code::NO_DATA_FOUND)
    }

    /// Check if this is a connection-related error
    ///
    /// Connection errors indicate the connection is broken or unusable
    /// and should be removed from a connection pool.
    pub fn is_connection_error(&self) -> bool {
        matches!(
            self,
            Error::ConnectionRefused { .. }
                | Error::ConnectionClosed
                | Error::ConnectionClosedByServer(_)
                | Error::ConnectionTimeout(_)
                | Error::Io(_)
                | Error::TooManyRedirects(_)
        )
    }

    /// Check if this error is recoverable (can retry with a new connection)
    ///
    /// Recoverable errors are typically transient network issues where
    /// retrying the connection might succeed. Connection pools should
    /// retry these errors rather than failing immediately.
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self,
            Error::ConnectionTimeout(_) | Error::ConnectionClosed | Error::TooManyRedirects(_)
        )
    }

    /// Check if this is a transient error during connection handshake
    ///
    /// These errors occur during the initial connection setup and may
    /// resolve on retry (e.g., SCAN listener coordination, load balancing).
    /// Connection pools should implement exponential backoff for these.
    pub fn is_transient_connect_error(&self) -> bool {
        match self {
            // Network-level transient errors
            Error::ConnectionTimeout(_) => true,
            Error::TooManyRedirects(_) => true,
            // Server aborts during handshake can be transient (load balancing, SCAN coordination)
            Error::ConnectionClosedByServer(msg) => {
                msg.contains("handshake") || msg.contains("aborted")
            }
            // Protocol-level transient errors (handshake issues)
            Error::ProtocolError(msg) | Error::Protocol(msg) => {
                // MARKER during connect is often transient
                msg.contains("MARKER") ||
                // Connection instability can be retried
                msg.contains("unstable") ||
                // Unexpected packets might be transient SCAN coordination
                msg.contains("Unexpected packet type during connect")
            }
            // I/O errors are often transient
            Error::Io(io_err) => {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                )
            }
            _ => false,
        }
    }

    /// Check if this is a permanent error that should not be retried
    ///
    /// Permanent errors indicate configuration issues (wrong credentials,
    /// invalid service name, etc.) that won't resolve on retry.
    pub fn is_permanent_error(&self) -> bool {
        matches!(
            self,
            Error::AuthenticationFailed(_)
                | Error::InvalidCredentials
                | Error::InvalidServiceName { .. }
                | Error::InvalidSid { .. }
                | Error::InvalidConnectionString(_)
                | Error::NativeNetworkEncryptionRequired
                | Error::UnsupportedVerifierType(_)
                | Error::ProtocolVersionNotSupported(_, _)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oracle_error_display() {
        let err = Error::oracle(1017, "invalid username/password");
        assert_eq!(err.to_string(), "ORA-01017: invalid username/password");
    }

    #[test]
    fn test_is_no_data_found() {
        assert!(Error::NoDataFound.is_no_data_found());
        assert!(Error::oracle(1403, "no data found").is_no_data_found());
        assert!(!Error::oracle(1017, "test").is_no_data_found());
    }

    #[test]
    fn test_is_connection_error() {
        assert!(Error::ConnectionClosed.is_connection_error());
        assert!(
            Error::ConnectionRefused {
                error_code: Some(12514),
                message: Some("test".to_string()),
            }
            .is_connection_error()
        );
        assert!(Error::TooManyRedirects(5).is_connection_error());
        assert!(!Error::NoDataFound.is_connection_error());
    }

    #[test]
    fn test_is_transient_connect_error() {
        // MARKER packet errors are transient
        assert!(
            Error::ProtocolError(
                "received MARKER packet during connect - connection may be unstable".to_string()
            )
            .is_transient_connect_error()
        );

        // Unexpected packet type during connect is transient (SCAN coordination)
        assert!(
            Error::ProtocolError("Unexpected packet type during connect: 99".to_string())
                .is_transient_connect_error()
        );

        // Too many redirects is transient
        assert!(Error::TooManyRedirects(5).is_transient_connect_error());

        // Connection timeout is transient
        assert!(
            Error::ConnectionTimeout(std::time::Duration::from_secs(30))
                .is_transient_connect_error()
        );

        // Server abort during handshake is transient
        assert!(
            Error::ConnectionClosedByServer(
                "server aborted connection during handshake".to_string()
            )
            .is_transient_connect_error()
        );

        // Server abort NOT during handshake is NOT transient
        assert!(
            !Error::ConnectionClosedByServer("server closed connection".to_string())
                .is_transient_connect_error()
        );

        // Auth failure is NOT transient (permanent)
        assert!(
            !Error::AuthenticationFailed("bad password".to_string()).is_transient_connect_error()
        );
    }

    #[test]
    fn test_is_permanent_error() {
        assert!(Error::AuthenticationFailed("bad password".to_string()).is_permanent_error());
        assert!(Error::InvalidCredentials.is_permanent_error());
        assert!(
            Error::InvalidServiceName {
                service_name: Some("BAD_SERVICE".to_string()),
                message: None,
            }
            .is_permanent_error()
        );

        // Unsupported verifier type is permanent (server requires auth we don't support)
        assert!(Error::UnsupportedVerifierType(0x1234).is_permanent_error());

        // Protocol version not supported is permanent
        assert!(Error::ProtocolVersionNotSupported(200, 300).is_permanent_error());

        // Protocol errors are NOT permanent (could be transient)
        assert!(!Error::ProtocolError("test".to_string()).is_permanent_error());
        // Connection timeout is NOT permanent (transient)
        assert!(!Error::ConnectionTimeout(std::time::Duration::from_secs(30)).is_permanent_error());
    }

    #[test]
    fn test_is_recoverable() {
        assert!(Error::ConnectionClosed.is_recoverable());
        assert!(Error::ConnectionTimeout(std::time::Duration::from_secs(30)).is_recoverable());
        assert!(Error::TooManyRedirects(5).is_recoverable());

        // Auth failure is NOT recoverable
        assert!(!Error::AuthenticationFailed("bad".to_string()).is_recoverable());
    }
}

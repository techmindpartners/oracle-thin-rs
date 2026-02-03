//! Base message trait and common message processing logic
//!
//! This module defines the core Message trait that all protocol messages must implement.
//! It provides a standard lifecycle for message processing:
//!
//! 1. preprocess() - Initialize before sending
//! 2. send() - Write message to buffer
//! 3. process() - Read and parse response (may involve multiple message types)
//! 4. postprocess() - Cleanup after processing
//!
//! The design follows python-oracledb's message processing architecture for robustness.

use crate::buffer::{ReadBuffer, WriteBuffer};
use crate::constants::MessageType;
use crate::error::{Error, Result, Warning};

// =============================================================================
// Client-Side Piggyback Tracking
// =============================================================================

/// Client-side piggyback state for sending to server
///
/// This struct tracks client-side state changes that need to be communicated
/// to the server via piggyback messages. These are sent as part of the next
/// request message.
///
/// Reference: python-oracledb BaseThinConnImpl piggyback fields
#[derive(Debug, Clone, Default)]
pub struct ClientPiggybacks {
    /// Current schema to set (ALTER SESSION SET CURRENT_SCHEMA)
    pub current_schema: Option<String>,
    /// Whether current schema needs to be sent
    pub current_schema_modified: bool,

    /// Client identifier for end-to-end tracing
    pub client_identifier: Option<String>,
    /// Whether client identifier was modified
    pub client_identifier_modified: bool,

    /// Module name for end-to-end tracing
    pub module: Option<String>,
    /// Whether module was modified
    pub module_modified: bool,

    /// Action name for end-to-end tracing
    pub action: Option<String>,
    /// Whether action was modified  
    pub action_modified: bool,

    /// Client info for end-to-end tracing
    pub client_info: Option<String>,
    /// Whether client info was modified
    pub client_info_modified: bool,

    /// Database operation for SQL Monitor
    pub dbop: Option<String>,
    /// Whether dbop was modified
    pub dbop_modified: bool,

    /// Cursors to close (statement IDs)
    pub cursors_to_close: Vec<u32>,
}

impl ClientPiggybacks {
    /// Create a new empty piggyback state
    pub fn new() -> Self {
        Self::default()
    }

    /// Check if any piggybacks need to be sent
    pub fn has_pending(&self) -> bool {
        self.current_schema_modified
            || self.has_end_to_end_pending()
            || !self.cursors_to_close.is_empty()
    }

    /// Check if any end-to-end tracing piggybacks need to be sent
    pub fn has_end_to_end_pending(&self) -> bool {
        self.client_identifier_modified
            || self.module_modified
            || self.action_modified
            || self.client_info_modified
            || self.dbop_modified
    }

    /// Set current schema (triggers piggyback on next message)
    pub fn set_current_schema(&mut self, schema: Option<String>) {
        self.current_schema = schema;
        self.current_schema_modified = true;
    }

    /// Set client identifier for end-to-end tracing
    pub fn set_client_identifier(&mut self, value: Option<String>) {
        self.client_identifier = value;
        self.client_identifier_modified = true;
    }

    /// Set module name for end-to-end tracing
    ///
    /// Note: Setting module also triggers action to be sent per Oracle requirement
    pub fn set_module(&mut self, value: Option<String>) {
        self.module = value;
        self.module_modified = true;
        // Setting module by itself results in an error, so also mark action as modified
        self.action_modified = true;
    }

    /// Set action name for end-to-end tracing
    pub fn set_action(&mut self, value: Option<String>) {
        self.action = value;
        self.action_modified = true;
    }

    /// Set client info for end-to-end tracing
    pub fn set_client_info(&mut self, value: Option<String>) {
        self.client_info = value;
        self.client_info_modified = true;
    }

    /// Set database operation for SQL Monitor
    pub fn set_dbop(&mut self, value: Option<String>) {
        self.dbop = value;
        self.dbop_modified = true;
    }

    /// Add a cursor to the close list
    pub fn add_cursor_to_close(&mut self, cursor_id: u32) {
        if !self.cursors_to_close.contains(&cursor_id) {
            self.cursors_to_close.push(cursor_id);
        }
    }

    /// Clear cursors to close list
    pub fn clear_cursors_to_close(&mut self) {
        self.cursors_to_close.clear();
    }

    /// Write all pending piggybacks to buffer
    ///
    /// This writes piggyback messages for all pending state changes.
    /// After writing, the modified flags are reset.
    ///
    /// Returns true if any piggybacks were written.
    pub fn write_piggybacks(&mut self, buf: &mut WriteBuffer, token_num: u64) -> Result<bool> {
        use crate::constants::{end_to_end_flags, piggyback_func};

        let mut wrote_any = false;

        // Write current schema piggyback
        if self.current_schema_modified {
            if let Some(ref schema) = self.current_schema {
                Self::write_piggyback_header(buf, piggyback_func::SET_SCHEMA, token_num)?;
                buf.write_u8(1)?; // pointer
                let schema_bytes = schema.as_bytes();
                buf.write_ub4(schema_bytes.len() as u32)?;
                buf.write_bytes_with_length(Some(schema_bytes))?;
                wrote_any = true;
            }
            self.current_schema_modified = false;
        }

        // Write close cursors piggyback
        if !self.cursors_to_close.is_empty() {
            Self::write_piggyback_header(buf, piggyback_func::CLOSE_CURSORS, token_num)?;
            buf.write_u8(1)?; // pointer
            buf.write_ub4(self.cursors_to_close.len() as u32)?;
            for cursor_id in &self.cursors_to_close {
                buf.write_ub4(*cursor_id)?;
            }
            self.cursors_to_close.clear();
            wrote_any = true;
        }

        // Write end-to-end tracing piggyback
        if self.has_end_to_end_pending() {
            Self::write_piggyback_header(buf, piggyback_func::SET_END_TO_END_ATTR, token_num)?;

            buf.write_u8(0)?; // pointer (cidnam)
            buf.write_u8(0)?; // pointer (cidser)

            // Calculate flags
            let mut flags: u32 = 0;
            if self.action_modified {
                flags |= end_to_end_flags::ACTION;
            }
            if self.client_identifier_modified {
                flags |= end_to_end_flags::CLIENT_IDENTIFIER;
            }
            if self.client_info_modified {
                flags |= end_to_end_flags::CLIENT_INFO;
            }
            if self.module_modified {
                flags |= end_to_end_flags::MODULE;
            }
            if self.dbop_modified {
                flags |= end_to_end_flags::DBOP;
            }
            buf.write_ub4(flags)?;

            // Write client identifier header
            Self::write_optional_string_header(
                buf,
                self.client_identifier_modified,
                &self.client_identifier,
            )?;

            // Write module header
            Self::write_optional_string_header(buf, self.module_modified, &self.module)?;

            // Write action header
            Self::write_optional_string_header(buf, self.action_modified, &self.action)?;

            // Write client info header
            Self::write_optional_string_header(buf, self.client_info_modified, &self.client_info)?;

            // Write dbop header
            Self::write_optional_string_header(buf, self.dbop_modified, &self.dbop)?;

            // Write string values
            Self::write_optional_string_value(
                buf,
                self.client_identifier_modified,
                &self.client_identifier,
            )?;
            Self::write_optional_string_value(buf, self.module_modified, &self.module)?;
            Self::write_optional_string_value(buf, self.action_modified, &self.action)?;
            Self::write_optional_string_value(buf, self.client_info_modified, &self.client_info)?;
            Self::write_optional_string_value(buf, self.dbop_modified, &self.dbop)?;

            // Reset all flags and values
            self.action_modified = false;
            self.action = None;
            self.client_identifier_modified = false;
            self.client_identifier = None;
            self.client_info_modified = false;
            self.client_info = None;
            self.module_modified = false;
            self.module = None;
            self.dbop_modified = false;
            self.dbop = None;

            wrote_any = true;
        }

        Ok(wrote_any)
    }

    /// Write piggyback header
    fn write_piggyback_header(buf: &mut WriteBuffer, func_code: u8, token_num: u64) -> Result<()> {
        buf.write_u8(MessageType::Piggyback as u8)?;
        buf.write_u8(func_code)?;
        buf.write_seq_num()?;
        // Token num is written only for TTC field version >= 23.1 EXT1
        // For now, always write it for compatibility
        buf.write_ub8(token_num)?;
        Ok(())
    }

    /// Write optional string header (pointer + length)
    fn write_optional_string_header(
        buf: &mut WriteBuffer,
        modified: bool,
        value: &Option<String>,
    ) -> Result<()> {
        if modified {
            buf.write_u8(1)?; // pointer
            if let Some(s) = value {
                buf.write_ub4(s.len() as u32)?;
            } else {
                buf.write_ub4(0)?;
            }
        } else {
            buf.write_u8(0)?; // no pointer
            buf.write_ub4(0)?;
        }
        Ok(())
    }

    /// Write optional string value
    fn write_optional_string_value(
        buf: &mut WriteBuffer,
        modified: bool,
        value: &Option<String>,
    ) -> Result<()> {
        if modified
            && let Some(s) = value
            && !s.is_empty()
        {
            buf.write_bytes_with_length(Some(s.as_bytes()))?;
        }
        Ok(())
    }
}

// =============================================================================
// Session State (from ServerSidePiggyback)
// =============================================================================

/// Session state collected from ServerSidePiggyback operations
///
/// This struct holds session-related data that the server sends via piggyback
/// operations. The data should be propagated to the Connection after each
/// message is processed.
///
/// Reference: python-oracledb ThinConnImpl session state fields
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionState {
    /// Logical Transaction ID for transaction guard
    pub ltxid: Option<Vec<u8>>,

    /// Current schema (from ALTER SESSION SET CURRENT_SCHEMA)
    pub current_schema: Option<String>,

    /// Edition name (from ALTER SESSION SET EDITION)
    pub edition: Option<String>,

    /// Transaction ID (if transaction in progress)
    pub transaction_id: Option<String>,

    /// Session ID (SID in V$SESSION)
    pub session_id: Option<u32>,

    /// Serial number (SERIAL# in V$SESSION)
    pub serial_num: Option<u16>,

    /// Whether the session changed (requires cursor cache invalidation)
    pub session_changed: bool,

    /// Application Continuity replay context
    pub ac_replay_context: Option<Vec<u8>>,

    /// Session signature flags
    pub signature_flags: Option<u64>,
    /// Client signature value
    pub client_signature: Option<u64>,
    /// Server signature value
    pub server_signature: Option<u64>,
}

impl SessionState {
    /// Create a new empty session state
    pub fn new() -> Self {
        Self::default()
    }

    /// Check if any session state was received
    pub fn has_updates(&self) -> bool {
        self.ltxid.is_some()
            || self.current_schema.is_some()
            || self.edition.is_some()
            || self.transaction_id.is_some()
            || self.session_id.is_some()
            || self.session_changed
            || self.ac_replay_context.is_some()
    }

    /// Clear the session state
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Base trait for all TNS protocol messages
///
/// This trait defines the standard lifecycle for message processing.
/// Messages flow through these stages:
///
/// 1. **Preprocess** - Called before sending, allows message to prepare state
/// 2. **Send** - Writes the message request to the write buffer
/// 3. **Process** - Reads the response from the read buffer, dispatching to specific handlers
/// 4. **Postprocess** - Called after processing, allows cleanup
///
/// The `process()` method implements a standard message loop that continues until
/// the `end_of_response` flag is set, following python-oracledb's pattern.
pub trait Message: Send + Sync {
    /// Initialize any state before sending the message
    ///
    /// Default implementation does nothing. Override if the message needs
    /// to perform any setup before being sent.
    fn preprocess(&mut self) -> Result<()> {
        Ok(())
    }

    /// Write the message request to the buffer
    ///
    /// This method must write the complete message according to the TNS protocol.
    /// It will be called after preprocess() and before process().
    fn send(&self, buf: &mut WriteBuffer) -> Result<()>;

    /// Process the response from the server
    ///
    /// This method implements the standard message processing loop:
    /// 1. Initialize response state (end_of_response, flush_out_binds, etc.)
    /// 2. Loop until end_of_response is set:
    ///    a. Save buffer position (in case we need to restore)
    ///    b. Read message type byte
    ///    c. Dispatch to process_message() for type-specific handling
    ///
    /// The loop allows a single response to contain multiple message types,
    /// as is common in the Oracle protocol.
    fn process(&mut self, buf: &mut ReadBuffer) -> Result<()> {
        self.set_end_of_response(false);
        self.set_flush_out_binds(false);

        while !self.is_end_of_response() {
            // Save position in case we need to restore on error or OutOfPackets
            buf.save_point();

            // Read message type
            let message_type = buf.read_u8()?;

            // Dispatch to type-specific handler
            self.process_message(buf, MessageType::from_u8(message_type)?)?;
        }

        Ok(())
    }

    /// Type-specific message processing
    ///
    /// This method must handle all message types that can appear in the response.
    /// Common types include:
    /// - STATUS - Call status and end-to-end sequence number
    /// - PARAMETER - Return parameters from the server
    /// - ERROR - Error information
    /// - TOKEN - Security token
    /// - WARNING - Warning information
    /// - And many message-specific types
    ///
    /// When `end_of_response` is encountered, implementations should call
    /// `set_end_of_response(true)` to terminate the processing loop.
    fn process_message(&mut self, buf: &mut ReadBuffer, message_type: MessageType) -> Result<()>;

    /// Cleanup after processing completes
    ///
    /// Default implementation does nothing. Override if the message needs
    /// to perform any cleanup after processing.
    fn postprocess(&mut self) -> Result<()> {
        Ok(())
    }

    /// Called when OutOfPackets error is raised
    ///
    /// This hook allows messages to perform any necessary cleanup when
    /// processing is interrupted because more packets are needed.
    /// The buffer will be restored to the last save_point after this is called.
    ///
    /// Default implementation does nothing.
    fn on_out_of_packets(&mut self) -> Result<()> {
        Ok(())
    }

    /// Check if the response processing is complete
    fn is_end_of_response(&self) -> bool;

    /// Set the end of response flag
    fn set_end_of_response(&mut self, value: bool);

    /// Check if flush_out_binds flag is set
    ///
    /// When this is true, the protocol layer needs to send a FLUSH_OUT_BINDS
    /// message and process another response cycle.
    fn is_flush_out_binds(&self) -> bool;

    /// Set the flush_out_binds flag
    fn set_flush_out_binds(&mut self, value: bool);

    /// Check if an error occurred during processing
    fn has_error(&self) -> bool;

    /// Get the call status from the server
    fn call_status(&self) -> u32;

    /// Check if the message should be resent
    ///
    /// Some protocol scenarios require resending the message after the first
    /// attempt (e.g., DRCP session acquisition).
    fn should_resend(&self) -> bool {
        false
    }

    /// Check if the message should be retried
    ///
    /// Retry differs from resend - retry is used when specific errors occur
    /// (e.g., VAR_NOT_IN_SELECT_LIST, INCONSISTENT_DATA_TYPES) that can be
    /// resolved by clearing the statement cache and retrying.
    ///
    /// Reference: python-oracledb `retry` flag
    fn should_retry(&self) -> bool {
        false
    }

    /// Set the retry flag
    fn set_retry(&mut self, _value: bool) {
        // Default implementation does nothing
        // Messages that support retry should override
    }

    /// Take session state collected during processing
    ///
    /// Returns Some(SessionState) if the message tracks session state,
    /// None otherwise. This should be called after processing to extract
    /// session state updates that the Connection layer should apply.
    ///
    /// Note: This consumes the session state, replacing it with a default.
    /// Call this only once after processing is complete.
    fn take_session_state(&mut self) -> Option<SessionState> {
        None // Default implementation - messages that track state should override
    }

    /// Whether this message uses DATA packet wrapping
    ///
    /// Most messages should return true (the default) - they are sent as DATA
    /// packets with the standard 2-byte data flags prefix.
    ///
    /// Messages that use their own packet type (CONNECT, Protocol, DataTypes)
    /// should override this to return false. These messages handle their own
    /// packet headers in their send() implementation.
    fn uses_data_packet(&self) -> bool {
        true
    }
}

/// Common message state that most messages need
///
/// This struct provides the standard fields that most message implementations
/// will need. Messages can embed this struct and delegate trait methods to it.
#[derive(Debug, Clone)]
pub struct MessageState {
    /// Whether the response is complete
    pub end_of_response: bool,

    /// Whether a flush_out_binds cycle is needed
    pub flush_out_binds: bool,

    /// Whether an error occurred
    pub error_occurred: bool,

    /// Call status flags from the server
    pub call_status: u32,

    /// End-to-end sequence number
    pub end_to_end_seq_num: u16,

    /// Security token number
    pub token_num: u64,

    /// Whether to resend the message
    pub resend: bool,

    /// Whether to retry processing the message
    ///
    /// This is set when specific errors occur (e.g., VAR_NOT_IN_SELECT_LIST,
    /// INCONSISTENT_DATA_TYPES) that can be resolved by clearing the statement
    /// cache and retrying.
    ///
    /// Reference: python-oracledb `retry` flag
    pub retry: bool,

    /// Error code from the last error message
    ///
    /// This is captured during process_error_info for use in retry logic.
    /// Specific error codes trigger retry behavior (e.g., 932, 1007).
    pub error_code: u32,

    /// Cursor ID from the last error message
    ///
    /// This is used to update statement cursor_id on error.
    pub error_cursor_id: u16,

    /// Warning returned from the server (non-fatal)
    ///
    /// Warnings are informational messages that don't interrupt execution
    /// but should be exposed to the caller.
    ///
    /// Reference: python-oracledb `warning` field
    pub warning: Option<Warning>,

    /// Session state from piggyback operations
    pub session_state: SessionState,
}

impl Default for MessageState {
    fn default() -> Self {
        Self {
            end_of_response: false,
            flush_out_binds: false,
            error_occurred: false,
            call_status: 0,
            end_to_end_seq_num: 0,
            token_num: 0,
            resend: false,
            retry: false,
            error_code: 0,
            error_cursor_id: 0,
            warning: None,
            session_state: SessionState::new(),
        }
    }
}

impl MessageState {
    /// Create a new message state
    pub fn new() -> Self {
        Self::default()
    }

    /// Reset the state for a new processing cycle
    pub fn reset(&mut self) {
        self.end_of_response = false;
        self.flush_out_binds = false;
        self.error_occurred = false;
        self.call_status = 0;
        self.retry = false;
        self.error_code = 0;
        self.error_cursor_id = 0;
        self.warning = None;
        // Keep token_num and end_to_end_seq_num
        // Clear session state for new cycle
        self.session_state.clear();
    }

    /// Take the session state, replacing it with a default
    pub fn take_session_state(&mut self) -> SessionState {
        std::mem::take(&mut self.session_state)
    }

    /// Process a STATUS message (common to all message types)
    ///
    /// STATUS messages contain:
    /// - Call status flags (UB4)
    /// - End-to-end sequence number (UB2)
    ///
    /// If the capabilities don't support end_of_response markers,
    /// this method sets end_of_response to true.
    pub fn process_status(&mut self, buf: &mut ReadBuffer, supports_eor: bool) -> Result<()> {
        self.call_status = buf.read_ub4()?;
        self.end_to_end_seq_num = buf.read_ub2()?;

        if !supports_eor {
            self.end_of_response = true;
        }

        Ok(())
    }

    /// Process a TOKEN message (common to all message types)
    ///
    /// TOKEN messages contain:
    /// - Token number (UB8)
    ///
    /// The token must match the expected token number.
    pub fn process_token(&mut self, buf: &mut ReadBuffer, expected_token: u64) -> Result<()> {
        let token_num = buf.read_ub8()?;

        if token_num != expected_token {
            return Err(Error::Protocol(format!(
                "Token mismatch: expected {}, got {}",
                expected_token, token_num
            )));
        }

        self.token_num = token_num;
        Ok(())
    }

    /// Process a SERVER_SIDE_PIGGYBACK message (common to all message types)
    ///
    /// ServerSidePiggyback messages contain a single piggyback operation.
    /// The format is:
    /// - Op code (UB1)
    /// - Op-specific data
    ///
    /// Piggyback operations include:
    /// - LTXID (1): Logical Transaction ID for transaction guard
    /// - QUERY_CACHE_INVALIDATION (2): Skip
    /// - TRACE_EVENT (3): Skip
    /// - OS_PID_MTS (4): OS process/thread info
    /// - SYNC (5): Session state keyword/value pairs
    /// - EXT_SYNC (6): Extended sync
    /// - AC_REPLAY_CONTEXT (7): Application Continuity replay context
    /// - SESS_RET (8): Session return with session_id and serial_num
    /// - SESS_SIGNATURE (9): Session signature
    ///
    /// Reference: python-oracledb base.pyx `_process_server_side_piggyback`
    pub fn process_server_side_piggyback(&mut self, buf: &mut ReadBuffer) -> Result<()> {
        use crate::constants::{keyword_num, piggyback_op, session_flags};

        let op_code = buf.read_u8()?;

        match op_code {
            piggyback_op::LTXID => {
                // LTXID (Logical Transaction ID) for transaction guard
                // Format: bytes_with_length
                if let Some(ltxid) = buf.read_bytes_with_length()?
                    && !ltxid.is_empty()
                {
                    self.session_state.ltxid = Some(ltxid);
                }
            }
            piggyback_op::QUERY_CACHE_INVALIDATION | piggyback_op::TRACE_EVENT => {
                // Skip - no additional data for these ops
            }
            piggyback_op::OS_PID_MTS => {
                // OS PID/MTS info - we don't need to store this
                // Format: ub2 + bytes
                let _ = buf.read_ub2()?;
                let _ = buf.read_bytes_with_length()?;
            }
            piggyback_op::SYNC => {
                // Sync - keyword/value pairs for session state
                // Format: ub2 (num DTYs) + ub1 (DTY length) + ub2 (num elements)
                //         + ub1 (skip) + keyword/value pairs + ub4 (flags)
                buf.skip_ub2()?; // Skip num DTYs
                buf.skip_ub1()?; // Skip DTY length
                let num_elements = buf.read_ub2()?;
                if num_elements > 0 {
                    buf.skip_ub1()?; // Skip length indicator
                }

                // Process keyword/value pairs
                for _ in 0..num_elements {
                    // Text value
                    let text_len = buf.read_ub2()?;
                    let text_value = if text_len > 0 {
                        buf.read_bytes_with_length()?
                            .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                    } else {
                        None
                    };

                    // Binary value (we don't use this currently)
                    let bin_len = buf.read_ub2()?;
                    if bin_len > 0 {
                        let _ = buf.read_bytes_with_length()?;
                    }

                    // Keyword number (identifies schema, edition, transaction_id, etc.)
                    let kw_num = buf.read_ub2()?;

                    // Store based on keyword number
                    match kw_num {
                        keyword_num::CURRENT_SCHEMA => {
                            self.session_state.current_schema = text_value;
                        }
                        keyword_num::EDITION => {
                            self.session_state.edition = text_value;
                        }
                        keyword_num::TRANSACTION_ID => {
                            self.session_state.transaction_id = text_value;
                        }
                        _ => {
                            // Unknown keyword - skip
                        }
                    }
                }
                buf.skip_ub4()?; // Skip overall flags
            }
            piggyback_op::EXT_SYNC => {
                // Extended sync
                // Format: ub2 (num DTYs) + ub1 (DTY length)
                buf.skip_ub2()?; // Skip num DTYs
                buf.skip_ub1()?; // Skip DTY length
            }
            piggyback_op::AC_REPLAY_CONTEXT => {
                // Application Continuity replay context
                // Format: ub2 + ub1 + ub4 + ub4 + ub1 + bytes_with_length
                buf.skip_ub2()?; // Skip num DTYs
                buf.skip_ub1()?; // Skip DTY length
                buf.skip_ub4()?; // Skip flags
                buf.skip_ub4()?; // Skip error code
                buf.skip_ub1()?; // Skip queue
                if let Some(replay_ctx) = buf.read_bytes_with_length()?
                    && !replay_ctx.is_empty()
                {
                    self.session_state.ac_replay_context = Some(replay_ctx);
                }
            }
            piggyback_op::SESS_RET => {
                // Session return - contains session_id and serial_num
                // Format: ub2 + ub1 + ub2 (num elements) + pairs + ub4 (flags)
                //         + ub4 (session_id) + ub2 (serial_num)
                buf.skip_ub2()?;
                buf.skip_ub1()?;
                let num_elements = buf.read_ub2()?;
                if num_elements > 0 {
                    buf.skip_ub1()?;
                    for _ in 0..num_elements {
                        let key_len = buf.read_ub2()?;
                        if key_len > 0 {
                            let _ = buf.read_bytes_with_length()?;
                        }
                        let val_len = buf.read_ub2()?;
                        if val_len > 0 {
                            let _ = buf.read_bytes_with_length()?;
                        }
                        buf.skip_ub2()?; // Skip flags
                    }
                }
                let flags = buf.read_ub4()?; // Session flags

                // Check if session changed (requires cursor cache invalidation)
                if (flags & session_flags::SESSION_CHANGED) != 0 {
                    self.session_state.session_changed = true;
                }

                let session_id = buf.read_ub4()?;
                let serial_num = buf.read_ub2()?;

                self.session_state.session_id = Some(session_id);
                self.session_state.serial_num = Some(serial_num);
            }
            piggyback_op::SESS_SIGNATURE => {
                // Session signature
                // Format: ub2 + ub1 + ub8 + ub8 + ub8 (flags + client sig + server sig)
                buf.skip_ub2()?; // Skip num DTYs
                buf.skip_ub1()?; // Skip DTY length
                let sig_flags = buf.read_ub8()?;
                let client_sig = buf.read_ub8()?;
                let server_sig = buf.read_ub8()?;

                self.session_state.signature_flags = Some(sig_flags);
                self.session_state.client_signature = Some(client_sig);
                self.session_state.server_signature = Some(server_sig);
            }
            unknown_op => {
                // Unknown op code - we cannot skip it because we don't know its format
                // Return an error to prevent buffer corruption
                return Err(Error::Protocol(format!(
                    "Unknown piggyback op code: {}. Cannot safely skip unknown operations.",
                    unknown_op
                )));
            }
        }

        Ok(())
    }

    /// Process an END_OF_RESPONSE message (common to all message types)
    pub fn process_end_of_response(&mut self) -> Result<()> {
        self.end_of_response = true;
        Ok(())
    }

    /// Process an ERROR message (common to all message types)
    ///
    /// ERROR messages contain detailed error information. This method reads
    /// the error data fields, extracts the error code for retry logic, and
    /// handles the compilation warning flag.
    ///
    /// Format per python-oracledb _process_error_info in base.pyx
    ///
    /// Reference: python-oracledb `_process_error_info`
    ///
    /// # Arguments
    /// * `buf` - The read buffer containing error data
    /// * `ttc_field_version` - TTC field version for compatibility
    /// * `supports_eor` - Whether END_OF_RESPONSE is supported (legacy mode)
    pub fn process_error_info(
        &mut self,
        buf: &mut ReadBuffer,
        ttc_field_version: u8,
        supports_eor: bool,
    ) -> Result<()> {
        use crate::error::WRN_COMPILATION_ERROR;

        // End of call status (used to update call_status)
        self.call_status = buf.read_ub4()?;
        // End to end seq#
        buf.skip_ub2()?;
        // Current row number
        buf.skip_ub4()?;
        // Error number (short form)
        buf.skip_ub2()?;
        // Array elem error
        buf.skip_ub2()?;
        // Array elem error (again)
        buf.skip_ub2()?;
        // Cursor ID (we need this for statement updates)
        self.error_cursor_id = buf.read_ub2()?;
        // Error position
        buf.skip_ub2()?; // skip_sb2 -> use skip_ub2 (same size)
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
        // Flags (second) - contains compilation warning indicator at bit 0x20
        let flags2 = buf.read_u8()?;
        if (flags2 & 0x20) != 0 {
            // Compilation error - set warning
            self.warning = Some(Warning {
                code: WRN_COMPILATION_ERROR,
                message: "PL/SQL compilation warning".to_string(),
            });
        }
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
        buf.skip_ub8()?;

        // Fields added in Oracle Database 20c (TTC field version >= 14)
        // Python: TNS_CCAP_FIELD_VERSION_20_1 = 14
        if ttc_field_version >= 14 {
            buf.skip_ub4()?; // sql_type
            buf.skip_ub4()?; // server_checksum
        }

        // Error message - only read if error_code != 0
        // When error_code is 0 (success), no error message bytes are in the buffer
        if error_code != 0 {
            let _ = buf.read_bytes_with_length()?;
        }

        // Store error code for retry logic and state updates
        self.error_code = error_code;
        self.error_occurred = error_code != 0;

        // For legacy mode (pre-supports_end_of_response), error messages mark end of response
        // Reference: python-oracledb Message._process_message() base.pyx
        // "an error message marks the end of a response if no explicit end of response is available"
        // This applies regardless of whether error_code is 0 or not
        if !supports_eor {
            self.end_of_response = true;
        }

        Ok(())
    }

    /// Process a WARNING message (common to all message types)
    ///
    /// WARNING messages contain non-fatal warnings that don't interrupt execution.
    /// Format:
    /// - error_num (UB2): Warning error code
    /// - num_bytes (UB2): Length of message text  
    /// - flags (UB2): Warning flags (skipped)
    /// - message (string): Warning message if num_bytes > 0
    ///
    /// Reference: python-oracledb `_process_warning_info`
    pub fn process_warning_info(&mut self, buf: &mut ReadBuffer) -> Result<()> {
        let error_num = buf.read_ub2()?;
        let num_bytes = buf.read_ub2()?;
        buf.skip_ub2()?; // Skip flags

        if error_num != 0 && num_bytes > 0 {
            // Read warning message - uses length-prefixed string
            if let Some(bytes) = buf.read_bytes_with_length()? {
                let message = String::from_utf8_lossy(&bytes).trim_end().to_string();
                self.warning = Some(Warning {
                    code: error_num,
                    message,
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    struct TestMessage {
        state: MessageState,
        messages_received: Vec<MessageType>,
    }

    impl TestMessage {
        fn new() -> Self {
            Self {
                state: MessageState::new(),
                messages_received: Vec::new(),
            }
        }
    }

    impl Message for TestMessage {
        fn send(&self, _buf: &mut WriteBuffer) -> Result<()> {
            Ok(())
        }

        fn process_message(
            &mut self,
            buf: &mut ReadBuffer,
            message_type: MessageType,
        ) -> Result<()> {
            self.messages_received.push(message_type);

            match message_type {
                MessageType::Status => {
                    self.state.process_status(buf, true)?;
                }
                MessageType::EndOfResponse => {
                    self.state.process_end_of_response()?;
                }
                _ => {}
            }

            Ok(())
        }

        fn is_end_of_response(&self) -> bool {
            self.state.end_of_response
        }

        fn set_end_of_response(&mut self, value: bool) {
            self.state.end_of_response = value;
        }

        fn is_flush_out_binds(&self) -> bool {
            self.state.flush_out_binds
        }

        fn set_flush_out_binds(&mut self, value: bool) {
            self.state.flush_out_binds = value;
        }

        fn has_error(&self) -> bool {
            self.state.error_occurred
        }

        fn call_status(&self) -> u32 {
            self.state.call_status
        }
    }

    #[test]
    fn test_message_processing_loop() {
        // Create a response with STATUS followed by END_OF_RESPONSE
        // STATUS message contains: call_status (UB4) + end_to_end_seq_num (UB2)
        // UB4/UB2 use variable-length encoding: length byte + value bytes
        let data = vec![
            MessageType::Status as u8, // Message type: Status (9)
            1,
            1, // call_status = 1 (UB4: length=1, value=1)
            1,
            1,                                // end_to_end_seq_num = 1 (UB2: length=1, value=1)
            MessageType::EndOfResponse as u8, // Message type: EndOfResponse (29)
        ];

        let mut buf = ReadBuffer::new(Bytes::from(data));
        let mut msg = TestMessage::new();

        msg.process(&mut buf).unwrap();

        assert_eq!(msg.messages_received.len(), 2);
        assert_eq!(msg.messages_received[0], MessageType::Status);
        assert_eq!(msg.messages_received[1], MessageType::EndOfResponse);
        assert!(msg.is_end_of_response());
        assert_eq!(msg.call_status(), 1);
    }

    #[test]
    fn test_message_state_reset() {
        let mut state = MessageState::new();
        state.end_of_response = true;
        state.flush_out_binds = true;
        state.error_occurred = true;
        state.call_status = 123;
        state.token_num = 456;

        state.reset();

        assert!(!state.end_of_response);
        assert!(!state.flush_out_binds);
        assert!(!state.error_occurred);
        assert_eq!(state.call_status, 0);
        assert_eq!(state.token_num, 456); // Token is preserved
    }
}

//! Fetch message for retrieving rows from a cursor
//!
//! This module implements the fetch message used to retrieve additional
//! rows from an already-executed query cursor.

use bytes::{BufMut, Bytes, BytesMut};

use crate::buffer::{ReadBuffer, WriteBuffer};
use crate::capabilities::Capabilities;
use crate::constants::{
    FetchOrientation, FunctionCode, MessageType, PACKET_HEADER_SIZE, PacketType,
};
use crate::error::Result;
use crate::messages::base::{Message, MessageState, SessionState};

/// Fetch message to retrieve rows from a cursor
#[derive(Debug)]
pub struct FetchMessage {
    /// Cursor ID to fetch from
    cursor_id: u16,
    /// Number of rows to fetch
    num_rows: u32,
    /// Fetch orientation for scrollable cursors
    orientation: Option<FetchOrientation>,
    /// Fetch offset/position for scrollable cursors
    offset: i64,
    /// Message state for protocol lifecycle
    state: MessageState,
    /// Capabilities (for Message trait)
    capabilities: Capabilities,
    /// Sequence number for TTC protocol
    sequence_number: u8,
}

impl FetchMessage {
    /// Create a new fetch message
    pub fn new(cursor_id: u16, num_rows: u32) -> Self {
        Self::with_capabilities(cursor_id, num_rows, Capabilities::default())
    }

    /// Create a new fetch message with capabilities
    pub fn with_capabilities(cursor_id: u16, num_rows: u32, capabilities: Capabilities) -> Self {
        Self {
            cursor_id,
            num_rows,
            orientation: None,
            offset: 0,
            state: MessageState::new(),
            capabilities,
            sequence_number: 0,
        }
    }

    /// Create a new scrollable fetch message
    pub fn new_scrollable(
        cursor_id: u16,
        num_rows: u32,
        orientation: FetchOrientation,
        offset: i64,
    ) -> Self {
        Self::new_scrollable_with_capabilities(
            cursor_id,
            num_rows,
            orientation,
            offset,
            Capabilities::default(),
        )
    }

    /// Create a new scrollable fetch message with capabilities
    pub fn new_scrollable_with_capabilities(
        cursor_id: u16,
        num_rows: u32,
        orientation: FetchOrientation,
        offset: i64,
        capabilities: Capabilities,
    ) -> Self {
        Self {
            cursor_id,
            num_rows,
            orientation: Some(orientation),
            offset,
            state: MessageState::new(),
            capabilities,
            sequence_number: 0,
        }
    }

    /// Set the sequence number for TTC protocol
    pub fn set_sequence_number(&mut self, seq: u8) {
        self.sequence_number = seq;
    }

    /// Set the token number for Oracle 23ai
    ///
    /// Token numbers are used for message tracking in Oracle 23ai:
    /// - For single (non-pipelined) messages, token_num = 0 is used
    /// - For pipelined messages, tokens start at 1 and increment for each message
    pub fn set_token_num(&mut self, token_num: u64) {
        self.state.token_num = token_num;
    }

    /// Get the current token number
    pub fn token_num(&self) -> u64 {
        self.state.token_num
    }

    /// Write the fetch message body to a buffer
    ///
    /// This shared helper is used by both `send()` (Message trait) and
    /// `build_request()` (direct packet building for deferred parsing).
    fn write_body(&self, buf: &mut WriteBuffer, caps: &Capabilities) -> Result<()> {
        // Write message header
        buf.write_u8(MessageType::Function as u8)?;
        buf.write_u8(FunctionCode::Fetch as u8)?;
        buf.write_u8(self.sequence_number)?; // Sequence number

        // Token number (required for TTC field version >= 18, i.e. Oracle 23ai)
        // For single messages: token_num = 0 (default)
        // For pipelined messages: token_num starts at 1 and increments
        if caps.ttc_field_version >= 18 {
            buf.write_ub8(self.state.token_num)?;
        }

        // Write fetch body
        buf.write_ub4(self.cursor_id as u32)?;
        buf.write_ub4(self.num_rows)?;

        // Write scrollable cursor fields if present
        if let Some(orientation) = self.orientation {
            buf.write_ub4(orientation as u32)?; // Fetch orientation
            // Offset must fit in i32 range for Oracle's protocol (signed 32-bit offset)
            // The wire format interprets the bits as signed, so cast via i32 to handle
            // negative offsets correctly (e.g., RELATIVE -5 should send 0xFFFFFFFB)
            let offset_i32 = if self.offset > i32::MAX as i64 {
                i32::MAX
            } else if self.offset < i32::MIN as i64 {
                i32::MIN
            } else {
                self.offset as i32
            };
            buf.write_ub4(offset_i32 as u32)?; // Fetch position (for absolute/relative)
        }

        Ok(())
    }

    /// Build the fetch request packet
    ///
    /// This method is intentionally kept separate from the Protocol layer because FetchMessage
    /// uses deferred parsing - fetch responses are incremental and require context-dependent
    /// parsing that doesn't fit the Protocol.process_single_message() pattern.
    pub fn build_request(&self, caps: &Capabilities) -> Result<Bytes> {
        let mut buf = WriteBuffer::new();
        self.write_body(&mut buf, caps)?;

        // Build packet with header
        let payload = buf.freeze();
        let packet_len = PACKET_HEADER_SIZE + payload.len();

        let mut packet = BytesMut::with_capacity(packet_len);

        // Packet header
        packet.put_u16(packet_len as u16); // Length
        packet.put_u16(0); // Checksum
        packet.put_u8(PacketType::Data as u8);
        packet.put_u8(0); // Flags
        packet.put_u16(0); // Header checksum

        // Data flags (2 bytes)
        packet.put_u16(0);

        // Payload
        packet.extend_from_slice(&payload);

        Ok(packet.freeze())
    }

    /// Get the cursor ID
    pub fn cursor_id(&self) -> u16 {
        self.cursor_id
    }

    /// Get the number of rows to fetch
    pub fn num_rows(&self) -> u32 {
        self.num_rows
    }
}

/// Implementation of Message trait for FetchMessage
impl Message for FetchMessage {
    fn send(&self, buf: &mut WriteBuffer) -> crate::error::Result<()> {
        self.write_body(buf, &self.capabilities)
    }

    /// Process a message type in the fetch response
    ///
    /// # Design Note: Separation of Concerns
    ///
    /// Message layer handles **protocol-level** state (STATUS, EndOfResponse, errors).
    /// Connection layer handles **data-level** parsing (RowData, BitVector) - see
    /// ExecuteMessage::process_message() for the full rationale.
    ///
    /// RowData/BitVector are pass-through here; Connection parses them with column context.
    fn process_message(
        &mut self,
        buf: &mut ReadBuffer,
        message_type: MessageType,
    ) -> crate::error::Result<()> {
        use crate::constants::MessageType;

        match message_type {
            MessageType::Status => {
                self.state
                    .process_status(buf, self.capabilities.supports_end_of_response)?;
            }
            MessageType::Parameter => {
                // Return parameters - deferred to Connection for detailed parsing
            }
            MessageType::DescribeInfo => {
                // Column metadata - should not appear in fetch (only in execute)
                // Deferred to Connection if present
            }
            MessageType::RowHeader => {
                // Row header - indicates beginning of row data section
                // Contains row count and bit vector information
                // Deferred to Connection which maintains fetch state
            }
            MessageType::RowData => {
                // Row data - actual fetched rows
                // Deferred to Connection - requires column metadata and type conversions
            }
            MessageType::BitVector => {
                // NULL indicators / duplicate column optimization
                // Bit vector indicates which columns have data vs. duplicated from previous row
                // Format: ub2 (num_columns_sent) + bytes[ceil(num_cols/8)] (bit vector)
                // Deferred to Connection which maintains row state for duplication
            }
            MessageType::IoVector => {
                // Bind directions (shouldn't appear in fetch, only execute)
                // Deferred to Connection if present
            }
            MessageType::FlushOutBinds => {
                // Trigger OUT bind flush (unusual in fetch, but handle it)
                self.state.flush_out_binds = true;
                self.state.end_of_response = true;
            }
            MessageType::LobData => {
                // LOB data returned with fetch
                // Format: chunked bytes (length + data, repeated until length=0)
                // Deferred to Connection which manages LOB locators
            }
            MessageType::ImplicitResultset => {
                // Implicit resultset from PL/SQL
                // Deferred to Connection which manages implicit cursors
            }
            MessageType::Error => {
                self.state.error_occurred = true;
                // Error details parsing done by Connection
            }
            MessageType::Warning => {
                // Warning message - non-fatal
                // Deferred to Connection for warning aggregation
            }
            MessageType::Renegotiate => {
                // TLS renegotiation request from server
                // Handled by transport layer
            }
            MessageType::Token => {
                // Token validation for Oracle 23ai
                self.state.process_token(buf, self.state.token_num)?;
            }
            MessageType::ServerSidePiggyback => {
                // Process server-side piggyback operations (session state, LTXID, etc.)
                self.state.process_server_side_piggyback(buf)?;
            }
            MessageType::EndOfResponse => {
                self.state.process_end_of_response()?;
            }
            _ => {
                // Unknown message type - continue processing
                // Forward compatibility: new message types from newer Oracle versions
            }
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

    fn take_session_state(&mut self) -> Option<SessionState> {
        let state = self.state.take_session_state();
        if state.has_updates() {
            Some(state)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fetch_message_creation() {
        let msg = FetchMessage::new(1, 100);
        assert_eq!(msg.cursor_id(), 1);
        assert_eq!(msg.num_rows(), 100);
    }

    #[test]
    fn test_fetch_message_builds_packet() {
        let msg = FetchMessage::new(1, 100);
        let caps = Capabilities::new();

        let packet = msg.build_request(&caps).unwrap();

        // Check packet header
        assert!(packet.len() > PACKET_HEADER_SIZE);
        assert_eq!(packet[4], PacketType::Data as u8);

        // Check data flags are present
        assert_eq!(packet[8], 0);
        assert_eq!(packet[9], 0);

        // Check function type (byte 10) is Function (3)
        assert_eq!(packet[10], MessageType::Function as u8);

        // Check function code (byte 11) is Fetch (5)
        assert_eq!(packet[11], FunctionCode::Fetch as u8);
    }
}

//! Protocol layer for TNS message processing
//!
//! This module provides the Protocol struct which manages the complete message
//! processing lifecycle, including:
//! - Sending requests
//! - Receiving responses (possibly multi-packet)
//! - Processing messages with proper state management
//! - Error handling with break/reset mechanisms
//!
//! The design follows python-oracledb's protocol architecture.

use bytes::Bytes;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::buffer::{ReadBuffer, WriteBuffer};
use crate::capabilities::Capabilities;
use crate::constants::{MarkerType, PacketType};
use crate::error::{Error, Result};
use crate::messages::{Message, SessionState};
use crate::packet::Packet;
use crate::transport::Transport;

/// Protocol state for managing TNS communication
///
/// The Protocol struct provides high-level message processing on top of the
/// low-level packet transport. It handles:
///
/// - Message lifecycle (preprocess, send, process, postprocess)
/// - Multi-packet response accumulation
/// - OutOfPackets exception handling
/// - Break/reset error recovery
/// - Request locking for concurrent safety
///
/// This follows the python-oracledb architecture for robustness.
pub struct Protocol {
    /// Transport layer for sending/receiving packets
    transport: Arc<Mutex<dyn Transport>>,

    /// Read buffer with packet management
    read_buf: ReadBuffer,

    /// Write buffer for outgoing messages
    write_buf: WriteBuffer,

    /// Protocol capabilities negotiated with server
    capabilities: Capabilities,

    /// Whether currently in connection handshake
    in_connect: bool,

    /// Whether a transaction is in progress
    txn_in_progress: bool,

    /// Whether write buffer was successfully flushed
    flush_succeeded: bool,

    /// Session state collected from last message processing
    last_session_state: Option<SessionState>,

    /// Whether to use large SDU format (4-byte length in headers)
    /// This is set after receiving ACCEPT with protocol version >= 315
    large_sdu: bool,
}

impl Protocol {
    /// Create a new Protocol instance
    pub fn new(transport: Arc<Mutex<dyn Transport>>, capabilities: Capabilities) -> Self {
        Self {
            transport,
            read_buf: ReadBuffer::new(Bytes::new()),
            write_buf: WriteBuffer::new(),
            capabilities,
            in_connect: true,
            txn_in_progress: false,
            flush_succeeded: false,
            last_session_state: None,
            large_sdu: false,
        }
    }

    /// Get a reference to the capabilities
    pub fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// Set capabilities
    pub fn set_capabilities(&mut self, capabilities: Capabilities) {
        self.capabilities = capabilities;
    }

    /// Set large SDU mode
    pub fn set_large_sdu(&mut self, large_sdu: bool) {
        self.large_sdu = large_sdu;
        self.write_buf.set_large_sdu(large_sdu);
    }

    /// Mark that connection handshake is complete
    pub fn set_connected(&mut self) {
        self.in_connect = false;
    }

    /// Check if transaction is in progress
    pub fn is_txn_in_progress(&self) -> bool {
        self.txn_in_progress
    }

    /// Take the session state collected from the last message processing
    ///
    /// Returns Some(SessionState) if session state updates were collected,
    /// None otherwise. This should be called after process_single_message()
    /// to apply session updates to the Connection.
    pub fn take_last_session_state(&mut self) -> Option<SessionState> {
        self.last_session_state.take()
    }

    /// Process a single message (full request-response round-trip)
    ///
    /// This is the main entry point for executing protocol operations.
    /// It handles the complete lifecycle:
    ///
    /// 1. Preprocess the message
    /// 2. Process the message (send + receive + parse)
    /// 3. Handle retry if needed (for statement cache issues)
    /// 4. Resend if needed (for DRCP scenarios)
    /// 5. Postprocess the message
    /// 6. Extract session state updates
    ///
    /// Errors are properly handled with break/reset as needed.
    pub async fn process_single_message(&mut self, message: &mut dyn Message) -> Result<()> {
        // Lifecycle: preprocess
        message.preprocess()?;

        // Process the message (may resend or retry)
        self.process_message(message).await?;

        // Handle retry (for statement cache issues)
        // Retry differs from resend - it's used to recover from specific errors
        // by clearing the statement cache and retrying
        if message.should_retry() {
            message.set_retry(false); // Clear retry flag to prevent infinite loop
            self.process_message(message).await?;
        }

        // Handle resend (for DRCP scenarios)
        if message.should_resend() {
            self.process_message(message).await?;
        }

        // Lifecycle: postprocess
        message.postprocess()?;

        // Extract session state updates from the message
        // Connection layer can retrieve this via take_last_session_state()
        self.last_session_state = message.take_session_state();

        Ok(())
    }

    /// Internal message processing
    ///
    /// This method handles:
    /// - Resetting packet buffer
    /// - Sending the request
    /// - Receiving response packet(s)
    /// - Processing response with OutOfPackets handling
    /// - Break/reset on errors
    async fn process_message(&mut self, message: &mut dyn Message) -> Result<()> {
        // Reset buffer state for new message
        self.read_buf.reset_packets();
        self.flush_succeeded = false;

        // Send the request - check if message uses DATA packet wrapping
        if message.uses_data_packet() {
            // Standard DATA packet framing for most messages
            self.write_buf.start_packet(PacketType::Data)?;
            self.write_buf.write_u16_be(0)?; // Data flags
            message.send(&mut self.write_buf)?;
            self.write_buf.end_packet()?;
        } else {
            // Raw packet - message builds its own complete packet(s)
            // (used by CONNECT, Protocol, DataTypes messages)
            message.send(&mut self.write_buf)?;
        }
        self.flush_write_buffer().await?;

        // Receive response packets (may encounter MARKER)
        if let Err(Error::MarkerDetected) = self.receive_packet(message, true).await {
            // MARKER detected - server aborted the operation
            // Perform reset which reads until we get the actual response packet
            self.reset().await?;
        }

        // Process response with proper error handling
        loop {
            match message.process(&mut self.read_buf) {
                Ok(_) => {
                    // Successfully processed
                    break;
                }
                Err(Error::OutOfPackets) => {
                    // Need more packets - receive and retry
                    if let Err(Error::MarkerDetected) = self.receive_packet(message, false).await {
                        // MARKER mid-stream - reset and continue processing
                        self.reset().await?;
                    }
                    message.on_out_of_packets()?;
                    self.read_buf.restore_point()?;
                }
                Err(e) => {
                    // Error - send break/reset if needed
                    if !self.in_connect && self.write_buf_packet_sent() {
                        self.send_break().await?;
                        self.reset().await?;
                    }
                    return Err(e);
                }
            }
        }

        // Handle flush_out_binds: send FlushOutBinds message and process additional response
        // This is required for PL/SQL OUT parameters when Oracle signals it needs to flush
        if message.is_flush_out_binds() {
            self.send_flush_out_binds().await?;

            // Reset state for additional response cycle
            message.set_flush_out_binds(false);
            message.set_end_of_response(false);

            // Receive and process the additional response
            self.read_buf.reset_packets();
            self.receive_packet(message, true).await?;

            // Process the flush response
            loop {
                match message.process(&mut self.read_buf) {
                    Ok(_) => break,
                    Err(Error::OutOfPackets) => {
                        self.receive_packet(message, false).await?;
                        message.on_out_of_packets()?;
                        self.read_buf.restore_point()?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        // Update transaction state from call status
        self.process_call_status(message.call_status());

        Ok(())
    }

    /// Send a FlushOutBinds message to the server
    ///
    /// This is sent when the server indicates that OUT bind data is available
    /// (via the FlushOutBinds message type in the response). The client must
    /// send this message to trigger the server to return the OUT parameter values.
    async fn send_flush_out_binds(&mut self) -> Result<()> {
        self.write_buf.start_packet(PacketType::Data)?;
        self.write_buf.write_u16_be(0)?; // Data flags
        self.write_buf
            .write_u8(crate::constants::MessageType::FlushOutBinds as u8)?;
        self.write_buf.end_packet()?;

        self.flush_write_buffer().await?;

        Ok(())
    }

    /// Receive packet(s) from the server
    ///
    /// This method accumulates packets until the response is complete.
    /// Completeness is determined by:
    /// - END_OF_RESPONSE data flag (if capabilities support it)
    /// - Legacy EOF data flag
    ///
    /// Special packet types are handled:
    /// - MARKER: Raises MarkerDetected error
    /// - REFUSE: Parses refusal message
    async fn receive_packet(&mut self, _message: &dyn Message, check_boundary: bool) -> Result<()> {
        let mut transport = self.transport.lock().await;

        loop {
            // Read a packet from transport
            let packet = transport.receive_packet().await?;

            // Handle special packet types
            match packet.packet_type() {
                PacketType::Marker => {
                    // Marker received - need break/reset
                    // Return MarkerDetected to let process_message handle it
                    drop(transport);
                    return Err(Error::MarkerDetected);
                }
                PacketType::Refuse => {
                    // Connection refused - drop lock before handling
                    drop(transport);
                    return self.handle_refuse_packet(&packet);
                }
                PacketType::Control => {
                    // Control packet (inband notifications)
                    // Process inline to avoid borrow issues, then continue
                    Self::handle_control_packet(&packet)?;
                    continue; // Don't add to buffer, get next packet
                }
                _ => {}
            }

            // Add packet to buffer
            self.read_buf.add_packet(packet.clone());

            // Check if response is complete
            if check_boundary {
                if self.capabilities.supports_end_of_response {
                    // Modern mode: check for END_OF_RESPONSE flag
                    if packet.has_end_of_response() {
                        break;
                    }
                } else {
                    // Legacy mode: In Python, when supports_end_of_response is false,
                    // _check_request_boundary becomes false, so the loop always breaks
                    // after receiving any packet. We match that behavior here.
                    // The message.process() loop will request more packets if needed
                    // via OutOfPackets error.
                    break;
                }
            } else {
                // Not checking boundary - just get one packet
                break;
            }
        }

        drop(transport);

        // Start processing from first packet only if this is the initial receive
        // When check_boundary=false, we're loading additional packets mid-processing
        // and should not reset the packet index
        if check_boundary {
            self.read_buf.start_packet()?;
        }

        Ok(())
    }

    /// Handle a CONTROL packet (inband notifications)
    ///
    /// Control packets carry out-of-band notifications from the server:
    /// - Inband notifications (type 8): Transaction timeouts, session kill, etc.
    /// - Reset OOB (type 9): Reset out-of-band state
    ///
    /// These notifications are informational and don't interrupt the message flow.
    /// Future enhancement: Store pending notifications for connection to examine.
    ///
    /// Reference: python-oracledb protocol.pyx `_process_control_packet`
    fn handle_control_packet(packet: &Packet) -> Result<()> {
        use crate::constants::control_type;

        let mut buf = ReadBuffer::new(packet.payload.clone());

        // Control type is first 2 bytes
        let control_type_value = buf.read_u16_be()?;

        match control_type_value {
            control_type::INBAND_NOTIFICATION => {
                // Inband notification
                // Format: ub4 (notification_type) + ub4 (error_number) + ub4 (flags)
                // We read but currently don't store - they are informational
                let _notification_type = buf.read_ub4()?;
                let _error_number = buf.read_ub4()?;
                let _flags = buf.read_ub4()?;

                // Future: Return notification data for connection to check
            }
            control_type::RESET_OOB => {
                // Reset out-of-band - acknowledgment, no action needed
            }
            _ => {
                // Unknown control type - ignore for forward compatibility
            }
        }

        Ok(())
    }

    /// Send a break marker to the server
    async fn send_break(&mut self) -> Result<()> {
        self.write_buf.start_packet(PacketType::Marker)?;
        self.write_buf.write_u8(1)?; // Data length
        self.write_buf.write_u8(0)?; // Reserved
        self.write_buf.write_u8(MarkerType::Break as u8)?; // Marker type
        self.write_buf.end_packet()?;

        self.flush_write_buffer().await?;

        Ok(())
    }

    /// Reset the connection state after an error
    ///
    /// This sends a RESET marker and waits for the server to acknowledge
    /// with a RESET marker response. Then reads until a non-MARKER packet
    /// is received and places it in the read buffer for processing.
    ///
    /// This matches python-oracledb's `_reset` behavior which:
    /// 1. Sends RESET marker
    /// 2. Waits for RESET marker acknowledgment
    /// 3. Skips any additional MARKER packets
    /// 4. Reads the next data packet into the buffer
    ///
    /// A timeout is applied to prevent hanging indefinitely if the server
    /// doesn't respond.
    async fn reset(&mut self) -> Result<()> {
        use crate::constants::timeout::RESET_ACK_TIMEOUT;
        use tokio::time::timeout;

        // Send reset marker
        self.write_buf.start_packet(PacketType::Marker)?;
        self.write_buf.write_u8(1)?; // Data length
        self.write_buf.write_u8(0)?; // Reserved
        self.write_buf.write_u8(MarkerType::Reset as u8)?; // Marker type
        self.write_buf.end_packet()?;

        self.flush_write_buffer().await?;

        // Read and discard packets until reset marker received (with timeout)
        // Then continue reading until we get a non-MARKER packet
        let reset_result = timeout(RESET_ACK_TIMEOUT, async {
            let mut transport = self.transport.lock().await;

            // Phase 1: Wait for RESET marker acknowledgment
            loop {
                let packet = transport.receive_packet().await?;

                if packet.packet_type() == PacketType::Marker {
                    let mut buf = ReadBuffer::new(packet.payload.clone());
                    buf.skip(2)?; // Skip length and reserved
                    let marker_type = buf.read_u8()?;

                    if marker_type == MarkerType::Reset as u8 {
                        // Reset acknowledged
                        break;
                    }
                }
            }

            // Phase 2: Skip any additional MARKER packets and read next data packet
            // This matches Python's behavior in _reset() which does:
            //   while packet_type == TNS_PACKET_TYPE_MARKER:
            //       wait_for_packets_sync()
            loop {
                let packet = transport.receive_packet().await?;

                if packet.packet_type() != PacketType::Marker {
                    // Found non-MARKER packet - return it
                    return Ok::<Packet, Error>(packet);
                }
                // Skip MARKER packets and continue reading
            }
        })
        .await;

        // Clear read buffer and add the response packet
        self.read_buf.reset_packets();

        match reset_result {
            Ok(inner_result) => {
                let response_packet = inner_result?;
                self.read_buf.add_packet(response_packet);
                self.read_buf.start_packet()?;
            }
            Err(_timeout) => {
                // Timeout waiting for reset acknowledgment
                return Err(Error::ConnectionTimeout(RESET_ACK_TIMEOUT));
            }
        }

        Ok(())
    }

    /// Handle a REFUSE packet
    fn handle_refuse_packet(&mut self, packet: &Packet) -> Result<()> {
        // Use proper packet management system
        self.read_buf.reset_packets();
        self.read_buf.add_packet(packet.clone());
        self.read_buf.start_packet()?;

        // Skip first 2 bytes
        self.read_buf.skip(2)?;

        // Read refuse message length
        let message_len = self.read_buf.read_u16_be()? as usize;

        let message = if message_len == 0 {
            None
        } else {
            let bytes = self.read_buf.read_bytes_vec(message_len)?;
            Some(String::from_utf8_lossy(&bytes).to_string())
        };

        Err(Error::ConnectionRefused {
            error_code: None,
            message,
        })
    }

    /// Flush the write buffer to the transport
    async fn flush_write_buffer(&mut self) -> Result<()> {
        let data = self.write_buf.take_data();

        if !data.is_empty() {
            let mut transport = self.transport.lock().await;
            transport.send(&data).await?;
            self.flush_succeeded = true;
        } else {
            self.flush_succeeded = false;
        }

        Ok(())
    }

    /// Check if write buffer has sent a packet
    fn write_buf_packet_sent(&self) -> bool {
        self.flush_succeeded
    }

    /// Process call status flags
    ///
    /// Updates transaction state based on flags from the server
    fn process_call_status(&mut self, call_status: u32) {
        const TXN_IN_PROGRESS: u32 = 0x0001;
        const SESS_RELEASE: u32 = 0x0008;

        self.txn_in_progress = (call_status & TXN_IN_PROGRESS) != 0;

        // If session is being released, let connection know
        if (call_status & SESS_RELEASE) != 0 {
            // TODO: Signal to connection to clear statement cache
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mock transport for testing Protocol layer
    // Currently unused - placeholder for future tests when Message implementations are migrated
    #[allow(dead_code)]
    struct MockTransport {
        packets_to_send: Vec<Packet>,
        packets_received: Vec<Vec<u8>>,
        current_packet: usize,
        sdu: u32,
        large_sdu: bool,
    }

    #[allow(dead_code)]
    impl MockTransport {
        fn new(packets: Vec<Packet>) -> Self {
            Self {
                packets_to_send: packets,
                packets_received: Vec::new(),
                current_packet: 0,
                sdu: 8192,
                large_sdu: false,
            }
        }
    }

    #[async_trait::async_trait]
    impl Transport for MockTransport {
        async fn send(&mut self, data: &[u8]) -> Result<()> {
            self.packets_received.push(data.to_vec());
            Ok(())
        }

        async fn send_packet(&mut self, packet: Bytes) -> Result<()> {
            self.packets_received.push(packet.to_vec());
            Ok(())
        }

        async fn receive_packet(&mut self) -> Result<Packet> {
            if self.current_packet >= self.packets_to_send.len() {
                return Err(Error::ConnectionClosed);
            }

            let packet = self.packets_to_send[self.current_packet].clone();
            self.current_packet += 1;
            Ok(packet)
        }

        fn is_connected(&self) -> bool {
            true
        }

        async fn close(&mut self) -> Result<()> {
            Ok(())
        }

        fn sdu(&self) -> u32 {
            self.sdu
        }

        fn set_sdu(&mut self, sdu: u32) {
            self.sdu = sdu;
        }

        fn uses_large_sdu(&self) -> bool {
            self.large_sdu
        }

        fn set_large_sdu(&mut self, large_sdu: bool) {
            self.large_sdu = large_sdu;
        }
    }
}

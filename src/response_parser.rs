//! Response parsing for Oracle database messages
//!
//! This module consolidates the parsing logic for various Oracle response types.
//! It follows python-oracledb's pattern where parsing is separated from connection management.

use crate::buffer::ReadBuffer;
use crate::capabilities::Capabilities;
use crate::constants::{MessageType, OracleType, ccap_value};
use crate::error::{Error, Result};
use crate::implicit::{ImplicitResult, ImplicitResults};
use crate::row::{Row, Value};
use crate::statement::{BindParam, ColumnInfo};
use crate::types::LobLocator;

/// Query result from a SELECT statement
#[derive(Debug)]
pub struct QueryResult {
    /// Column information
    pub columns: Vec<ColumnInfo>,
    /// Rows returned
    pub rows: Vec<Row>,
    /// Number of rows affected (for DML)
    pub rows_affected: u64,
    /// Whether there are more rows to fetch
    pub has_more_rows: bool,
    /// Cursor ID for subsequent fetches (needed for fetch_more)
    pub cursor_id: u16,
}

impl QueryResult {
    /// Create an empty query result
    pub fn empty() -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_affected: 0,
            has_more_rows: false,
            cursor_id: 0,
        }
    }

    /// Get the number of columns
    pub fn column_count(&self) -> usize {
        self.columns.len()
    }

    /// Get the number of rows
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Check if the result is empty
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Get a column by name
    pub fn column_by_name(&self, name: &str) -> Option<&ColumnInfo> {
        self.columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
    }

    /// Get column index by name
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }

    /// Iterate over rows
    pub fn iter(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter()
    }

    /// Get a single row (first row)
    pub fn first(&self) -> Option<&Row> {
        self.rows.first()
    }
}

impl IntoIterator for QueryResult {
    type Item = Row;
    type IntoIter = std::vec::IntoIter<Row>;

    fn into_iter(self) -> Self::IntoIter {
        self.rows.into_iter()
    }
}

/// Result from executing a PL/SQL block with OUT parameters
#[derive(Debug)]
pub struct PlsqlResult {
    /// OUT parameter values indexed by position (0-based)
    pub out_values: Vec<Value>,
    /// Number of rows affected (if applicable)
    pub rows_affected: u64,
    /// Cursor ID (if the result contains a REF CURSOR)
    pub cursor_id: Option<u16>,
    /// Implicit result sets returned via DBMS_SQL.RETURN_RESULT
    pub implicit_results: ImplicitResults,
}

impl PlsqlResult {
    /// Create an empty PL/SQL result
    pub fn empty() -> Self {
        Self {
            out_values: Vec::new(),
            rows_affected: 0,
            cursor_id: None,
            implicit_results: ImplicitResults::new(),
        }
    }

    /// Get an OUT value by position (0-based)
    pub fn get(&self, index: usize) -> Option<&Value> {
        self.out_values.get(index)
    }

    /// Get a string OUT value by position
    pub fn get_string(&self, index: usize) -> Option<&str> {
        self.out_values.get(index).and_then(|v| v.as_str())
    }

    /// Get an integer OUT value by position
    pub fn get_integer(&self, index: usize) -> Option<i64> {
        self.out_values.get(index).and_then(|v| v.as_i64())
    }

    /// Get a float OUT value by position
    pub fn get_float(&self, index: usize) -> Option<f64> {
        self.out_values.get(index).and_then(|v| v.as_f64())
    }

    /// Get a cursor ID from OUT value by position (for REF CURSOR)
    pub fn get_cursor_id(&self, index: usize) -> Option<u16> {
        self.out_values.get(index).and_then(|v| v.as_cursor_id())
    }
}

/// Response parser for Oracle messages
///
/// This struct contains all the parsing logic for Oracle protocol responses.
/// It's used by Connection to parse responses without bloating the connection module.
pub struct ResponseParser;

impl ResponseParser {
    /// Parse query response to extract columns and rows
    ///
    /// Oracle sends multiple messages in a single response:
    /// - DescribeInfo (16): column metadata
    /// - RowHeader (6): row header info
    /// - RowData (7): actual column values
    /// - Error (4): completion status (may contain error or success)
    ///
    /// For Oracle 19c, returns OutOfPackets if the response is incomplete.
    pub fn parse_query_response(
        payload: &[u8],
        caps: &Capabilities,
        known_columns: &[ColumnInfo],
    ) -> Result<QueryResult> {
        if payload.len() < 3 {
            return Err(Error::BufferUnderflow {
                needed: 3,
                available: payload.len(),
            });
        }

        let mut buf = ReadBuffer::from_slice(payload);

        // Skip data flags
        buf.skip(2)?;

        let mut columns: Vec<ColumnInfo> = known_columns.to_vec();
        let mut rows: Vec<Row> = Vec::new();
        let mut cursor_id: u16 = 0;
        let mut row_count: u64 = 0;
        let mut end_of_response = false;
        let mut bit_vector: Option<Vec<u8>> = None;
        let mut previous_row_values: Option<Vec<Value>> = None;

        while !end_of_response && buf.remaining() > 0 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                // DescribeInfo (16)
                x if x == MessageType::DescribeInfo as u8 => {
                    buf.skip_raw_bytes_chunked()?;
                    columns = Self::parse_describe_info(&mut buf, caps.ttc_field_version)?;
                }

                // RowHeader (6)
                x if x == MessageType::RowHeader as u8 => {
                    Self::parse_row_header(&mut buf)?;
                }

                // RowData (7)
                x if x == MessageType::RowData as u8 => {
                    let row = Self::parse_row_data_with_bitvector(
                        &mut buf,
                        &columns,
                        caps,
                        bit_vector.as_deref(),
                        previous_row_values.as_ref(),
                    )?;
                    previous_row_values = Some(row.values().to_vec());
                    bit_vector = None;
                    rows.push(row);
                }

                // Error (4)
                x if x == MessageType::Error as u8 => {
                    let (error_code, error_msg, cid, rc) =
                        Self::parse_error_info_with_rowcount(&mut buf, caps.ttc_field_version)?;
                    cursor_id = cid;
                    row_count = rc;
                    if error_code != 0 && error_code != 1403 {
                        return Err(Error::OracleError {
                            code: error_code,
                            message: error_msg.unwrap_or_default(),
                        });
                    }
                    end_of_response = true;
                }

                // Parameter (8)
                x if x == MessageType::Parameter as u8 => {
                    Self::parse_return_parameters(&mut buf)?;
                }

                // Status (9) - terminal for Oracle 19c
                x if x == MessageType::Status as u8 => {
                    let _call_status = buf.read_ub4()?;
                    let _end_to_end_seq = buf.read_ub2()?;
                    if !caps.supports_end_of_response {
                        end_of_response = true;
                    }
                }

                // BitVector (21)
                21 => {
                    let _num_columns_sent = buf.read_ub2()?;
                    let num_bytes = columns.len().div_ceil(8);
                    if num_bytes > 0 {
                        let bv = buf.read_bytes_vec(num_bytes)?;
                        bit_vector = Some(bv);
                    }
                }

                _ => {
                    // Unknown message type
                }
            }
        }

        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        Ok(QueryResult {
            columns,
            rows,
            rows_affected: row_count,
            has_more_rows: false,
            cursor_id,
        })
    }

    /// Parse DML response to extract rows affected
    pub fn parse_dml_response(payload: &[u8], ttc_field_version: u8) -> Result<QueryResult> {
        if payload.len() < 3 {
            return Err(Error::Protocol("DML response too short".to_string()));
        }

        let mut buf = ReadBuffer::from_slice(payload);
        buf.skip(2)?;

        let mut rows_affected: u64 = 0;
        let mut cursor_id: u16 = 0;
        let mut end_of_response = false;

        while !end_of_response && buf.remaining() > 0 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                x if x == MessageType::Error as u8 => {
                    let (error_code, error_msg, cid, row_count) =
                        Self::parse_error_info_with_rowcount(&mut buf, ttc_field_version)?;
                    cursor_id = cid;
                    rows_affected = row_count;
                    if error_code != 0 && error_code != 1403 {
                        return Err(Error::OracleError {
                            code: error_code,
                            message: error_msg.unwrap_or_default(),
                        });
                    }
                    end_of_response = true;
                }

                x if x == MessageType::Parameter as u8 => {
                    Self::parse_return_parameters(&mut buf)?;
                }

                x if x == MessageType::Status as u8 => {
                    let _call_status = buf.read_ub4()?;
                    let _end_to_end_seq = buf.read_ub2()?;
                    end_of_response = true;
                }

                21 => {
                    let _num_columns_sent = buf.read_ub2()?;
                    if buf.remaining() > 0 {
                        let _byte = buf.read_u8()?;
                    }
                }

                29 => {
                    end_of_response = true;
                }

                _ => {}
            }
        }

        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        Ok(QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_affected,
            has_more_rows: false,
            cursor_id,
        })
    }

    /// Parse a PL/SQL response containing OUT parameter values
    pub fn parse_plsql_response(
        payload: &[u8],
        caps: &Capabilities,
        params: &[BindParam],
    ) -> Result<PlsqlResult> {
        if payload.len() < 3 {
            return Err(Error::Protocol("PL/SQL response too short".to_string()));
        }

        let mut buf = ReadBuffer::from_slice(payload);
        buf.skip(2)?;

        let mut out_values: Vec<Value> = Vec::new();
        let mut _out_indices: Vec<usize> = Vec::new();
        let mut row_count: u64 = 0;
        let mut cursor_id: Option<u16> = None;
        let mut end_of_response = false;
        let mut implicit_results = ImplicitResults::new();
        let mut out_columns: Vec<ColumnInfo> = Vec::new();

        while !end_of_response && buf.remaining() > 0 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                // IoVector (11)
                x if x == MessageType::IoVector as u8 => {
                    let (indices, cols) = Self::parse_io_vector(&mut buf, params)?;
                    _out_indices = indices;
                    out_columns = cols;
                }

                // RowHeader (6)
                x if x == MessageType::RowHeader as u8 => {
                    Self::parse_row_header(&mut buf)?;
                }

                // RowData (7)
                x if x == MessageType::RowData as u8 => {
                    if !out_columns.is_empty() {
                        let row = Self::parse_row_data_single(&mut buf, &out_columns, caps)?;
                        for (idx, value) in row.into_values().into_iter().enumerate() {
                            if let Value::Cursor(cursor) = &value
                                && cursor_id.is_none()
                                && cursor.cursor_id() != 0
                            {
                                cursor_id = Some(cursor.cursor_id());
                            }
                            if idx < out_values.len() {
                                out_values[idx] = value;
                            } else {
                                out_values.push(value);
                            }
                        }
                    } else {
                        break;
                    }
                }

                // DescribeInfo (16)
                x if x == MessageType::DescribeInfo as u8 => {
                    buf.skip_raw_bytes_chunked()?;
                    let _cursor_columns =
                        Self::parse_describe_info(&mut buf, caps.ttc_field_version)?;
                }

                // FlushOutBinds (19)
                x if x == MessageType::FlushOutBinds as u8 => {}

                // Error (4)
                x if x == MessageType::Error as u8 => {
                    let (error_code, error_msg, _cid, rc) =
                        Self::parse_error_info_with_rowcount(&mut buf, caps.ttc_field_version)?;
                    row_count = rc;
                    if error_code != 0 {
                        return Err(Error::OracleError {
                            code: error_code,
                            message: error_msg.unwrap_or_default(),
                        });
                    }
                    end_of_response = true;
                }

                // Parameter (8)
                x if x == MessageType::Parameter as u8 => {
                    Self::parse_return_parameters(&mut buf)?;
                }

                // Status (9)
                x if x == MessageType::Status as u8 => {
                    let _call_status = buf.read_ub4()?;
                    let _end_to_end_seq = buf.read_ub2()?;
                    end_of_response = true;
                }

                // EndOfResponse (29)
                x if x == MessageType::EndOfResponse as u8 => {
                    end_of_response = true;
                }

                // ImplicitResultset (27)
                x if x == MessageType::ImplicitResultset as u8 => {
                    implicit_results = Self::parse_implicit_results(&mut buf, caps)?;
                }

                _ => {}
            }
        }

        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        Ok(PlsqlResult {
            out_values,
            rows_affected: row_count,
            cursor_id,
            implicit_results,
        })
    }

    /// Parse fetch response to extract additional rows
    pub fn parse_fetch_response(
        payload: &[u8],
        columns: &[ColumnInfo],
        caps: &Capabilities,
    ) -> Result<QueryResult> {
        if payload.len() < 3 {
            return Err(Error::Protocol("Fetch response too short".to_string()));
        }

        let mut buf = ReadBuffer::from_slice(payload);
        let mut rows = Vec::new();
        let mut has_more_rows = false;
        let mut end_of_response = false;
        let mut bit_vector: Option<Vec<u8>> = None;
        let mut previous_row_values: Option<Vec<Value>> = None;

        buf.skip(2)?;

        while !end_of_response && buf.remaining() >= 1 {
            let msg_type = buf.read_u8()?;

            match msg_type {
                x if x == MessageType::RowHeader as u8 => {
                    buf.skip(1)?;
                    buf.skip_ub2()?;
                    buf.skip_ub4()?;
                    buf.skip_ub4()?;
                    buf.skip_ub2()?;
                    let num_bytes = buf.read_ub4()?;
                    if num_bytes > 0 {
                        buf.skip(1)?;
                        let bv = buf.read_bytes_vec(num_bytes as usize)?;
                        bit_vector = Some(bv);
                    }
                    let rxhrid_bytes = buf.read_ub4()?;
                    if rxhrid_bytes > 0 {
                        buf.skip_raw_bytes_chunked()?;
                    }
                }
                x if x == MessageType::RowData as u8 => {
                    let row = Self::parse_row_data_with_bitvector(
                        &mut buf,
                        columns,
                        caps,
                        bit_vector.as_deref(),
                        previous_row_values.as_ref(),
                    )?;
                    previous_row_values = Some(row.values().to_vec());
                    bit_vector = None;
                    rows.push(row);
                }
                x if x == MessageType::BitVector as u8 => {
                    let _num_columns_sent = buf.read_ub2()?;
                    let num_bytes = columns.len().div_ceil(8);
                    if num_bytes > 0 {
                        let bv = buf.read_bytes_vec(num_bytes)?;
                        bit_vector = Some(bv);
                    }
                }
                x if x == MessageType::Error as u8 => {
                    let (error_code, error_msg, more_rows) =
                        Self::parse_error_message_info(&mut buf)?;
                    has_more_rows = more_rows;
                    if error_code != 0 && error_code != 1403 {
                        return Err(Error::OracleError {
                            code: error_code,
                            message: error_msg,
                        });
                    }
                    end_of_response = true;
                }
                x if x == MessageType::Status as u8 => {
                    end_of_response = true;
                }
                x if x == MessageType::EndOfResponse as u8 => {
                    end_of_response = true;
                }
                _ => {}
            }
        }

        if !end_of_response {
            return Err(Error::OutOfPackets);
        }

        Ok(QueryResult {
            columns: columns.to_vec(),
            rows,
            rows_affected: 0,
            has_more_rows,
            cursor_id: 0,
        })
    }

    /// Parse error response packet (received after marker reset)
    pub fn parse_error_response(payload: &[u8]) -> Result<QueryResult> {
        if payload.len() < 3 {
            return Err(Error::Protocol("Error response too short".to_string()));
        }

        let mut buf = ReadBuffer::from_slice(payload);
        buf.skip(2)?;

        let msg_type = buf.read_u8()?;

        if msg_type == MessageType::Error as u8 {
            let (error_num, error_msg) = Self::parse_full_error_info(&mut buf)?;
            return Err(Error::OracleError {
                code: error_num,
                message: error_msg.unwrap_or_else(|| format!("ORA-{:05}", error_num)),
            });
        }

        Err(Error::Protocol(format!(
            "Expected error message type 4, got {}",
            msg_type
        )))
    }

    /// Parse describe info from response to extract column metadata
    pub fn parse_describe_info(
        buf: &mut ReadBuffer,
        ttc_field_version: u8,
    ) -> Result<Vec<ColumnInfo>> {
        buf.skip_ub4()?;

        let num_columns = buf.read_ub4()? as usize;
        if num_columns == 0 {
            return Ok(Vec::new());
        }

        buf.skip_ub1()?;

        let mut columns = Vec::with_capacity(num_columns);

        for _col_idx in 0..num_columns {
            let ora_type_num = buf.read_u8()?;
            buf.skip_ub1()?;
            let precision = buf.read_u8()?;
            let scale = buf.read_u8()?;
            let buffer_size = buf.read_ub4()?;

            buf.skip_ub4()?;
            buf.skip_ub8()?;
            let _oid = buf.read_bytes_with_length()?;
            buf.skip_ub2()?;
            buf.skip_ub2()?;
            let _csfrm = buf.read_u8()?;
            let max_size = buf.read_ub4()?;

            if ttc_field_version >= ccap_value::FIELD_VERSION_12_2 {
                buf.skip_ub4()?;
            }

            let _nulls_allowed = buf.read_u8()?;
            buf.skip_ub1()?;
            let name = buf.read_string_with_ub4_length()?.unwrap_or_default();
            let _schema = buf.read_string_with_ub4_length()?;
            let _type_name = buf.read_string_with_ub4_length()?;
            buf.skip_ub2()?;
            buf.skip_ub4()?;

            if ttc_field_version >= ccap_value::FIELD_VERSION_23_1 {
                let _domain_schema = buf.read_string_with_ub4_length()?;
                let _domain_name = buf.read_string_with_ub4_length()?;
            }

            if ttc_field_version >= 20 {
                let num_annotations = buf.read_ub4()?;
                if num_annotations > 0 {
                    buf.skip_ub1()?;
                    let actual_num = buf.read_ub4()?;
                    buf.skip_ub1()?;
                    for _ in 0..actual_num {
                        let _key = buf.read_string_with_ub4_length()?;
                        let _value = buf.read_string_with_ub4_length()?;
                        buf.skip_ub4()?;
                    }
                    buf.skip_ub4()?;
                }
            }

            if ttc_field_version >= ccap_value::FIELD_VERSION_23_4 {
                buf.skip_ub4()?;
                buf.skip_ub1()?;
                buf.skip_ub1()?;
            }

            let oracle_type = OracleType::try_from(ora_type_num).unwrap_or(OracleType::Varchar);

            let mut col = ColumnInfo::new(&name, oracle_type);
            col.data_size = if max_size > 0 { max_size } else { buffer_size };
            col.precision = precision as i16;
            col.scale = scale as i16;
            columns.push(col);
        }

        // After columns: skip remaining describe info fields
        let current_date_indicator = buf.read_ub4()?;
        if current_date_indicator > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        buf.skip_ub4()?;
        buf.skip_ub4()?;
        buf.skip_ub4()?;
        buf.skip_ub4()?;

        let dcbqcky_indicator = buf.read_ub4()?;
        if dcbqcky_indicator > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        Ok(columns)
    }

    /// Parse row header
    fn parse_row_header(buf: &mut ReadBuffer) -> Result<()> {
        buf.skip_ub1()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        let num_bytes = buf.read_ub4()? as usize;
        if num_bytes > 0 {
            buf.skip_ub1()?;
            buf.skip(num_bytes)?;
        }
        let num_bytes = buf.read_ub4()? as usize;
        if num_bytes > 0 {
            buf.skip_raw_bytes_chunked()?;
        }
        Ok(())
    }

    /// Parse return parameters
    fn parse_return_parameters(buf: &mut ReadBuffer) -> Result<()> {
        let num_params = buf.read_ub2()?;
        for _ in 0..num_params {
            buf.skip_ub4()?;
        }

        let al8txl = buf.read_ub2()?;
        if al8txl > 0 {
            buf.skip(al8txl as usize)?;
        }

        let num_pairs = buf.read_ub2()?;
        for _ in 0..num_pairs {
            buf.read_bytes_with_length()?;
            buf.read_bytes_with_length()?;
            buf.skip_ub2()?;
        }

        let num_bytes = buf.read_ub2()?;
        if num_bytes > 0 {
            buf.skip(num_bytes as usize)?;
        }

        Ok(())
    }

    /// Parse error info and return (error_code, error_msg, cursor_id, row_count)
    pub fn parse_error_info_with_rowcount(
        buf: &mut ReadBuffer,
        ttc_field_version: u8,
    ) -> Result<(u32, Option<String>, u16, u64)> {
        let _call_status = buf.read_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub2()?;
        buf.skip_ub2()?;
        let cursor_id = buf.read_ub2()?;
        let _error_pos = buf.read_sb2()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub1()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;

        let oerrdd_len = buf.read_ub4()?;
        if oerrdd_len > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        let num_batch_errors = buf.read_ub2()?;
        if num_batch_errors > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_batch_errors {
                buf.skip_ub2()?;
            }
        }

        let num_offsets = buf.read_ub4()?;
        if num_offsets > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_offsets {
                buf.skip_ub4()?;
            }
        }

        let num_batch_msgs = buf.read_ub2()?;
        if num_batch_msgs > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_batch_msgs {
                buf.skip_ub2()?;
                buf.read_string_with_length()?;
                buf.skip(2)?;
            }
        }

        let error_code = buf.read_ub4()?;
        let row_count = buf.read_ub8()?;

        if ttc_field_version >= 16 {
            buf.skip_ub4()?;
            buf.skip_ub4()?;
        }

        let error_msg = if error_code != 0 {
            buf.read_string_with_length()?.map(|s| s.trim().to_string())
        } else {
            None
        };

        Ok((error_code, error_msg, cursor_id, row_count))
    }

    /// Parse error message info including cursor_id and row counts for fetch
    fn parse_error_message_info(buf: &mut ReadBuffer) -> Result<(u32, String, bool)> {
        let _call_status = buf.read_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub2()?;
        buf.skip_ub2()?;
        let _cursor_id = buf.read_ub2()?;
        let _error_pos = buf.read_sb2()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        let flags = buf.read_u8()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub1()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;
        let num_bytes = buf.read_ub4()?;
        if num_bytes > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        let num_errors = buf.read_ub2()?;
        if num_errors > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_errors {
                buf.skip_ub2()?;
            }
        }

        let num_offsets = buf.read_ub4()?;
        if num_offsets > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_offsets {
                buf.skip_ub4()?;
            }
        }

        let num_batch_msgs = buf.read_ub2()?;
        if num_batch_msgs > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_batch_msgs {
                buf.skip_ub2()?;
                buf.read_string_with_length()?;
                buf.skip(2)?;
            }
        }

        let error_num = buf.read_ub4()?;
        let row_count = buf.read_ub8()?;
        let more_rows = row_count > 0 || (flags & 0x20) != 0;

        let error_msg = if error_num != 0 {
            buf.read_string_with_length()?.unwrap_or_default()
        } else {
            String::new()
        };

        Ok((error_num, error_msg, more_rows))
    }

    /// Parse full error info for error response parsing
    fn parse_full_error_info(buf: &mut ReadBuffer) -> Result<(u32, Option<String>)> {
        let _call_status = buf.read_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub2()?;
        buf.skip_ub2()?;
        let _cursor_id = buf.read_ub2()?;
        let _error_pos = buf.read_sb2()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub1()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;
        buf.skip_ub1()?;
        buf.skip_ub1()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?;

        let oerrdd_len = buf.read_ub4()?;
        if oerrdd_len > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        let num_batch_errors = buf.read_ub2()?;
        if num_batch_errors > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_batch_errors {
                buf.skip_ub2()?;
            }
        }

        let num_offsets = buf.read_ub4()?;
        if num_offsets > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_offsets {
                buf.skip_ub4()?;
            }
        }

        let num_batch_msgs = buf.read_ub2()?;
        if num_batch_msgs > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_batch_msgs {
                buf.skip_ub2()?;
                buf.read_string_with_length()?;
                buf.skip(2)?;
            }
        }

        let error_num = buf.read_ub4()?;
        let _row_count = buf.read_ub8()?;

        let error_msg = if error_num != 0 {
            buf.read_string_with_length()?.map(|s| s.trim().to_string())
        } else {
            None
        };

        Ok((error_num, error_msg))
    }

    /// Parse IO Vector message to get bind directions
    fn parse_io_vector(
        buf: &mut ReadBuffer,
        params: &[BindParam],
    ) -> Result<(Vec<usize>, Vec<ColumnInfo>)> {
        use crate::constants::BindDirection;

        buf.skip(1)?;
        let num_requests = buf.read_ub2()? as u32;
        let num_iters = buf.read_ub4()?;
        let num_binds = num_iters * 256 + num_requests;
        let _ = buf.read_ub4()?;
        let _ = buf.read_ub2()?;

        let num_bytes = buf.read_ub2()? as usize;
        if num_bytes > 0 {
            buf.skip(num_bytes)?;
        }

        let num_bytes = buf.read_ub4()? as usize;
        if num_bytes > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        let mut out_indices = Vec::new();
        let mut out_columns = Vec::new();

        for (i, param) in params
            .iter()
            .enumerate()
            .take((num_binds as usize).min(params.len()))
        {
            let dir_byte = buf.read_u8()?;
            let dir = BindDirection::try_from(dir_byte).unwrap_or(BindDirection::Input);

            if dir != BindDirection::Input {
                out_indices.push(i);
                let mut col = ColumnInfo::new(format!("OUT_{}", i), param.oracle_type);
                col.buffer_size = param.buffer_size;
                col.data_size = param.buffer_size;
                col.nullable = true;

                if let Some(Value::Collection(ref placeholder)) = param.value
                    && let Some(Value::Integer(elem_type_code)) = placeholder.get("_element_type")
                {
                    col.element_type = OracleType::try_from(*elem_type_code as u8).ok();
                }

                out_columns.push(col);
            }
        }

        Ok((out_indices, out_columns))
    }

    /// Parse implicit result sets from DBMS_SQL.RETURN_RESULT
    fn parse_implicit_results(
        buf: &mut ReadBuffer,
        caps: &Capabilities,
    ) -> Result<ImplicitResults> {
        let num_results = buf.read_ub4()?;
        let mut results = ImplicitResults::new();

        for _ in 0..num_results {
            let num_bytes = buf.read_u8()?;
            if num_bytes > 0 {
                buf.skip(num_bytes as usize)?;
            }

            let columns = Self::parse_describe_info(buf, caps.ttc_field_version)?;
            let cursor_id = buf.read_ub2()?;

            let result = ImplicitResult::new(cursor_id, columns, Vec::new());
            results.add(result);
        }

        Ok(results)
    }

    /// Parse a single row of data
    fn parse_row_data_single(
        buf: &mut ReadBuffer,
        columns: &[ColumnInfo],
        caps: &Capabilities,
    ) -> Result<Row> {
        let mut values = Vec::with_capacity(columns.len());

        for col in columns {
            let value = Self::parse_column_value(buf, col, caps)?;
            values.push(value);
        }

        Ok(Row::new(values))
    }

    /// Parse a single row of data with bit vector support for duplicate column optimization
    fn parse_row_data_with_bitvector(
        buf: &mut ReadBuffer,
        columns: &[ColumnInfo],
        caps: &Capabilities,
        bit_vector: Option<&[u8]>,
        previous_values: Option<&Vec<Value>>,
    ) -> Result<Row> {
        let mut values = Vec::with_capacity(columns.len());

        for (col_idx, col) in columns.iter().enumerate() {
            let is_duplicate = if let Some(bv) = bit_vector {
                let byte_num = col_idx / 8;
                let bit_num = col_idx % 8;
                if byte_num < bv.len() {
                    (bv[byte_num] & (1 << bit_num)) == 0
                } else {
                    false
                }
            } else {
                false
            };

            if is_duplicate {
                if let Some(prev) = previous_values {
                    if col_idx < prev.len() {
                        values.push(prev[col_idx].clone());
                    } else {
                        values.push(Value::Null);
                    }
                } else {
                    values.push(Value::Null);
                }
            } else {
                let value = Self::parse_column_value(buf, col, caps)?;
                values.push(value);
            }
        }

        Ok(Row::new(values))
    }

    /// Parse a single column value from the buffer
    fn parse_column_value(
        buf: &mut ReadBuffer,
        col: &ColumnInfo,
        caps: &Capabilities,
    ) -> Result<Value> {
        // Handle LOB columns specially
        if col.is_lob() {
            return Self::parse_lob_value(buf, col);
        }

        // Handle CURSOR type
        if col.oracle_type == OracleType::Cursor {
            return Self::parse_cursor_value(buf, caps);
        }

        // Handle Object type
        if col.oracle_type == OracleType::Object {
            return Self::parse_object_value(buf, col);
        }

        // Read the value based on the column type
        let data = buf.read_bytes_with_length()?;

        match data {
            None => Ok(Value::Null),
            Some(bytes) if bytes.is_empty() => Ok(Value::Null),
            Some(bytes) => match col.oracle_type {
                OracleType::Number => {
                    let num = crate::types::decode_oracle_number(&bytes)?;
                    Ok(Value::String(num.value))
                }
                OracleType::Varchar | OracleType::Char | OracleType::Long => {
                    let s = String::from_utf8_lossy(&bytes).to_string();
                    Ok(Value::String(s))
                }
                OracleType::Raw | OracleType::LongRaw => Ok(Value::Bytes(bytes.to_vec())),
                OracleType::Date => {
                    let date = crate::types::decode_oracle_date(&bytes)?;
                    Ok(Value::Date(date))
                }
                OracleType::Timestamp | OracleType::TimestampLtz => {
                    let ts = crate::types::decode_oracle_timestamp(&bytes)?;
                    Ok(Value::Timestamp(ts))
                }
                OracleType::TimestampTz => {
                    let ts = crate::types::decode_oracle_timestamp(&bytes)?;
                    Ok(Value::Timestamp(ts))
                }
                _ => {
                    let s = String::from_utf8_lossy(&bytes).to_string();
                    Ok(Value::String(s))
                }
            },
        }
    }

    /// Parse a REF CURSOR value from the buffer
    fn parse_cursor_value(buf: &mut ReadBuffer, caps: &Capabilities) -> Result<Value> {
        use crate::types::RefCursor;

        let _length = buf.read_u8()?;
        let cursor_columns = Self::parse_describe_info(buf, caps.ttc_field_version)?;
        let cursor_id = buf.read_ub2()?;
        let ref_cursor = RefCursor::new(cursor_id, cursor_columns);

        Ok(Value::Cursor(ref_cursor))
    }

    /// Parse an Object/Collection value from the buffer
    fn parse_object_value(buf: &mut ReadBuffer, col: &ColumnInfo) -> Result<Value> {
        use crate::dbobject::{CollectionType, DbObject, DbObjectType};
        use crate::types::decode_collection;

        let toid_len = buf.read_ub4()?;
        let _toid = if toid_len > 0 {
            Some(buf.read_bytes_vec(toid_len as usize)?)
        } else {
            None
        };

        let oid_len = buf.read_ub4()?;
        let _oid = if oid_len > 0 {
            Some(buf.read_bytes_vec(oid_len as usize)?)
        } else {
            None
        };

        let snapshot_len = buf.read_ub4()?;
        if snapshot_len > 0 {
            buf.skip_raw_bytes_chunked()?;
        }

        let _version = buf.read_ub2()?;
        let data_len = buf.read_ub4()?;
        let _flags = buf.read_ub2()?;

        if data_len == 0 {
            return Ok(Value::Null);
        }

        let packed_data = buf.read_bytes_with_length()?;

        match packed_data {
            None => Ok(Value::Null),
            Some(data) if data.is_empty() => Ok(Value::Null),
            Some(data) => {
                let type_name = col
                    .type_name
                    .clone()
                    .unwrap_or_else(|| "UNKNOWN".to_string());
                let is_collection = !data.is_empty() && (data[0] & 0x08) != 0;

                if is_collection {
                    let element_type = col.element_type.unwrap_or(OracleType::Varchar);
                    let collection_type = CollectionType::Varray;

                    let obj_type = DbObjectType::collection(
                        col.type_schema.clone().unwrap_or_default(),
                        &type_name,
                        collection_type,
                        element_type,
                    );

                    match decode_collection(&obj_type, &data) {
                        Ok(collection) => Ok(Value::Collection(collection)),
                        Err(e) => {
                            tracing::warn!(
                                "Failed to decode collection: {}, data: {:02x?}",
                                e,
                                &data[..std::cmp::min(20, data.len())]
                            );
                            Ok(Value::Bytes(data))
                        }
                    }
                } else {
                    let mut obj = DbObject::new(&type_name);
                    obj.set("_raw_data", Value::Bytes(data));
                    Ok(Value::Collection(obj))
                }
            }
        }
    }

    /// Parse a LOB column value from the buffer
    fn parse_lob_value(buf: &mut ReadBuffer, col: &ColumnInfo) -> Result<Value> {
        use crate::types::{LobValue, OsonDecoder, decode_vector};

        let num_bytes = buf.read_ub4()?;

        if num_bytes == 0 {
            if col.oracle_type == OracleType::Json || col.is_json {
                return Ok(Value::Json(serde_json::Value::Null));
            }
            if col.oracle_type == OracleType::Vector {
                return Ok(Value::Null);
            }
            return Ok(Value::Lob(LobValue::Null));
        }

        let (size, chunk_size) = if col.oracle_type == OracleType::Bfile {
            (0u64, 0u32)
        } else {
            let size = buf.read_ub8()?;
            let chunk_size = buf.read_ub4()?;
            (size, chunk_size)
        };

        let data_bytes = buf.read_bytes_with_length()?;

        // Handle JSON columns
        // Per Python packet.pyx read_oson(): after data bytes, also read the LOB locator (unused)
        if col.oracle_type == OracleType::Json || col.is_json {
            // Read the LOB locator (unused for JSON, but must be consumed)
            let _locator = buf.read_bytes_with_length()?;

            if let Some(data) = data_bytes
                && !data.is_empty()
            {
                match OsonDecoder::decode(bytes::Bytes::from(data)) {
                    Ok(json_value) => return Ok(Value::Json(json_value)),
                    Err(e) => {
                        tracing::warn!("Failed to decode OSON: {}", e);
                        return Ok(Value::Json(serde_json::Value::Null));
                    }
                }
            }
            return Ok(Value::Json(serde_json::Value::Null));
        }

        // Handle VECTOR columns
        if col.oracle_type == OracleType::Vector {
            let _locator = buf.read_bytes_with_length()?;

            if let Some(data) = data_bytes
                && !data.is_empty()
            {
                match decode_vector(&data) {
                    Ok(vector) => return Ok(Value::Vector(vector)),
                    Err(e) => {
                        tracing::warn!("Failed to decode VECTOR: {}", e);
                        return Ok(Value::Null);
                    }
                }
            }
            return Ok(Value::Null);
        }

        // Create a LOB locator
        if let Some(locator_data) = data_bytes
            && !locator_data.is_empty()
        {
            let locator = LobLocator::new(
                bytes::Bytes::from(locator_data),
                size,
                chunk_size,
                col.oracle_type,
                col.csfrm,
            );
            return Ok(Value::Lob(LobValue::locator(locator)));
        }

        if size == 0 {
            return Ok(Value::Lob(LobValue::Empty));
        }

        Ok(Value::Lob(LobValue::Empty))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let columns = vec![ColumnInfo::new("ID", OracleType::Number)];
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
        assert!(result.column_by_name("id").is_some());
        assert_eq!(result.column_index("ID"), Some(0));
    }

    #[test]
    fn test_plsql_result_empty() {
        let result = PlsqlResult::empty();
        assert!(result.out_values.is_empty());
        assert_eq!(result.rows_affected, 0);
        assert!(result.cursor_id.is_none());
    }
}

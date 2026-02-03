//! Oracle data type encoding and decoding
//!
//! This module provides functions for encoding Rust types to Oracle's wire format
//! and decoding Oracle wire format to Rust types.

mod binary;
mod cursor;
mod date;
mod lob;
mod number;
mod oson;
mod pickle;
mod rowid;
mod vector;

pub use binary::{
    decode_binary_double, decode_binary_float, encode_binary_double, encode_binary_float,
};
pub use cursor::RefCursor;
pub use date::{
    OracleDate, OracleTimestamp, decode_oracle_date, decode_oracle_timestamp, encode_oracle_date,
    encode_oracle_timestamp,
};
pub use lob::{LobData, LobLocator, LobValue};
pub use number::{OracleNumber, decode_oracle_number, encode_oracle_number};
pub use oson::{OsonDecoder, OsonEncoder};
pub use pickle::{decode_collection, encode_collection};
pub use rowid::{MAX_ROWID_LENGTH, RowId, decode_rowid, parse_rowid_string};
pub use vector::{
    OracleVector, SparseVector, VECTOR_MAX_LENGTH, VectorData, VectorFormat, decode_vector,
    encode_vector,
};

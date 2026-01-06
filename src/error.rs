//! Error types for safename validation and sanitization.

use thiserror::Error;

/// Result type alias using [`SafeNameError`].
pub type SafeNameResult<T> = Result<T, SafeNameError>;

/// Error type describing why a filename is unsafe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SafeNameError {
    /// Filename is empty
    #[error("filename is empty")]
    Empty,

    /// Filename exceeds maximum length
    #[error("filename too long: {len} bytes (max {max})")]
    TooLong {
        /// Actual length of the filename
        len: usize,
        /// Maximum allowed length
        max: usize,
    },

    /// Filename contains an invalid byte
    #[error("invalid byte 0x{byte:02X} at index {index}")]
    InvalidByte {
        /// Byte index in the filename
        index: usize,
        /// The invalid byte value
        byte: u8,
    },
}

/// Error type for path validation, including the component index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("path component {index}: {error}")]
pub struct PathError {
    /// Index of the path component that failed validation
    pub index: usize,
    /// The underlying validation error
    pub error: SafeNameError,
}

impl PathError {
    /// Create a new path error.
    pub fn new(index: usize, error: SafeNameError) -> Self {
        Self { index, error }
    }
}

/// Result type alias for path validation.
pub type PathResult<T> = Result<T, PathError>;

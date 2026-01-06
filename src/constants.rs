//! Constants for safename validation and sanitization.

/// Unicode replacement character (U+FFFD) encoded as UTF-8.
pub const REPLACEMENT_CHAR: &[u8] = &[0xEF, 0xBF, 0xBD];

/// ASCII underscore as a single-byte replacement option.
pub const REPLACEMENT_UNDERSCORE: &[u8] = b"_";

/// Default maximum filename length (NAME_MAX on most Unix systems).
pub const DEFAULT_MAX_LEN: usize = 255;

/// Maximum extension length to preserve during truncation (e.g., `.webmanifest`).
pub const MAX_EXTENSION_LEN: usize = 12;

//! Filename validation for security hardening.
//!
//! This library implements filename validation rules based on the proposed (but never merged)
//! Linux safename LSM by David A. Wheeler. The goal is to harden systems against attacks that
//! exploit unusual filenames to trick shell scripts, command-line tools, and applications with
//! imperfect input handling.
//!
//! # Default Rules
//!
//! The default validation blocks:
//! - Control characters (0x00-0x1F, 0x7F) - prevents terminal escape sequence attacks
//! - Leading dash (`-`) - prevents interpretation as command-line options
//! - Leading tilde (`~`) - prevents shell home directory expansion
//! - Leading and trailing spaces - prevents quoting bugs and argument splitting
//! - Byte 0xFF - invalid UTF-8 leading byte
//!
//! # Feature-Gated Restrictions
//!
//! Additional restrictions are available via feature flags:
//!
//! - `block-colon`: Blocks colon (`:`) to prevent injection in colon-delimited contexts
//!   like PATH, LD_LIBRARY_PATH, and /etc/passwd-style formats
//! - `block-backslash`: Blocks backslash (`\`) to prevent path traversal via cross-platform
//!   normalization (where `foo\bar` might become `foo/bar`)
//! - `require-utf8`: Requires filenames to be valid UTF-8
//! - `require-ascii`: Requires filenames to be ASCII-only (bytes 0x00-0x7F)
//! - `strict`: Enables all additional restrictions
//!
//! **Note**: `require-utf8` and `require-ascii` are mutually exclusive (compile-time error if both enabled).
//!
//! # Example
//!
//! ```
//! use safename::{is_file_safe, validate_file};
//!
//! assert!(is_file_safe("normal_file.txt"));
//! assert!(!is_file_safe("-rf"));  // Leading dash
//! assert!(!is_file_safe("file\x00name"));  // Contains NUL
//!
//! // Get detailed error information
//! let result = validate_file(b"~/.bashrc");
//! assert!(result.is_err());
//! ```

mod constants;
mod error;
mod lookup;
mod name;
mod path;

// Re-export constants
pub use constants::{
    DEFAULT_MAX_FILE_LEN, DEFAULT_MAX_PATH_LEN, REPLACEMENT_CHAR, REPLACEMENT_UNDERSCORE,
};

// Re-export error types
pub use error::{PathError, PathResult, SafeNameError, SafeNameResult};

// Re-export name validation and sanitization
pub use name::{
    SanitizationOptions, ValidationOptions, is_file_safe, sanitize_file,
    sanitize_file_with_options, validate_file, validate_file_with_options,
};

// Re-export path validation and sanitization
pub use path::{
    PathSanitizationOptions, PathValidationOptions, is_path_safe, sanitize_path,
    sanitize_path_with_options, validate_path, validate_path_with_options,
};

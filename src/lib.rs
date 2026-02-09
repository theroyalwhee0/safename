//! Filename and path validation for security hardening.
//!
//! This library provides validation and sanitization rules inspired by David A. Wheeler's
//! proposed Linux safename LSM. The goal is to harden systems against attacks that exploit
//! unusual filenames to trick shell scripts, command-line tools, and applications with
//! imperfect input handling.
//!
//! # API Overview
//!
//! The library provides two sets of functions:
//!
//! - **`file*` functions** ([`is_file_safe`], [`validate_file`], [`sanitize_file`]):
//!   Validate or sanitize a single filename component (no path separators).
//!
//! - **`path*` functions** ([`is_path_safe`], [`validate_path`], [`sanitize_path`]):
//!   Validate or sanitize full or partial paths by checking each component.
//!
//! **Note**: This library does **not** perform path canonicalization, symlink resolution,
//! or `..` traversal handling. These operations have their own security implications
//! (TOCTOU races, symlink attacks) and should be handled separately by the caller.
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
//! # Feature Flags
//!
//! Features are organized into tiers:
//!
//! - **`low`** (default): Cross-platform safety
//!   - `block-colon`: Blocks `:` (PATH injection)
//!   - `block-backslash`: Blocks `\` (path traversal via normalization)
//!
//! - **`require-utf8`** (default): Requires valid UTF-8 encoding
//!
//! - **`medium`**: Shell safety (includes `low`)
//!   - `block-quotes`: Blocks `"` and `'`
//!   - `block-chaining`: Blocks `&`, `;`, `|` (for `&&`, `;`, `||`)
//!   - `block-redirection`: Blocks `|`, `>`, `<`
//!   - `block-expansion`: Blocks `$`, `%`, `*`, `?`, `` ` ``
//!
//! - **`high`**: Maximum restriction (includes `medium`)
//!   - `block-brackets`: Blocks `(`, `)`, `[`, `]`
//!   - `block-space`: Blocks spaces everywhere (not just leading/trailing)
//!
//! - **`block-nontext`**: Blocks non-text Unicode code points per RFC 9839
//!   (C1 controls U+0080..U+009F, noncharacters U+FDD0..U+FDEF and U+xFFFE/U+xFFFF).
//!   Implies `require-utf8`.
//!
//! - **`require-ascii`**: ASCII-only (bytes 0x00-0x7F), mutually exclusive with `require-utf8`
//!
//! **Note**: `require-utf8` and `require-ascii` cannot be enabled together (compile-time error).
//!
//! # Example
//!
//! ```
//! use safename::{is_file_safe, is_path_safe, validate_file};
//!
//! // Filename validation (single component, no slashes)
//! assert!(is_file_safe("normal_file.txt"));
//! assert!(!is_file_safe("-rf"));  // Leading dash
//! assert!(!is_file_safe("file\x00name"));  // Contains NUL
//!
//! // Path validation (full or partial paths)
//! assert!(is_path_safe("/home/user/file.txt"));
//! assert!(!is_path_safe("/home/-rf"));  // Component starts with dash
//!
//! // Get detailed error information
//! let result = validate_file(b"~/.bashrc");
//! assert!(result.is_err());
//! ```

mod codepoint;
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
    FileSanitizationOptions, FileValidationOptions, is_file_safe, sanitize_file,
    sanitize_file_with_options, validate_file, validate_file_with_options,
};

// Re-export path validation and sanitization
pub use path::{
    PathSanitizationOptions, PathValidationOptions, is_path_safe, sanitize_path,
    sanitize_path_with_options, validate_path, validate_path_with_options,
};

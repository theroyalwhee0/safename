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
//! - `strict`: Enables all additional restrictions
//!
//! # Example
//!
//! ```
//! use safename::{is_safe, validate};
//!
//! assert!(is_safe("normal_file.txt"));
//! assert!(!is_safe("-rf"));  // Leading dash
//! assert!(!is_safe("file\x00name"));  // Contains NUL
//!
//! // Get detailed error information
//! let result = validate(b"~/.bashrc");
//! assert!(result.is_err());
//! ```

use std::fmt;

/// Unicode replacement character (U+FFFD) encoded as UTF-8.
pub const REPLACEMENT_CHAR: &[u8] = &[0xEF, 0xBF, 0xBD];

/// ASCII underscore as a single-byte replacement option.
pub const REPLACEMENT_UNDERSCORE: &[u8] = b"_";

/// Error type describing why a filename is unsafe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    /// Filename is empty
    Empty,
    /// Filename exceeds maximum length
    TooLong { len: usize, max: usize },
    /// Invalid byte at initial position (first byte of filename)
    InvalidInitialByte(u8),
    /// Invalid byte in middle position
    InvalidMiddleByte(u8),
    /// Invalid byte at final position (last byte of filename)
    InvalidFinalByte(u8),
    /// Filename is not valid UTF-8 (only with `require-utf8` feature)
    #[cfg(feature = "require-utf8")]
    InvalidUtf8,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidationError::Empty => write!(f, "filename is empty"),
            ValidationError::TooLong { len, max } => {
                write!(f, "filename too long: {} bytes (max {})", len, max)
            }
            ValidationError::InvalidInitialByte(b) => {
                write!(f, "invalid initial byte 0x{:02X}", b)
            }
            ValidationError::InvalidMiddleByte(b) => {
                write!(f, "invalid middle byte 0x{:02X}", b)
            }
            ValidationError::InvalidFinalByte(b) => {
                write!(f, "invalid final byte 0x{:02X}", b)
            }
            #[cfg(feature = "require-utf8")]
            ValidationError::InvalidUtf8 => write!(f, "filename is not valid UTF-8"),
        }
    }
}

/// Default maximum filename length (NAME_MAX on most Unix systems)
pub const DEFAULT_MAX_LEN: usize = 255;

/// Bitmap for bytes allowed at the initial (first) position.
/// Blocks: control chars (0x00-0x1F, 0x7F), dash, tilde, space, 0xFF
/// Plus feature-gated: colon, backslash
const fn make_initial_bitmap() -> [bool; 256] {
    let mut bitmap = [true; 256];

    // Block control characters 0x00-0x1F
    let mut i = 0u8;
    while i <= 0x1F {
        bitmap[i as usize] = false;
        i += 1;
    }

    // Block DEL (0x7F)
    bitmap[0x7F] = false;

    // Block 0xFF (invalid UTF-8 leading byte)
    bitmap[0xFF] = false;

    // Block leading dash (command-line option injection)
    bitmap[b'-' as usize] = false;

    // Block leading tilde (shell home directory expansion)
    bitmap[b'~' as usize] = false;

    // Block leading space (quoting issues)
    bitmap[b' ' as usize] = false;

    bitmap
}

/// Bitmap for bytes allowed in middle positions.
/// Blocks: control chars (0x00-0x1F, 0x7F), 0xFF
/// Plus feature-gated: colon, backslash
const fn make_middle_bitmap() -> [bool; 256] {
    let mut bitmap = [true; 256];

    // Block control characters 0x00-0x1F
    let mut i = 0u8;
    while i <= 0x1F {
        bitmap[i as usize] = false;
        i += 1;
    }

    // Block DEL (0x7F)
    bitmap[0x7F] = false;

    // Block 0xFF (invalid UTF-8 leading byte)
    bitmap[0xFF] = false;

    bitmap
}

/// Bitmap for bytes allowed at the final (last) position.
/// Blocks: control chars (0x00-0x1F, 0x7F), space, 0xFF
/// Plus feature-gated: colon, backslash
const fn make_final_bitmap() -> [bool; 256] {
    let mut bitmap = [true; 256];

    // Block control characters 0x00-0x1F
    let mut i = 0u8;
    while i <= 0x1F {
        bitmap[i as usize] = false;
        i += 1;
    }

    // Block DEL (0x7F)
    bitmap[0x7F] = false;

    // Block 0xFF (invalid UTF-8 leading byte)
    bitmap[0xFF] = false;

    // Block trailing space (quoting issues)
    bitmap[b' ' as usize] = false;

    bitmap
}

static INITIAL_BITMAP: [bool; 256] = make_initial_bitmap();
static MIDDLE_BITMAP: [bool; 256] = make_middle_bitmap();
static FINAL_BITMAP: [bool; 256] = make_final_bitmap();

/// Check if a byte is blocked by feature-gated rules.
#[inline]
const fn feature_blocked(#[allow(unused)] byte: u8) -> bool {
    #[cfg(feature = "block-colon")]
    if byte == b':' {
        return true;
    }

    #[cfg(feature = "block-backslash")]
    if byte == b'\\' {
        return true;
    }

    false
}

/// Validates a filename component (what you'd get from `Path::file_name()`).
///
/// This performs a single pass over the bytes, checking position-dependent
/// rules and optionally validating UTF-8.
///
/// # Arguments
///
/// * `filename` - The filename to validate (as bytes)
///
/// # Returns
///
/// * `Ok(())` if the filename passes all validation rules
/// * `Err(ValidationError)` describing the first rule violation found
///
/// # Example
///
/// ```
/// use safename::{validate, ValidationError};
///
/// assert!(validate(b"safe_file.txt").is_ok());
/// assert_eq!(validate(b""), Err(ValidationError::Empty));
/// assert_eq!(validate(b"-rf"), Err(ValidationError::InvalidInitialByte(b'-')));
/// ```
pub fn validate(filename: &[u8]) -> Result<(), ValidationError> {
    validate_with_max_len(filename, DEFAULT_MAX_LEN)
}

/// Validates a filename component with a custom maximum length.
///
/// # Arguments
///
/// * `filename` - The filename to validate (as bytes)
/// * `max_len` - Maximum allowed filename length
///
/// # Returns
///
/// * `Ok(())` if the filename passes all validation rules
/// * `Err(ValidationError)` describing the first rule violation found
pub fn validate_with_max_len(filename: &[u8], max_len: usize) -> Result<(), ValidationError> {
    let len = filename.len();

    // Check empty
    if len == 0 {
        return Err(ValidationError::Empty);
    }

    // Check length limit
    if len > max_len {
        return Err(ValidationError::TooLong { len, max: max_len });
    }

    // Special case: "." and ".." are allowed
    if filename == b"." || filename == b".." {
        return Ok(());
    }

    // Single-byte filename: check against both initial and final rules
    if len == 1 {
        let byte = filename[0];

        if !INITIAL_BITMAP[byte as usize] {
            return Err(ValidationError::InvalidInitialByte(byte));
        }
        if !FINAL_BITMAP[byte as usize] {
            return Err(ValidationError::InvalidFinalByte(byte));
        }
        if feature_blocked(byte) {
            return Err(ValidationError::InvalidMiddleByte(byte));
        }

        #[cfg(feature = "require-utf8")]
        if std::str::from_utf8(filename).is_err() {
            return Err(ValidationError::InvalidUtf8);
        }

        return Ok(());
    }

    // Multi-byte filename: check position-dependent rules
    let last_idx = len - 1;

    for (i, &byte) in filename.iter().enumerate() {
        // Check feature-gated blocks first (apply to all positions)
        if feature_blocked(byte) {
            return Err(ValidationError::InvalidMiddleByte(byte));
        }

        // Check position-dependent rules
        if i == 0 {
            if !INITIAL_BITMAP[byte as usize] {
                return Err(ValidationError::InvalidInitialByte(byte));
            }
        } else if i == last_idx {
            if !FINAL_BITMAP[byte as usize] {
                return Err(ValidationError::InvalidFinalByte(byte));
            }
        } else if !MIDDLE_BITMAP[byte as usize] {
            return Err(ValidationError::InvalidMiddleByte(byte));
        }
    }

    // Check UTF-8 validity at the end
    #[cfg(feature = "require-utf8")]
    if std::str::from_utf8(filename).is_err() {
        return Err(ValidationError::InvalidUtf8);
    }

    Ok(())
}

/// Validates a full path by splitting on `/` and validating each component.
///
/// # Arguments
///
/// * `path` - The path to validate (as bytes)
///
/// # Returns
///
/// * `Ok(())` if all path components pass validation
/// * `Err((index, ValidationError))` with the component index and error
///
/// # Example
///
/// ```
/// use safename::{validate_path, ValidationError};
///
/// assert!(validate_path(b"/home/user/file.txt").is_ok());
/// assert!(validate_path(b"relative/path/file.txt").is_ok());
///
/// // Component 2 starts with dash
/// let result = validate_path(b"/home/-rf");
/// assert!(result.is_err());
/// ```
pub fn validate_path(path: &[u8]) -> Result<(), (usize, ValidationError)> {
    validate_path_with_max_len(path, DEFAULT_MAX_LEN)
}

/// Validates a full path with a custom maximum component length.
pub fn validate_path_with_max_len(
    path: &[u8],
    max_len: usize,
) -> Result<(), (usize, ValidationError)> {
    let mut component_idx = 0;
    let mut start = 0;

    for (i, &byte) in path.iter().enumerate() {
        if byte == b'/' {
            // Skip empty components (leading/trailing/consecutive slashes)
            if i > start {
                let component = &path[start..i];
                validate_with_max_len(component, max_len).map_err(|e| (component_idx, e))?;
                component_idx += 1;
            }
            start = i + 1;
        }
    }

    // Handle final component (if any)
    if start < path.len() {
        let component = &path[start..];
        validate_with_max_len(component, max_len).map_err(|e| (component_idx, e))?;
    }

    Ok(())
}

/// Checks if a filename is safe according to all enabled validation rules.
///
/// This is a convenience function that returns a simple boolean.
/// Use [`validate`] if you need detailed error information.
///
/// # Arguments
///
/// * `filename` - The filename to check (as a string slice)
///
/// # Returns
///
/// * `true` if the filename passes all validation rules
/// * `false` if the filename violates any rule
///
/// # Example
///
/// ```
/// use safename::is_safe;
///
/// assert!(is_safe("normal_file.txt"));
/// assert!(!is_safe("-dangerous"));
/// assert!(!is_safe(""));
/// ```
pub fn is_safe(filename: &str) -> bool {
    validate(filename.as_bytes()).is_ok()
}

/// Checks if a filename (as bytes) is safe according to all enabled validation rules.
///
/// # Example
///
/// ```
/// use safename::is_safe_bytes;
///
/// assert!(is_safe_bytes(b"normal_file.txt"));
/// assert!(!is_safe_bytes(b"-dangerous"));
/// ```
pub fn is_safe_bytes(filename: &[u8]) -> bool {
    validate(filename).is_ok()
}

/// Checks if a full path is safe according to all enabled validation rules.
///
/// # Example
///
/// ```
/// use safename::is_path_safe;
///
/// assert!(is_path_safe("/home/user/file.txt"));
/// assert!(!is_path_safe("/home/-rf"));
/// ```
pub fn is_path_safe(path: &str) -> bool {
    validate_path(path.as_bytes()).is_ok()
}

/// Checks if a full path (as bytes) is safe according to all enabled validation rules.
pub fn is_path_safe_bytes(path: &[u8]) -> bool {
    validate_path(path).is_ok()
}

/// Configuration for filename sanitization.
#[derive(Debug, Clone)]
pub struct SanitizeOptions {
    /// Replacement bytes for invalid characters (default: U+FFFD)
    pub replacement: &'static [u8],
    /// Maximum filename length (default: 255)
    pub max_len: usize,
    /// Preserve file extension when truncating (default: true)
    pub preserve_extension: bool,
}

impl Default for SanitizeOptions {
    fn default() -> Self {
        Self {
            replacement: REPLACEMENT_CHAR,
            max_len: DEFAULT_MAX_LEN,
            preserve_extension: true,
        }
    }
}

impl SanitizeOptions {
    /// Create options using underscore as replacement character.
    pub fn with_underscore() -> Self {
        Self {
            replacement: REPLACEMENT_UNDERSCORE,
            ..Default::default()
        }
    }
}

/// Sanitizes a filename by replacing invalid bytes with the Unicode replacement character.
///
/// Returns a valid filename that will pass [`validate`]. If the input is empty,
/// returns the replacement character.
///
/// # Example
///
/// ```
/// use safename::sanitize;
///
/// // Leading dash replaced
/// assert_eq!(sanitize(b"-rf"), b"\xEF\xBF\xBDrf");
///
/// // Control characters replaced
/// assert_eq!(sanitize(b"file\x00name"), b"file\xEF\xBF\xBDname");
///
/// // Valid filenames unchanged
/// assert_eq!(sanitize(b"normal.txt"), b"normal.txt");
/// ```
pub fn sanitize(filename: &[u8]) -> Vec<u8> {
    sanitize_with_options(filename, &SanitizeOptions::default())
}

/// Sanitizes a filename with custom options.
///
/// # Example
///
/// ```
/// use safename::{sanitize_with_options, SanitizeOptions, REPLACEMENT_UNDERSCORE};
///
/// let opts = SanitizeOptions {
///     replacement: REPLACEMENT_UNDERSCORE,
///     ..Default::default()
/// };
///
/// // Leading dash replaced with underscore
/// assert_eq!(sanitize_with_options(b"-rf", &opts), b"_rf");
/// ```
pub fn sanitize_with_options(filename: &[u8], options: &SanitizeOptions) -> Vec<u8> {
    // Handle empty input
    if filename.is_empty() {
        return options.replacement.to_vec();
    }

    // Special case: "." and ".." are always valid
    if filename == b"." || filename == b".." {
        return filename.to_vec();
    }

    let mut result = Vec::with_capacity(filename.len());
    let len = filename.len();
    let last_idx = len - 1;

    for (i, &byte) in filename.iter().enumerate() {
        let is_valid = if i == 0 {
            // Initial position
            INITIAL_BITMAP[byte as usize] && !feature_blocked(byte)
        } else if i == last_idx {
            // Final position
            FINAL_BITMAP[byte as usize] && !feature_blocked(byte)
        } else {
            // Middle position
            MIDDLE_BITMAP[byte as usize] && !feature_blocked(byte)
        };

        if is_valid {
            result.push(byte);
        } else {
            result.extend_from_slice(options.replacement);
        }
    }

    // Handle UTF-8 validation if required
    #[cfg(feature = "require-utf8")]
    {
        if std::str::from_utf8(&result).is_err() {
            // Re-sanitize using from_utf8_lossy
            let lossy = String::from_utf8_lossy(&result);
            result = lossy.into_owned().into_bytes();
        }
    }

    // Truncate if needed
    if result.len() > options.max_len {
        result =
            truncate_preserving_extension(&result, options.max_len, options.preserve_extension);
    }

    result
}

/// Truncates a filename to max_len, optionally preserving the file extension.
fn truncate_preserving_extension(name: &[u8], max_len: usize, preserve_ext: bool) -> Vec<u8> {
    if name.len() <= max_len {
        return name.to_vec();
    }

    if !preserve_ext {
        return name[..max_len].to_vec();
    }

    // Find last '.' for extension
    if let Some(dot_pos) = name.iter().rposition(|&b| b == b'.') {
        let ext_len = name.len() - dot_pos;
        // Only preserve if extension is reasonable (<=10 bytes including dot)
        // and there's actually a basename
        if ext_len <= 10 && dot_pos > 0 {
            let base_len = max_len.saturating_sub(ext_len);
            if base_len > 0 {
                let mut result = name[..base_len].to_vec();
                result.extend_from_slice(&name[dot_pos..]);
                return result;
            }
        }
    }

    // Fallback: simple truncation
    name[..max_len].to_vec()
}

/// Sanitizes a full path by sanitizing each component.
///
/// # Example
///
/// ```
/// use safename::sanitize_path;
///
/// assert_eq!(sanitize_path(b"/home/-rf"), b"/home/\xEF\xBF\xBDrf");
/// ```
pub fn sanitize_path(path: &[u8]) -> Vec<u8> {
    sanitize_path_with_options(path, &SanitizeOptions::default())
}

/// Sanitizes a full path with custom options.
pub fn sanitize_path_with_options(path: &[u8], options: &SanitizeOptions) -> Vec<u8> {
    let mut result = Vec::with_capacity(path.len());
    let mut start = 0;

    for (i, &byte) in path.iter().enumerate() {
        if byte == b'/' {
            // Add any accumulated component
            if i > start {
                let component = &path[start..i];
                result.extend_from_slice(&sanitize_with_options(component, options));
            }
            result.push(b'/');
            start = i + 1;
        }
    }

    // Handle final component
    if start < path.len() {
        let component = &path[start..];
        result.extend_from_slice(&sanitize_with_options(component, options));
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_filenames() {
        assert!(is_safe("file.txt"));
        assert!(is_safe("my_document.pdf"));
        assert!(is_safe("image-001.png"));
        assert!(is_safe("CamelCase"));
        assert!(is_safe("file.with.dots"));
        assert!(is_safe("unicode_αβγ.txt"));
        assert!(is_safe(".hidden"));
        assert!(is_safe("..dotdot"));
    }

    #[test]
    fn test_special_dotfiles() {
        // "." and ".." are explicitly allowed
        assert!(is_safe("."));
        assert!(is_safe(".."));
    }

    #[test]
    fn test_empty_filename() {
        assert_eq!(validate(b""), Err(ValidationError::Empty));
        assert!(!is_safe(""));
    }

    #[test]
    fn test_too_long() {
        let long_name = [b'a'; 256];
        assert_eq!(
            validate(&long_name),
            Err(ValidationError::TooLong { len: 256, max: 255 })
        );

        // Exactly 255 should be fine
        let max_name = [b'a'; 255];
        assert!(validate(&max_name).is_ok());
    }

    #[test]
    fn test_control_characters() {
        // NUL
        assert!(matches!(
            validate(b"file\x00name"),
            Err(ValidationError::InvalidMiddleByte(0x00))
        ));
        // Newline
        assert!(matches!(
            validate(b"file\nname"),
            Err(ValidationError::InvalidMiddleByte(0x0A))
        ));
        // Tab
        assert!(matches!(
            validate(b"file\tname"),
            Err(ValidationError::InvalidMiddleByte(0x09))
        ));
        // DEL
        assert!(matches!(
            validate(b"file\x7Fname"),
            Err(ValidationError::InvalidMiddleByte(0x7F))
        ));
    }

    #[test]
    fn test_leading_dash() {
        assert_eq!(
            validate(b"-rf"),
            Err(ValidationError::InvalidInitialByte(b'-'))
        );
        assert_eq!(
            validate(b"--help"),
            Err(ValidationError::InvalidInitialByte(b'-'))
        );
        // Dash in middle is fine
        assert!(is_safe("file-name"));
    }

    #[test]
    fn test_leading_tilde() {
        assert_eq!(
            validate(b"~user"),
            Err(ValidationError::InvalidInitialByte(b'~'))
        );
        // Tilde in middle is fine
        assert!(is_safe("file~backup"));
    }

    #[test]
    fn test_leading_space() {
        assert_eq!(
            validate(b" file"),
            Err(ValidationError::InvalidInitialByte(b' '))
        );
    }

    #[test]
    fn test_trailing_space() {
        assert_eq!(
            validate(b"file "),
            Err(ValidationError::InvalidFinalByte(b' '))
        );
        // Space in middle is fine
        assert!(is_safe("file name"));
    }

    #[test]
    fn test_single_char() {
        // Single space should fail (both leading and trailing)
        assert!(validate(b" ").is_err());
        // Single dash should fail (leading)
        assert!(validate(b"-").is_err());
        // Single normal char should pass
        assert!(validate(b"a").is_ok());
    }

    #[test]
    fn test_0xff() {
        assert!(matches!(
            validate(b"file\xFFname"),
            Err(ValidationError::InvalidMiddleByte(0xFF))
        ));
    }

    #[test]
    #[cfg(feature = "block-colon")]
    fn test_colon_blocked() {
        assert!(matches!(
            validate(b"file:name"),
            Err(ValidationError::InvalidMiddleByte(b':'))
        ));
    }

    #[test]
    #[cfg(not(feature = "block-colon"))]
    fn test_colon_allowed() {
        assert!(is_safe("file:name"));
    }

    #[test]
    #[cfg(feature = "block-backslash")]
    fn test_backslash_blocked() {
        assert!(matches!(
            validate(b"file\\name"),
            Err(ValidationError::InvalidMiddleByte(b'\\'))
        ));
    }

    #[test]
    #[cfg(not(feature = "block-backslash"))]
    fn test_backslash_allowed() {
        assert!(is_safe("file\\name"));
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_invalid_utf8() {
        // Invalid UTF-8 sequence (continuation byte without leader)
        assert_eq!(validate(b"file\x80name"), Err(ValidationError::InvalidUtf8));
        // Valid UTF-8 should pass
        assert!(is_safe("valid_utf8_αβγ"));
    }

    #[test]
    fn test_path_validation() {
        assert!(validate_path(b"/home/user/file.txt").is_ok());
        assert!(validate_path(b"relative/path/file.txt").is_ok());
        assert!(validate_path(b"/").is_ok()); // Just root
        assert!(validate_path(b"single").is_ok());

        // Component with leading dash (home=0, -rf=1)
        let result = validate_path(b"/home/-rf");
        assert!(matches!(
            result,
            Err((1, ValidationError::InvalidInitialByte(b'-')))
        ));

        // Empty components are skipped (consecutive slashes)
        assert!(validate_path(b"/home//user").is_ok());
    }

    // Sanitize tests

    #[test]
    fn test_sanitize_empty() {
        assert_eq!(sanitize(b""), REPLACEMENT_CHAR);
    }

    #[test]
    fn test_sanitize_valid_unchanged() {
        assert_eq!(sanitize(b"normal.txt"), b"normal.txt");
        assert_eq!(sanitize(b"file-name"), b"file-name");
        assert_eq!(sanitize(b".hidden"), b".hidden");
    }

    #[test]
    fn test_sanitize_dot_dotdot() {
        assert_eq!(sanitize(b"."), b".");
        assert_eq!(sanitize(b".."), b"..");
    }

    #[test]
    fn test_sanitize_leading_dash() {
        let result = sanitize(b"-rf");
        assert_eq!(&result[..3], REPLACEMENT_CHAR);
        assert_eq!(&result[3..], b"rf");
        assert!(validate(&result).is_ok());
    }

    #[test]
    fn test_sanitize_leading_tilde() {
        let result = sanitize(b"~user");
        assert_eq!(&result[..3], REPLACEMENT_CHAR);
        assert!(validate(&result).is_ok());
    }

    #[test]
    fn test_sanitize_leading_space() {
        let result = sanitize(b" file");
        assert_eq!(&result[..3], REPLACEMENT_CHAR);
        assert!(validate(&result).is_ok());
    }

    #[test]
    fn test_sanitize_trailing_space() {
        let result = sanitize(b"file ");
        assert!(result.ends_with(REPLACEMENT_CHAR));
        assert!(validate(&result).is_ok());
    }

    #[test]
    fn test_sanitize_control_char() {
        let result = sanitize(b"file\x00name");
        assert!(validate(&result).is_ok());
        // Should contain replacement char in place of NUL
        assert!(result.windows(3).any(|w| w == REPLACEMENT_CHAR));
    }

    #[test]
    fn test_sanitize_with_underscore() {
        let opts = SanitizeOptions::with_underscore();
        assert_eq!(sanitize_with_options(b"-rf", &opts), b"_rf");
        assert_eq!(sanitize_with_options(b"file ", &opts), b"file_");
    }

    #[test]
    fn test_sanitize_truncation() {
        let long_name = [b'a'; 300];
        let result = sanitize(&long_name);
        assert_eq!(result.len(), DEFAULT_MAX_LEN);
        assert!(validate(&result).is_ok());
    }

    #[test]
    fn test_sanitize_truncation_preserves_extension() {
        let mut long_name = vec![b'a'; 260];
        long_name.extend_from_slice(b".txt");
        let result = sanitize(&long_name);
        assert_eq!(result.len(), DEFAULT_MAX_LEN);
        assert!(result.ends_with(b".txt"));
        assert!(validate(&result).is_ok());
    }

    #[test]
    fn test_sanitize_path() {
        assert_eq!(sanitize_path(b"/home/user"), b"/home/user");

        let result = sanitize_path(b"/home/-rf");
        assert!(validate_path(&result).is_ok());
    }

    #[test]
    fn test_sanitize_result_validates() {
        // Ensure sanitized output always passes validation
        let test_cases: &[&[u8]] = &[
            b"",
            b"-rf",
            b"~user",
            b" leading",
            b"trailing ",
            b"file\x00name",
            b"\x7Fdel",
            b"file\xFFbad",
        ];

        for &input in test_cases {
            let result = sanitize(input);
            assert!(
                validate(&result).is_ok(),
                "sanitize({:?}) = {:?} failed validation",
                input,
                result
            );
        }
    }
}

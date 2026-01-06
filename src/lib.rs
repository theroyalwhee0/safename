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

mod error;
mod lookup;

pub use error::{PathError, PathResult, SafeNameError, SafeNameResult};

/// Unicode replacement character (U+FFFD) encoded as UTF-8.
pub const REPLACEMENT_CHAR: &[u8] = &[0xEF, 0xBF, 0xBD];

/// ASCII underscore as a single-byte replacement option.
pub const REPLACEMENT_UNDERSCORE: &[u8] = b"_";

/// Default maximum filename length (NAME_MAX on most Unix systems)
pub const DEFAULT_MAX_LEN: usize = 255;

use lookup::{BLOCKED_ALWAYS, BLOCKED_FINAL, BLOCKED_INITIAL};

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
/// * `Err(SafeNameError)` describing the first rule violation found
///
/// # Example
///
/// ```
/// use safename::{validate, SafeNameError};
///
/// assert!(validate(b"safe_file.txt").is_ok());
/// assert_eq!(validate(b""), Err(SafeNameError::Empty));
/// assert_eq!(validate(b"-rf"), Err(SafeNameError::InvalidByte { index: 0, byte: b'-' }));
/// ```
pub fn validate(filename: &[u8]) -> SafeNameResult<()> {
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
/// * `Err(SafeNameError)` describing the first rule violation found
pub fn validate_with_max_len(filename: &[u8], max_len: usize) -> SafeNameResult<()> {
    let len = filename.len();

    // Check empty
    if len == 0 {
        return Err(SafeNameError::Empty);
    }

    // Check length limit
    if len > max_len {
        return Err(SafeNameError::TooLong { len, max: max_len });
    }

    // Special case: "." and ".." are allowed
    if filename == b"." || filename == b".." {
        return Ok(());
    }

    // Single-byte filename: check against both initial and final rules
    if len == 1 {
        let byte = filename[0];
        let b = byte as usize;

        if BLOCKED_ALWAYS[b] {
            return Err(SafeNameError::InvalidByte { index: 0, byte });
        }
        if BLOCKED_INITIAL[b] {
            return Err(SafeNameError::InvalidByte { index: 0, byte });
        }
        if BLOCKED_FINAL[b] {
            return Err(SafeNameError::InvalidByte { index: 0, byte });
        }

        #[cfg(feature = "require-utf8")]
        if let Err(e) = std::str::from_utf8(filename) {
            let index = e.valid_up_to();
            return Err(SafeNameError::InvalidByte {
                index,
                byte: filename[index],
            });
        }

        return Ok(());
    }

    // Multi-byte filename: check position-dependent rules
    let last_idx = len - 1;

    for (i, &byte) in filename.iter().enumerate() {
        let b = byte as usize;

        if BLOCKED_ALWAYS[b] {
            return Err(SafeNameError::InvalidByte { index: i, byte });
        }
        if i == 0 && BLOCKED_INITIAL[b] {
            return Err(SafeNameError::InvalidByte { index: i, byte });
        }
        if i == last_idx && BLOCKED_FINAL[b] {
            return Err(SafeNameError::InvalidByte { index: i, byte });
        }
    }

    // Check UTF-8 validity at the end
    #[cfg(feature = "require-utf8")]
    if let Err(e) = std::str::from_utf8(filename) {
        let index = e.valid_up_to();
        return Err(SafeNameError::InvalidByte {
            index,
            byte: filename[index],
        });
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
/// * `Err(PathError)` with the component index and error
///
/// # Example
///
/// ```
/// use safename::{validate_path, SafeNameError};
///
/// assert!(validate_path(b"/home/user/file.txt").is_ok());
/// assert!(validate_path(b"relative/path/file.txt").is_ok());
///
/// // Component 1 starts with dash
/// let result = validate_path(b"/home/-rf");
/// assert!(result.is_err());
/// ```
pub fn validate_path(path: &[u8]) -> PathResult<()> {
    validate_path_with_max_len(path, DEFAULT_MAX_LEN)
}

/// Validates a full path with a custom maximum component length.
pub fn validate_path_with_max_len(path: &[u8], max_len: usize) -> PathResult<()> {
    let mut component_idx = 0;
    let mut start = 0;

    for (i, &byte) in path.iter().enumerate() {
        if byte == b'/' {
            // Skip empty components (leading/trailing/consecutive slashes)
            if i > start {
                let component = &path[start..i];
                validate_with_max_len(component, max_len)
                    .map_err(|e| PathError::new(component_idx, e))?;
                component_idx += 1;
            }
            start = i + 1;
        }
    }

    // Handle final component (if any)
    if start < path.len() {
        let component = &path[start..];
        validate_with_max_len(component, max_len).map_err(|e| PathError::new(component_idx, e))?;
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
        let b = byte as usize;
        let is_blocked = BLOCKED_ALWAYS[b]
            || (i == 0 && BLOCKED_INITIAL[b])
            || (i == last_idx && BLOCKED_FINAL[b]);

        if is_blocked {
            result.extend_from_slice(options.replacement);
        } else {
            result.push(byte);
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
        assert_eq!(validate(b""), Err(SafeNameError::Empty));
        assert!(!is_safe(""));
    }

    #[test]
    fn test_too_long() {
        let long_name = [b'a'; 256];
        assert_eq!(
            validate(&long_name),
            Err(SafeNameError::TooLong { len: 256, max: 255 })
        );

        // Exactly 255 should be fine
        let max_name = [b'a'; 255];
        assert!(validate(&max_name).is_ok());
    }

    #[test]
    fn test_control_characters() {
        // NUL at index 4
        assert_eq!(
            validate(b"file\x00name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );
        // Newline at index 4
        assert_eq!(
            validate(b"file\nname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x0A
            })
        );
        // Tab at index 4
        assert_eq!(
            validate(b"file\tname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x09
            })
        );
        // DEL at index 4
        assert_eq!(
            validate(b"file\x7Fname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x7F
            })
        );
    }

    #[test]
    fn test_leading_dash() {
        assert_eq!(
            validate(b"-rf"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'-'
            })
        );
        assert_eq!(
            validate(b"--help"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'-'
            })
        );
        // Dash in middle is fine
        assert!(is_safe("file-name"));
    }

    #[test]
    fn test_leading_tilde() {
        assert_eq!(
            validate(b"~user"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'~'
            })
        );
        // Tilde in middle is fine
        assert!(is_safe("file~backup"));
    }

    #[test]
    fn test_leading_space() {
        assert_eq!(
            validate(b" file"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b' '
            })
        );
    }

    #[test]
    fn test_trailing_space() {
        assert_eq!(
            validate(b"file "),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: b' '
            })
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
        assert_eq!(
            validate(b"file\xFFname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0xFF
            })
        );
    }

    #[test]
    #[cfg(feature = "block-colon")]
    fn test_colon_blocked() {
        assert_eq!(
            validate(b"file:name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: b':'
            })
        );
    }

    #[test]
    #[cfg(not(feature = "block-colon"))]
    fn test_colon_allowed() {
        assert!(is_safe("file:name"));
    }

    #[test]
    #[cfg(feature = "block-backslash")]
    fn test_backslash_blocked() {
        assert_eq!(
            validate(b"file\\name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: b'\\'
            })
        );
    }

    #[test]
    #[cfg(not(feature = "block-backslash"))]
    fn test_backslash_allowed() {
        assert!(is_safe("file\\name"));
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_invalid_utf8() {
        // Invalid UTF-8 sequence (continuation byte without leader) at index 4
        assert_eq!(
            validate(b"file\x80name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x80
            })
        );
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
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.index, 1);
        assert_eq!(
            err.error,
            SafeNameError::InvalidByte {
                index: 0,
                byte: b'-'
            }
        );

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

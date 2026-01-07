//! Filename validation and sanitization.

// Compile-time check: require-ascii and require-utf8 are mutually exclusive
#[cfg(all(feature = "require-ascii", feature = "require-utf8"))]
compile_error!(
    "Features `require-ascii` and `require-utf8` are mutually exclusive. \
     ASCII is a subset of UTF-8, so use only one."
);

use crate::constants::{DEFAULT_MAX_FILE_LEN, REPLACEMENT_CHAR, REPLACEMENT_UNDERSCORE};
use crate::error::{SafeNameError, SafeNameResult};
use crate::lookup::{BLOCKED_ALWAYS, BLOCKED_FINAL, BLOCKED_INITIAL};

/// Configuration for filename validation.
#[derive(Debug, Clone)]
pub struct FileValidationOptions {
    /// Maximum filename length (default: 255)
    pub max_len: usize,
    /// Allow trailing NUL bytes (default: false)
    ///
    /// When enabled, trailing NUL bytes are trimmed before validation.
    /// The effective filename is everything up to (but not including) the
    /// trailing NUL sequence. Embedded NULs (followed by non-NUL bytes)
    /// are still blocked.
    ///
    /// This is useful for validating fixed-stride null-padded strings
    /// from memory-mapped files or binary formats.
    pub allow_trailing_nul: bool,
}

impl Default for FileValidationOptions {
    fn default() -> Self {
        Self {
            max_len: DEFAULT_MAX_FILE_LEN,
            allow_trailing_nul: false,
        }
    }
}

/// Validates a filename component (what you'd get from `Path::file_name()`).
///
/// This performs a single pass over the bytes, checking position-dependent
/// rules and optionally validating UTF-8.
///
/// Accepts any type that can be referenced as bytes: `&[u8]`, `&str`, `String`,
/// `Vec<u8>`, `Path`, `OsStr`, etc.
///
/// # Errors
///
/// Returns [`SafeNameError`] if the filename violates any validation rule:
/// - [`InvalidLength`](SafeNameError::InvalidLength) if empty or exceeds max length
/// - [`InvalidByte`](SafeNameError::InvalidByte) if contains a blocked byte
///
/// # Example
///
/// ```
/// use safename::{validate_file, SafeNameError};
///
/// assert!(validate_file(b"safe_file.txt").is_ok());
/// assert!(validate_file("safe_file.txt").is_ok());
/// assert_eq!(validate_file(b""), Err(SafeNameError::InvalidLength { len: 0, max: 255 }));
/// assert_eq!(validate_file(b"-rf"), Err(SafeNameError::InvalidByte { index: 0, byte: b'-' }));
/// ```
pub fn validate_file(filename: impl AsRef<[u8]>) -> SafeNameResult<()> {
    validate_file_with_options(filename, &FileValidationOptions::default())
}

/// Validates a filename component with custom options.
///
/// # Errors
///
/// Returns [`SafeNameError`] if the filename violates any validation rule:
/// - [`InvalidLength`](SafeNameError::InvalidLength) if empty or exceeds max length
/// - [`InvalidByte`](SafeNameError::InvalidByte) if contains a blocked byte
pub fn validate_file_with_options(
    filename: impl AsRef<[u8]>,
    options: &FileValidationOptions,
) -> SafeNameResult<()> {
    let original = filename.as_ref();

    // Trim trailing NUL bytes if enabled
    let filename = if options.allow_trailing_nul {
        let end = original.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        &original[..end]
    } else {
        original
    };

    let len = filename.len();

    // Check length bounds (1..=max_len)
    if len == 0 || len > options.max_len {
        return Err(SafeNameError::InvalidLength {
            len,
            max: options.max_len,
        });
    }

    // Special case: "." and ".." are allowed
    if filename == b"." || filename == b".." {
        return Ok(());
    }

    // Single-byte filename: check against both initial and final rules
    if len == 1 {
        let byte = filename[0];
        let byte_index = byte as usize;
        if BLOCKED_ALWAYS[byte_index] || BLOCKED_INITIAL[byte_index] || BLOCKED_FINAL[byte_index] {
            return Err(SafeNameError::InvalidByte { index: 0, byte });
        }

        #[cfg(feature = "require-utf8")]
        if std::str::from_utf8(filename).is_err() {
            return Err(SafeNameError::InvalidByte {
                index: 0,
                byte: filename[0],
            });
        }

        #[cfg(feature = "require-ascii")]
        if byte >= 0x80 {
            return Err(SafeNameError::InvalidByte { index: 0, byte });
        }

        return Ok(());
    }

    // Multi-byte: check each position
    let last_idx = len - 1;
    for (idx, &byte) in filename.iter().enumerate() {
        let byte_index = byte as usize;
        let is_blocked = BLOCKED_ALWAYS[byte_index]
            || (idx == 0 && BLOCKED_INITIAL[byte_index])
            || (idx == last_idx && BLOCKED_FINAL[byte_index]);

        if is_blocked {
            return Err(SafeNameError::InvalidByte { index: idx, byte });
        }

        #[cfg(feature = "require-ascii")]
        if byte >= 0x80 {
            return Err(SafeNameError::InvalidByte { index: idx, byte });
        }
    }

    #[cfg(feature = "require-utf8")]
    {
        if let Err(e) = std::str::from_utf8(filename) {
            return Err(SafeNameError::InvalidByte {
                index: e.valid_up_to(),
                byte: filename[e.valid_up_to()],
            });
        }
    }

    Ok(())
}

/// Checks if a filename is safe according to all enabled validation rules.
///
/// Accepts any type that can be referenced as bytes: `&[u8]`, `&str`, `String`,
/// `Vec<u8>`, etc.
///
/// # Returns
///
/// * `true` if the filename passes all validation checks
/// * `false` if the filename violates any rule
///
/// # Example
///
/// ```
/// use safename::is_file_safe;
///
/// assert!(is_file_safe("normal_file.txt"));
/// assert!(is_file_safe(b"normal_file.txt"));
/// assert!(!is_file_safe("-dangerous"));
/// assert!(!is_file_safe(""));
/// ```
pub fn is_file_safe(filename: impl AsRef<[u8]>) -> bool {
    validate_file(filename).is_ok()
}

/// Configuration for filename sanitization.
#[derive(Debug, Clone)]
pub struct FileSanitizationOptions<'a> {
    /// Replacement bytes for invalid characters (default: `_`)
    pub replacement: &'a [u8],
    /// Maximum filename length (default: 255)
    pub max_len: usize,
}

impl Default for FileSanitizationOptions<'_> {
    fn default() -> Self {
        Self {
            replacement: REPLACEMENT_UNDERSCORE,
            max_len: DEFAULT_MAX_FILE_LEN,
        }
    }
}

impl FileSanitizationOptions<'_> {
    /// Create options using Unicode replacement character (U+FFFD).
    pub fn with_replacement_char() -> Self {
        Self {
            replacement: REPLACEMENT_CHAR,
            ..Default::default()
        }
    }
}

/// Sanitizes a filename by replacing invalid bytes with underscore.
///
/// Accepts any type that can be referenced as bytes: `&[u8]`, `&str`, `String`,
/// `Vec<u8>`, etc.
///
/// # Errors
///
/// Returns [`SafeNameError::InvalidLength`] if the sanitized result exceeds max length.
///
/// # Example
///
/// ```
/// use safename::sanitize_file;
///
/// // Leading dash replaced
/// assert_eq!(sanitize_file(b"-rf").unwrap(), b"_rf");
/// assert_eq!(sanitize_file("-rf").unwrap(), b"_rf");
///
/// // Control characters replaced
/// assert_eq!(sanitize_file(b"file\x00name").unwrap(), b"file_name");
///
/// // Valid filenames unchanged
/// assert_eq!(sanitize_file(b"normal.txt").unwrap(), b"normal.txt");
/// ```
pub fn sanitize_file(filename: impl AsRef<[u8]>) -> SafeNameResult<Vec<u8>> {
    sanitize_file_with_options(filename, &FileSanitizationOptions::default())
}

/// Sanitizes a filename with custom options.
///
/// # Errors
///
/// Returns [`SafeNameError::InvalidLength`] if the sanitized result exceeds max length.
///
/// # Example
///
/// ```
/// use safename::{sanitize_file_with_options, FileSanitizationOptions, REPLACEMENT_CHAR};
///
/// let opts = FileSanitizationOptions {
///     replacement: REPLACEMENT_CHAR,
///     ..Default::default()
/// };
///
/// // Leading dash replaced with U+FFFD
/// assert_eq!(sanitize_file_with_options(b"-rf", &opts).unwrap(), b"\xEF\xBF\xBDrf");
/// assert_eq!(sanitize_file_with_options("-rf", &opts).unwrap(), b"\xEF\xBF\xBDrf");
///
/// // Or use any custom replacement
/// let opts = FileSanitizationOptions {
///     replacement: b"X",
///     ..Default::default()
/// };
/// assert_eq!(sanitize_file_with_options(b"-rf", &opts).unwrap(), b"Xrf");
/// ```
pub fn sanitize_file_with_options(
    filename: impl AsRef<[u8]>,
    options: &FileSanitizationOptions<'_>,
) -> SafeNameResult<Vec<u8>> {
    let filename = filename.as_ref();

    // Handle empty input
    if filename.is_empty() {
        return Ok(options.replacement.to_vec());
    }

    // Special case: "." and ".." are always valid
    if filename == b"." || filename == b".." {
        return Ok(filename.to_vec());
    }

    let mut result = Vec::with_capacity(filename.len());
    let len = filename.len();
    let last_idx = len - 1;

    for (idx, &byte) in filename.iter().enumerate() {
        let byte_index = byte as usize;
        let is_blocked = BLOCKED_ALWAYS[byte_index]
            || (idx == 0 && BLOCKED_INITIAL[byte_index])
            || (idx == last_idx && BLOCKED_FINAL[byte_index]);

        // Check for non-ASCII bytes if required
        #[cfg(feature = "require-ascii")]
        let is_blocked = is_blocked || byte >= 0x80;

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
            result = replace_invalid_utf8(&result, options.replacement);
        }
    }

    // Check length
    if result.len() > options.max_len {
        return Err(SafeNameError::InvalidLength {
            len: result.len(),
            max: options.max_len,
        });
    }

    Ok(result)
}

/// Replaces invalid UTF-8 sequences with the given replacement bytes.
///
/// # Replacement Strategy
///
/// This function advances one byte at a time when encountering invalid sequences.
/// This is the safest approach as it avoids skipping potentially valid bytes that
/// follow an invalid byte. However, it means a sequence like `\xF0\x80\x80\x80`
/// (invalid 4-byte sequence) produces 4 replacement characters instead of 1.
///
/// This differs from `String::from_utf8_lossy` which replaces entire invalid
/// sequences with a single U+FFFD. Our approach is arguably more correct for
/// byte-level sanitization where each invalid byte should be explicitly handled.
#[cfg(feature = "require-utf8")]
fn replace_invalid_utf8(bytes: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        let byte = bytes[i];

        // Determine expected sequence length from first byte.
        // Valid UTF-8 start bytes and their sequence lengths:
        //   0x00-0x7F: 1-byte (ASCII)
        //   0xC2-0xDF: 2-byte (0xC0-0xC1 are overlong encodings, invalid)
        //   0xE0-0xEF: 3-byte
        //   0xF0-0xF4: 4-byte (0xF5-0xFF exceed Unicode range, invalid)
        // Invalid start bytes fall through to the default arm:
        //   0x80-0xBF: continuation bytes, invalid as start
        //   0xC0-0xC1: overlong encodings of ASCII
        //   0xF5-0xFF: would encode values > U+10FFFF
        let seq_len = match byte {
            0x00..=0x7F => 1,
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => {
                result.extend_from_slice(replacement);
                i += 1;
                continue;
            }
        };

        // Check if we have enough bytes for the expected sequence
        if i + seq_len > bytes.len() {
            // Truncated sequence at end of input
            result.extend_from_slice(replacement);
            i += 1;
            continue;
        }

        // Validate the complete sequence (checks continuation bytes and overlong forms)
        let seq = &bytes[i..i + seq_len];
        if std::str::from_utf8(seq).is_ok() {
            result.extend_from_slice(seq);
            i += seq_len;
        } else {
            // Invalid sequence (bad continuation bytes, overlong, or surrogate)
            // Advance only one byte to avoid skipping potentially valid bytes
            result.extend_from_slice(replacement);
            i += 1;
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_filenames() {
        assert!(is_file_safe("file.txt"));
        assert!(is_file_safe("my_document.pdf"));
        assert!(is_file_safe("image-001.png"));
        assert!(is_file_safe("CamelCase"));
        assert!(is_file_safe("file.with.dots"));
        #[cfg(not(feature = "require-ascii"))]
        assert!(is_file_safe("unicode_αβγ.txt"));
        assert!(is_file_safe(".hidden"));
        assert!(is_file_safe("..dotdot"));
    }

    #[test]
    fn test_special_dotfiles() {
        assert!(is_file_safe("."));
        assert!(is_file_safe(".."));
    }

    #[test]
    fn test_empty_filename() {
        assert_eq!(
            validate_file(b""),
            Err(SafeNameError::InvalidLength { len: 0, max: 255 })
        );
        assert!(!is_file_safe(""));
    }

    #[test]
    fn test_too_long() {
        let long_name = [b'a'; 300];
        assert_eq!(
            validate_file(long_name),
            Err(SafeNameError::InvalidLength { len: 300, max: 255 })
        );

        let max_name = [b'a'; 255];
        assert!(validate_file(max_name).is_ok());
    }

    #[test]
    fn test_control_characters() {
        assert_eq!(
            validate_file(b"file\x00name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );
        assert_eq!(
            validate_file(b"file\nname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x0A
            })
        );
        assert_eq!(
            validate_file(b"file\tname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x09
            })
        );
        assert_eq!(
            validate_file(b"file\x7Fname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x7F
            })
        );
    }

    #[test]
    fn test_forward_slash_blocked() {
        // Forward slash is the path separator and cannot appear in filenames
        assert_eq!(
            validate_file(b"foo/bar"),
            Err(SafeNameError::InvalidByte {
                index: 3,
                byte: b'/'
            })
        );
        assert_eq!(
            validate_file(b"/leading"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'/'
            })
        );
    }

    #[test]
    fn test_leading_dash() {
        assert_eq!(
            validate_file(b"-rf"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'-'
            })
        );
        assert_eq!(
            validate_file(b"--help"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'-'
            })
        );
        assert!(is_file_safe("file-name"));
    }

    #[test]
    fn test_leading_tilde() {
        assert_eq!(
            validate_file(b"~user"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'~'
            })
        );
        assert!(is_file_safe("file~backup"));
    }

    #[test]
    fn test_leading_space() {
        assert_eq!(
            validate_file(b" file"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b' '
            })
        );
    }

    #[test]
    fn test_trailing_space() {
        assert_eq!(
            validate_file(b"file "),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: b' '
            })
        );
        #[cfg(not(feature = "block-space"))]
        assert!(is_file_safe("file name"));
        #[cfg(feature = "block-space")]
        assert!(!is_file_safe("file name"));
    }

    #[test]
    fn test_single_char() {
        assert!(validate_file(b" ").is_err());
        assert!(validate_file(b"-").is_err());
        assert!(validate_file(b"a").is_ok());
    }

    #[test]
    fn test_0xff() {
        assert_eq!(
            validate_file(b"file\xFFname"),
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
            validate_file(b"file:name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: b':'
            })
        );
    }

    #[test]
    #[cfg(not(feature = "block-colon"))]
    fn test_colon_allowed() {
        assert!(is_file_safe("file:name"));
    }

    #[test]
    #[cfg(feature = "block-backslash")]
    fn test_backslash_blocked() {
        assert_eq!(
            validate_file(b"file\\name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: b'\\'
            })
        );
    }

    #[test]
    #[cfg(not(feature = "block-backslash"))]
    fn test_backslash_allowed() {
        assert!(is_file_safe("file\\name"));
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_invalid_utf8() {
        assert_eq!(
            validate_file(b"file\x80name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x80
            })
        );
        assert!(is_file_safe("valid_utf8_αβγ"));
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_sanitize_invalid_utf8_uses_custom_replacement() {
        let result = sanitize_file(b"file\x80name").unwrap();
        assert_eq!(result, b"file_name");

        let opts = FileSanitizationOptions {
            replacement: b"X",
            ..Default::default()
        };
        let result = sanitize_file_with_options(b"file\x80name", &opts).unwrap();
        assert_eq!(result, b"fileXname");
    }

    #[test]
    #[cfg(feature = "require-ascii")]
    fn test_non_ascii_rejected() {
        // High bytes (>= 0x80) are rejected
        assert_eq!(
            validate_file(b"file\x80name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x80
            })
        );
        assert_eq!(
            validate_file(b"\xFFstart"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: 0xFF
            })
        );
        // Valid UTF-8 non-ASCII is also rejected
        assert!(!is_file_safe("unicode_αβγ.txt"));
        // Pure ASCII is fine
        assert!(is_file_safe("ascii_only.txt"));
    }

    #[test]
    #[cfg(feature = "require-ascii")]
    fn test_sanitize_non_ascii() {
        // Non-ASCII bytes are replaced
        let result = sanitize_file(b"file\x80name").unwrap();
        assert_eq!(result, b"file_name");

        // UTF-8 encoded non-ASCII (α = 0xCE 0xB1) gets each byte replaced
        let result = sanitize_file("fileαname".as_bytes()).unwrap();
        assert_eq!(result, b"file__name"); // α is 2 bytes

        let opts = FileSanitizationOptions {
            replacement: b"X",
            ..Default::default()
        };
        let result = sanitize_file_with_options(b"file\x80name", &opts).unwrap();
        assert_eq!(result, b"fileXname");
    }

    #[test]
    fn test_sanitize_empty() {
        assert_eq!(sanitize_file(b"").unwrap(), b"_");
    }

    #[test]
    fn test_sanitize_valid_unchanged() {
        assert_eq!(sanitize_file(b"normal.txt").unwrap(), b"normal.txt");
        assert_eq!(sanitize_file(b"file-name").unwrap(), b"file-name");
        assert_eq!(sanitize_file(b".hidden").unwrap(), b".hidden");
    }

    #[test]
    fn test_sanitize_replaces_slash() {
        // sanitize_file() is for single filename components, not paths.
        // Forward slash is blocked (it's the path separator).
        // Use sanitize_path() for full paths.
        assert_eq!(sanitize_file(b"/hello/a.txt").unwrap(), b"_hello_a.txt");
        assert_eq!(sanitize_file(b"foo/bar").unwrap(), b"foo_bar");
    }

    #[test]
    fn test_sanitize_dot_dotdot() {
        assert_eq!(sanitize_file(b".").unwrap(), b".");
        assert_eq!(sanitize_file(b"..").unwrap(), b"..");
    }

    #[test]
    fn test_sanitize_leading_dash() {
        assert_eq!(sanitize_file(b"-rf").unwrap(), b"_rf");
        assert!(validate_file(sanitize_file(b"-rf").unwrap()).is_ok());
    }

    #[test]
    fn test_sanitize_leading_tilde() {
        assert_eq!(sanitize_file(b"~user").unwrap(), b"_user");
        assert!(validate_file(sanitize_file(b"~user").unwrap()).is_ok());
    }

    #[test]
    fn test_sanitize_leading_space() {
        assert_eq!(sanitize_file(b" file").unwrap(), b"_file");
        assert!(validate_file(sanitize_file(b" file").unwrap()).is_ok());
    }

    #[test]
    fn test_sanitize_trailing_space() {
        assert_eq!(sanitize_file(b"file ").unwrap(), b"file_");
        assert!(validate_file(sanitize_file(b"file ").unwrap()).is_ok());
    }

    #[test]
    fn test_sanitize_control_char() {
        assert_eq!(sanitize_file(b"file\x00name").unwrap(), b"file_name");
        assert!(validate_file(sanitize_file(b"file\x00name").unwrap()).is_ok());
    }

    #[test]
    fn test_sanitize_with_replacement_char() {
        let opts = FileSanitizationOptions::with_replacement_char();
        assert_eq!(
            sanitize_file_with_options(b"-rf", &opts).unwrap(),
            b"\xEF\xBF\xBDrf"
        );
        assert_eq!(
            sanitize_file_with_options(b"file ", &opts).unwrap(),
            b"file\xEF\xBF\xBD"
        );
    }

    #[test]
    fn test_sanitize_too_long_returns_error() {
        let long_name = [b'a'; 300];
        let result = sanitize_file(long_name);
        assert_eq!(
            result,
            Err(SafeNameError::InvalidLength { len: 300, max: 255 })
        );
    }

    #[test]
    fn test_sanitize_result_validates() {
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
            if let Ok(result) = sanitize_file(input) {
                assert!(
                    validate_file(&result).is_ok(),
                    "sanitize_file({:?}) = {:?} failed validation",
                    input,
                    result
                );
            }
        }
    }

    #[test]
    fn test_asref_accepts_various_types() {
        // &str
        assert!(is_file_safe("file.txt"));
        // &[u8]
        assert!(is_file_safe(b"file.txt"));
        // String
        assert!(is_file_safe(String::from("file.txt")));
        // Vec<u8>
        assert!(is_file_safe(vec![b'f', b'i', b'l', b'e']));
    }

    #[test]
    fn test_trailing_nul_disabled_by_default() {
        // NUL is blocked by default
        assert_eq!(
            validate_file(b"file\x00"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );
    }

    #[test]
    fn test_trailing_nul_enabled() {
        let opts = FileValidationOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // Valid: filename with trailing NULs
        assert!(validate_file_with_options(b"file\x00", &opts).is_ok());
        assert!(validate_file_with_options(b"file\x00\x00\x00", &opts).is_ok());
        assert!(validate_file_with_options(b"a\x00", &opts).is_ok());

        // Valid: no NUL bytes at all
        assert!(validate_file_with_options(b"file.txt", &opts).is_ok());
    }

    #[test]
    fn test_trailing_nul_embedded_nul_still_blocked() {
        let opts = FileValidationOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // Embedded NUL (non-trailing) still blocked
        assert_eq!(
            validate_file_with_options(b"file\x00z", &opts),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );
    }

    #[test]
    fn test_trailing_nul_empty_effective_name() {
        let opts = FileValidationOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // Empty effective name (just NULs)
        assert_eq!(
            validate_file_with_options(b"\x00", &opts),
            Err(SafeNameError::InvalidLength { len: 0, max: 255 })
        );
        assert_eq!(
            validate_file_with_options(b"\x00\x00\x00", &opts),
            Err(SafeNameError::InvalidLength { len: 0, max: 255 })
        );
    }

    #[test]
    fn test_trailing_nul_length_check() {
        let opts = FileValidationOptions {
            max_len: 5,
            allow_trailing_nul: true,
        };

        // Effective length is under limit
        assert!(validate_file_with_options(b"file\x00\x00\x00", &opts).is_ok());

        // Effective length exceeds limit
        assert_eq!(
            validate_file_with_options(b"toolong\x00", &opts),
            Err(SafeNameError::InvalidLength { len: 7, max: 5 })
        );
    }

    #[test]
    fn test_trailing_nul_validation_still_applies() {
        let opts = FileValidationOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // Leading dash still blocked (effective name is "-rf")
        assert_eq!(
            validate_file_with_options(b"-rf\x00", &opts),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'-'
            })
        );

        // Trailing space still blocked (effective last char is space)
        assert_eq!(
            validate_file_with_options(b"file \x00", &opts),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: b' '
            })
        );
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_single_byte_non_ascii_utf8_error() {
        // A single non-ASCII byte is invalid UTF-8
        assert_eq!(
            validate_file(b"\x80"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: 0x80
            })
        );
        assert_eq!(
            validate_file(b"\xFF"),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: 0xFF
            })
        );
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_sanitize_multibyte_utf8_sequences() {
        // Valid 2-byte sequence (ñ = 0xC3 0xB1) should be preserved
        let result = sanitize_file("señor".as_bytes()).unwrap();
        assert_eq!(result, "señor".as_bytes());

        // Valid 3-byte sequence (€ = 0xE2 0x82 0xAC) should be preserved
        let result = sanitize_file("100€".as_bytes()).unwrap();
        assert_eq!(result, "100€".as_bytes());

        // Valid 4-byte sequence (😀 = 0xF0 0x9F 0x98 0x80) should be preserved
        let result = sanitize_file("hi😀".as_bytes()).unwrap();
        assert_eq!(result, "hi😀".as_bytes());
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_sanitize_truncated_utf8_sequences() {
        // Truncated 2-byte sequence: 0xC3 alone (should be followed by 0x80-0xBF)
        let result = sanitize_file(b"file\xC3").unwrap();
        assert_eq!(result, b"file_");

        // Truncated 3-byte sequence: 0xE2 0x82 (missing third byte)
        let result = sanitize_file(b"file\xE2\x82").unwrap();
        assert_eq!(result, b"file__");

        // Truncated 4-byte sequence: 0xF0 0x9F 0x98 (missing fourth byte)
        let result = sanitize_file(b"file\xF0\x9F\x98").unwrap();
        assert_eq!(result, b"file___");
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_sanitize_invalid_continuation_bytes() {
        // 2-byte start (0xC3) followed by invalid continuation (0x00 instead of 0x80-0xBF)
        let result = sanitize_file(b"file\xC3\x00name").unwrap();
        // 0xC3 becomes _, 0x00 becomes _ (control char)
        assert_eq!(result, b"file__name");

        // 3-byte start with wrong continuation
        let result = sanitize_file(b"a\xE2\x82\x00b").unwrap();
        // Each invalid byte gets replaced
        assert_eq!(result, b"a___b");

        // 4-byte start with ASCII instead of continuation
        let result = sanitize_file(b"a\xF0\x9F\x98Xb").unwrap();
        // 0xF0 invalid (no valid continuation), then 0x9F invalid, 0x98 invalid, X valid
        assert_eq!(result, b"a___Xb");
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_sanitize_overlong_utf8_encodings() {
        // Overlong encoding of '/' (0x2F) as 2-byte: 0xC0 0xAF
        // 0xC0 and 0xC1 are always invalid (overlong ASCII)
        let result = sanitize_file(b"file\xC0\xAFname").unwrap();
        assert_eq!(result, b"file__name");

        // 0xC1 is also invalid
        let result = sanitize_file(b"file\xC1\x80name").unwrap();
        assert_eq!(result, b"file__name");
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Any sanitized output must pass validation
        #[test]
        fn sanitized_output_is_always_valid(input in prop::collection::vec(any::<u8>(), 0..256)) {
            if let Ok(sanitized) = sanitize_file(&input) {
                prop_assert!(
                    validate_file(&sanitized).is_ok(),
                    "sanitize_file({:?}) = {:?} failed validation",
                    input, sanitized
                );
            }
        }

        /// Valid filenames should remain unchanged after sanitization
        #[test]
        fn valid_filenames_unchanged(input in "[a-zA-Z0-9._][a-zA-Z0-9._-]{0,50}") {
            let bytes = input.as_bytes();
            if validate_file(bytes).is_ok() {
                let sanitized = sanitize_file(bytes).unwrap();
                prop_assert_eq!(
                    sanitized.as_slice(), bytes,
                    "Valid filename was modified by sanitization"
                );
            }
        }

        /// Control characters (0x00-0x1F, 0x7F) are always blocked
        #[test]
        fn control_chars_always_blocked(
            prefix in "[a-z]{1,5}",
            ctrl in 0u8..=0x1F,
            suffix in "[a-z]{1,5}"
        ) {
            let mut input = prefix.into_bytes();
            input.push(ctrl);
            input.extend_from_slice(suffix.as_bytes());

            let result = validate_file(&input);
            prop_assert!(result.is_err(), "Control char 0x{:02X} was not blocked", ctrl);
        }

        /// DEL (0x7F) is always blocked
        #[test]
        fn del_always_blocked(
            prefix in "[a-z]{1,5}",
            suffix in "[a-z]{1,5}"
        ) {
            let mut input = prefix.into_bytes();
            input.push(0x7F);
            input.extend_from_slice(suffix.as_bytes());

            let result = validate_file(&input);
            prop_assert!(result.is_err(), "DEL (0x7F) was not blocked");
        }

        /// 0xFF is always blocked
        #[test]
        fn byte_ff_always_blocked(
            prefix in "[a-z]{1,5}",
            suffix in "[a-z]{1,5}"
        ) {
            let mut input = prefix.into_bytes();
            input.push(0xFF);
            input.extend_from_slice(suffix.as_bytes());

            let result = validate_file(&input);
            prop_assert!(result.is_err(), "0xFF was not blocked");
        }

        /// Forward slash is always blocked (path separator)
        #[test]
        fn slash_always_blocked(
            prefix in "[a-z]{1,5}",
            suffix in "[a-z]{1,5}"
        ) {
            let mut input = prefix.into_bytes();
            input.push(b'/');
            input.extend_from_slice(suffix.as_bytes());

            let result = validate_file(&input);
            prop_assert!(result.is_err(), "Forward slash was not blocked");
        }

        /// Leading dash is blocked
        #[test]
        fn leading_dash_blocked(suffix in "[a-z]{1,10}") {
            let input = format!("-{}", suffix);
            let result = validate_file(input.as_bytes());
            prop_assert!(result.is_err(), "Leading dash was not blocked");
        }

        /// Leading tilde is blocked
        #[test]
        fn leading_tilde_blocked(suffix in "[a-z]{1,10}") {
            let input = format!("~{}", suffix);
            let result = validate_file(input.as_bytes());
            prop_assert!(result.is_err(), "Leading tilde was not blocked");
        }

        /// Leading space is blocked
        #[test]
        fn leading_space_blocked(suffix in "[a-z]{1,10}") {
            let input = format!(" {}", suffix);
            let result = validate_file(input.as_bytes());
            prop_assert!(result.is_err(), "Leading space was not blocked");
        }

        /// Trailing space is blocked
        #[test]
        fn trailing_space_blocked(prefix in "[a-z]{1,10}") {
            let input = format!("{} ", prefix);
            let result = validate_file(input.as_bytes());
            prop_assert!(result.is_err(), "Trailing space was not blocked");
        }

        /// Empty filename is invalid
        #[test]
        fn empty_always_invalid(_dummy in Just(())) {
            prop_assert!(validate_file(b"").is_err());
        }

        /// Dot and dotdot are always valid
        #[test]
        fn dot_dotdot_always_valid(_dummy in Just(())) {
            prop_assert!(validate_file(b".").is_ok());
            prop_assert!(validate_file(b"..").is_ok());
        }

        /// Filenames exceeding max length are rejected
        #[test]
        fn length_limit_enforced(len in 256usize..512) {
            let input = vec![b'a'; len];
            let result = validate_file(&input);
            prop_assert!(result.is_err(), "Filename of length {} was not rejected", len);
        }

        /// Filenames at max length (255) are accepted
        #[test]
        fn max_length_accepted(_dummy in Just(())) {
            let input = vec![b'a'; 255];
            prop_assert!(validate_file(&input).is_ok());
        }

        /// ASCII alphanumeric filenames are always valid
        #[test]
        fn alphanumeric_always_valid(input in "[a-zA-Z0-9]{1,100}") {
            prop_assert!(
                validate_file(input.as_bytes()).is_ok(),
                "Alphanumeric filename {:?} was rejected",
                input
            );
        }

        /// Dash in middle is allowed
        #[test]
        fn dash_in_middle_allowed(
            prefix in "[a-z]{1,5}",
            suffix in "[a-z]{1,5}"
        ) {
            let input = format!("{}-{}", prefix, suffix);
            prop_assert!(
                validate_file(input.as_bytes()).is_ok(),
                "Dash in middle was blocked: {:?}",
                input
            );
        }

        /// Tilde in middle is allowed
        #[test]
        fn tilde_in_middle_allowed(
            prefix in "[a-z]{1,5}",
            suffix in "[a-z]{1,5}"
        ) {
            let input = format!("{}~{}", prefix, suffix);
            prop_assert!(
                validate_file(input.as_bytes()).is_ok(),
                "Tilde in middle was blocked: {:?}",
                input
            );
        }
    }
}

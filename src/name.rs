//! Filename validation and sanitization.

use crate::constants::{
    DEFAULT_MAX_LEN, MAX_EXTENSION_LEN, REPLACEMENT_CHAR, REPLACEMENT_UNDERSCORE,
};
use crate::error::{SafeNameError, SafeNameResult};
use crate::lookup::{BLOCKED_ALWAYS, BLOCKED_FINAL, BLOCKED_INITIAL};

/// Configuration for filename validation.
#[derive(Debug, Clone)]
pub struct ValidateOptions {
    /// Maximum filename length (default: 255)
    pub max_len: usize,
    /// Allow trailing NUL bytes (default: false)
    ///
    /// When enabled, trailing NUL bytes are trimmed before validation.
    /// The effective filename is everything up to (but not including) the
    /// trailing NUL sequence. Embedded NULs (followed by non-NUL bytes)
    /// are still blocked.
    pub allow_trailing_nul: bool,
}

/// Implement `Default` for `ValidateOptions`.
impl Default for ValidateOptions {
    fn default() -> Self {
        Self {
            max_len: DEFAULT_MAX_LEN,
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
/// use safename::{validate, SafeNameError};
///
/// assert!(validate(b"safe_file.txt").is_ok());
/// assert!(validate("safe_file.txt").is_ok());
/// assert_eq!(validate(b""), Err(SafeNameError::InvalidLength { len: 0, max: 255 }));
/// assert_eq!(validate(b"-rf"), Err(SafeNameError::InvalidByte { index: 0, byte: b'-' }));
/// ```
pub fn validate(filename: impl AsRef<[u8]>) -> SafeNameResult<()> {
    validate_with_options(filename, &ValidateOptions::default())
}

/// Validates a filename component with custom options.
///
/// # Errors
///
/// Returns [`SafeNameError`] if the filename violates any validation rule:
/// - [`InvalidLength`](SafeNameError::InvalidLength) if empty or exceeds max length
/// - [`InvalidByte`](SafeNameError::InvalidByte) if contains a blocked byte
pub fn validate_with_options(
    filename: impl AsRef<[u8]>,
    options: &ValidateOptions,
) -> SafeNameResult<()> {
    let original_filename = filename.as_ref();

    // Trim trailing NUL bytes if enabled.
    let filename = if options.allow_trailing_nul {
        let end = original_filename
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |idx| idx + 1);
        &original_filename[..end]
    } else {
        original_filename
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
        let byte_idx = byte as usize;

        if BLOCKED_ALWAYS[byte_idx] || BLOCKED_INITIAL[byte_idx] || BLOCKED_FINAL[byte_idx] {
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

    for (idx, &byte) in filename.iter().enumerate() {
        let byte_idx = byte as usize;
        let is_blocked = BLOCKED_ALWAYS[byte_idx]
            || (idx == 0 && BLOCKED_INITIAL[byte_idx])
            || (idx == last_idx && BLOCKED_FINAL[byte_idx]);
        if is_blocked {
            return Err(SafeNameError::InvalidByte { index: idx, byte });
        }
    }

    // Check UTF-8 validity at the end
    #[cfg(feature = "require-utf8")]
    if let Err(err) = std::str::from_utf8(filename) {
        let index = err.valid_up_to();
        let byte = filename[index];
        return Err(SafeNameError::InvalidByte { index, byte });
    }

    Ok(())
}

/// Checks if a filename is safe according to all enabled validation rules.
///
/// This is a convenience function that returns a simple boolean.
/// Use [`validate`] if you need detailed error information.
///
/// Accepts any type that can be referenced as bytes: `&[u8]`, `&str`, `String`,
/// `Vec<u8>`, etc.
///
/// # Arguments
///
/// * `filename` - The filename to check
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
/// assert!(is_safe(b"normal_file.txt"));
/// assert!(!is_safe("-dangerous"));
/// assert!(!is_safe(""));
/// ```
pub fn is_safe(filename: impl AsRef<[u8]>) -> bool {
    validate(filename).is_ok()
}

/// Configuration for filename sanitization.
#[derive(Debug, Clone)]
pub struct SanitizeOptions<'a> {
    /// Replacement bytes for invalid characters (default: `_`)
    pub replacement: &'a [u8],
    /// Maximum filename length (default: 255)
    pub max_len: usize,
    /// Preserve file extension when truncating (default: true)
    pub preserve_extension: bool,
}

impl Default for SanitizeOptions<'_> {
    fn default() -> Self {
        Self {
            replacement: REPLACEMENT_UNDERSCORE,
            max_len: DEFAULT_MAX_LEN,
            preserve_extension: true,
        }
    }
}

impl SanitizeOptions<'_> {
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
/// Returns a valid filename that will pass [`validate`]. If the input is empty,
/// returns the replacement character.
///
/// Accepts any type that can be referenced as bytes: `&[u8]`, `&str`, `String`,
/// `Vec<u8>`, etc.
///
/// # Example
///
/// ```
/// use safename::sanitize;
///
/// // Leading dash replaced
/// assert_eq!(sanitize(b"-rf"), b"_rf");
/// assert_eq!(sanitize("-rf"), b"_rf");
///
/// // Control characters replaced
/// assert_eq!(sanitize(b"file\x00name"), b"file_name");
///
/// // Valid filenames unchanged
/// assert_eq!(sanitize(b"normal.txt"), b"normal.txt");
/// ```
pub fn sanitize(filename: impl AsRef<[u8]>) -> Vec<u8> {
    sanitize_with_options(filename, &SanitizeOptions::default())
}

/// Sanitizes a filename with custom options.
///
/// # Example
///
/// ```
/// use safename::{sanitize_with_options, SanitizeOptions, REPLACEMENT_CHAR};
///
/// let opts = SanitizeOptions {
///     replacement: REPLACEMENT_CHAR,
///     ..Default::default()
/// };
///
/// // Leading dash replaced with U+FFFD
/// assert_eq!(sanitize_with_options(b"-rf", &opts), b"\xEF\xBF\xBDrf");
/// assert_eq!(sanitize_with_options("-rf", &opts), b"\xEF\xBF\xBDrf");
///
/// // Or use any custom replacement
/// let opts = SanitizeOptions {
///     replacement: b"X",
///     ..Default::default()
/// };
/// assert_eq!(sanitize_with_options(b"-rf", &opts), b"Xrf");
/// ```
pub fn sanitize_with_options(filename: impl AsRef<[u8]>, options: &SanitizeOptions<'_>) -> Vec<u8> {
    let filename = filename.as_ref();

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

    for (idx, &byte) in filename.iter().enumerate() {
        let byte_index = byte as usize;
        let is_blocked = BLOCKED_ALWAYS[byte_index]
            || (idx == 0 && BLOCKED_INITIAL[byte_index])
            || (idx == last_idx && BLOCKED_FINAL[byte_index]);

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

    // Truncate if needed
    if result.len() > options.max_len {
        result =
            truncate_preserving_extension(&result, options.max_len, options.preserve_extension);
    }

    result
}

/// Truncates a filename to max_len, optionally preserving the file extension.
/// Ensures truncation doesn't split multi-byte UTF-8 characters.
fn truncate_preserving_extension(name: &[u8], max_len: usize, preserve_ext: bool) -> Vec<u8> {
    if name.len() <= max_len {
        return name.to_vec();
    }

    if !preserve_ext {
        let end = find_utf8_boundary(name, max_len);
        return name[..end].to_vec();
    }

    // Find last '.' for extension
    if let Some(dot_pos) = name.iter().rposition(|&b| b == b'.') {
        let ext_len = name.len() - dot_pos;
        // Only preserve if extension is reasonable and there's actually a basename
        if ext_len <= MAX_EXTENSION_LEN && dot_pos > 0 {
            let base_max = max_len.saturating_sub(ext_len);
            if base_max > 0 {
                let base_len = find_utf8_boundary(name, base_max);
                if base_len > 0 {
                    let mut result = name[..base_len].to_vec();
                    result.extend_from_slice(&name[dot_pos..]);
                    return result;
                }
            }
        }
    }

    // Fallback: simple truncation with UTF-8 boundary
    let end = find_utf8_boundary(name, max_len);
    name[..end].to_vec()
}

/// Finds the largest valid UTF-8 boundary at or before `max_pos`.
/// Returns a position that won't split a multi-byte UTF-8 character.
fn find_utf8_boundary(bytes: &[u8], max_pos: usize) -> usize {
    let pos = max_pos.min(bytes.len());
    if pos == 0 {
        return 0;
    }

    // Walk back from pos to find a non-continuation byte
    // UTF-8 continuation bytes are 0x80..=0xBF (10xxxxxx)
    let mut end = pos;
    while end > 0 && (bytes[end - 1] & 0xC0) == 0x80 {
        end -= 1;
    }

    // Now end points after a non-continuation byte, but we may have
    // stopped at the start of an incomplete sequence. Check if valid.
    if end > 0 {
        // Check if the byte at end-1 starts a sequence that extends past pos
        let start_byte = bytes[end - 1];
        let expected_len = match start_byte {
            0x00..=0x7F => 1,
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => 1, // Invalid start byte, treat as single
        };
        if end - 1 + expected_len > pos {
            // This character would extend past our limit, exclude it
            end -= 1;
        }
    }

    end
}

/// Replaces invalid UTF-8 sequences with the given replacement bytes.
#[cfg(feature = "require-utf8")]
fn replace_invalid_utf8(bytes: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        let byte = bytes[i];

        // Determine expected sequence length from first byte
        let seq_len = match byte {
            0x00..=0x7F => 1,
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => {
                // Invalid start byte (0x80-0xBF, 0xC0-0xC1, 0xF5-0xFF)
                result.extend_from_slice(replacement);
                i += 1;
                continue;
            }
        };

        // Check if we have enough bytes
        if i + seq_len > bytes.len() {
            result.extend_from_slice(replacement);
            i += 1;
            continue;
        }

        // Validate the sequence
        let seq = &bytes[i..i + seq_len];
        if std::str::from_utf8(seq).is_ok() {
            result.extend_from_slice(seq);
            i += seq_len;
        } else {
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
        assert!(is_safe("."));
        assert!(is_safe(".."));
    }

    #[test]
    fn test_empty_filename() {
        assert_eq!(
            validate(b""),
            Err(SafeNameError::InvalidLength { len: 0, max: 255 })
        );
        assert!(!is_safe(""));
    }

    #[test]
    fn test_too_long() {
        let long_name = [b'a'; 256];
        assert_eq!(
            validate(long_name),
            Err(SafeNameError::InvalidLength { len: 256, max: 255 })
        );

        let max_name = [b'a'; 255];
        assert!(validate(max_name).is_ok());
    }

    #[test]
    fn test_control_characters() {
        assert_eq!(
            validate(b"file\x00name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );
        assert_eq!(
            validate(b"file\nname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x0A
            })
        );
        assert_eq!(
            validate(b"file\tname"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x09
            })
        );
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
        assert!(is_safe("file name"));
    }

    #[test]
    fn test_single_char() {
        assert!(validate(b" ").is_err());
        assert!(validate(b"-").is_err());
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
        assert_eq!(
            validate(b"file\x80name"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x80
            })
        );
        assert!(is_safe("valid_utf8_αβγ"));
    }

    #[test]
    #[cfg(feature = "require-utf8")]
    fn test_sanitize_invalid_utf8_uses_custom_replacement() {
        // Default replacement is underscore
        let result = sanitize(b"file\x80name");
        assert_eq!(result, b"file_name");

        // Custom replacement
        let opts = SanitizeOptions {
            replacement: b"X",
            ..Default::default()
        };
        let result = sanitize_with_options(b"file\x80name", &opts);
        assert_eq!(result, b"fileXname");
    }

    #[test]
    fn test_sanitize_empty() {
        assert_eq!(sanitize(b""), b"_");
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
        assert_eq!(sanitize(b"-rf"), b"_rf");
        assert!(validate(sanitize(b"-rf")).is_ok());
    }

    #[test]
    fn test_sanitize_leading_tilde() {
        assert_eq!(sanitize(b"~user"), b"_user");
        assert!(validate(sanitize(b"~user")).is_ok());
    }

    #[test]
    fn test_sanitize_leading_space() {
        assert_eq!(sanitize(b" file"), b"_file");
        assert!(validate(sanitize(b" file")).is_ok());
    }

    #[test]
    fn test_sanitize_trailing_space() {
        assert_eq!(sanitize(b"file "), b"file_");
        assert!(validate(sanitize(b"file ")).is_ok());
    }

    #[test]
    fn test_sanitize_control_char() {
        assert_eq!(sanitize(b"file\x00name"), b"file_name");
        assert!(validate(sanitize(b"file\x00name")).is_ok());
    }

    #[test]
    fn test_sanitize_with_replacement_char() {
        let opts = SanitizeOptions::with_replacement_char();
        assert_eq!(sanitize_with_options(b"-rf", &opts), b"\xEF\xBF\xBDrf");
        assert_eq!(sanitize_with_options(b"file ", &opts), b"file\xEF\xBF\xBD");
    }

    #[test]
    fn test_sanitize_truncation() {
        let long_name = [b'a'; 300];
        let result = sanitize(long_name);
        assert_eq!(result.len(), DEFAULT_MAX_LEN);
        assert!(validate(&result).is_ok());
    }

    #[test]
    fn test_sanitize_truncation_preserves_extension() {
        let mut long_name = vec![b'a'; 260];
        long_name.extend_from_slice(b".txt");
        let result = sanitize(long_name);
        assert_eq!(result.len(), DEFAULT_MAX_LEN);
        assert!(result.ends_with(b".txt"));
        assert!(validate(&result).is_ok());
    }

    #[test]
    fn test_truncate_does_not_split_utf8() {
        let opts = SanitizeOptions {
            max_len: 10,
            ..Default::default()
        };

        // "aaaa你好" = 4 bytes + 3 bytes + 3 bytes = 10 bytes exactly, should fit
        let input = "aaaa你好";
        assert_eq!(input.len(), 10);
        let result = sanitize_with_options(input, &opts);
        assert_eq!(result.len(), 10);
        assert!(std::str::from_utf8(&result).is_ok());

        // "aaaaa你好" = 5 bytes + 3 bytes + 3 bytes = 11 bytes, needs truncation
        // Should truncate to "aaaaa你" (8 bytes) not split the 好 character
        let input = "aaaaa你好";
        assert_eq!(input.len(), 11);
        let result = sanitize_with_options(input, &opts);
        assert!(
            std::str::from_utf8(&result).is_ok(),
            "truncation split a UTF-8 character: {:?}",
            result
        );
        assert!(result.len() <= 10);
    }

    #[test]
    fn test_truncate_preserves_extension_without_splitting_utf8() {
        let opts = SanitizeOptions {
            max_len: 15,
            preserve_extension: true,
            ..Default::default()
        };

        // "你好你好你.txt" = 12 bytes + 4 bytes = 16 bytes, needs truncation
        // Should not split a UTF-8 char when making room for extension
        let input = "你好你好你.txt";
        assert_eq!(input.len(), 19);
        let result = sanitize_with_options(input, &opts);
        assert!(
            std::str::from_utf8(&result).is_ok(),
            "truncation split a UTF-8 character: {:?}",
            result
        );
        assert!(result.ends_with(b".txt"));
        assert!(result.len() <= 15);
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
            let result = sanitize(input);
            assert!(
                validate(&result).is_ok(),
                "sanitize({:?}) = {:?} failed validation",
                input,
                result
            );
        }
    }

    #[test]
    fn test_asref_accepts_various_types() {
        // &str
        assert!(is_safe("file.txt"));
        // &[u8]
        assert!(is_safe(b"file.txt"));
        // String
        assert!(is_safe(String::from("file.txt")));
        // Vec<u8>
        assert!(is_safe(vec![b'f', b'i', b'l', b'e']));
    }

    #[test]
    fn test_trailing_nul_disabled_by_default() {
        // NUL is blocked by default
        assert_eq!(
            validate(b"file\x00"),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );
    }

    #[test]
    fn test_trailing_nul_enabled() {
        let opts = ValidateOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // Valid: filename with trailing NULs
        assert!(validate_with_options(b"file\x00", &opts).is_ok());
        assert!(validate_with_options(b"file\x00\x00\x00", &opts).is_ok());
        assert!(validate_with_options(b"a\x00", &opts).is_ok());

        // Valid: no NUL bytes at all
        assert!(validate_with_options(b"file.txt", &opts).is_ok());
    }

    #[test]
    fn test_trailing_nul_embedded_nul_still_blocked() {
        let opts = ValidateOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // Embedded NUL (non-trailing) still blocked
        assert_eq!(
            validate_with_options(b"file\x00z", &opts),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );

        // Embedded NUL in middle still blocked (trims trailing NULs first)
        assert_eq!(
            validate_with_options(b"file\x00z\x00", &opts),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );
    }

    #[test]
    fn test_trailing_nul_only_trims_from_end() {
        let opts = ValidateOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // NULs not at the end are not trimmed
        assert_eq!(
            validate_with_options(b"file\x00\x00z", &opts),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: 0x00
            })
        );
    }

    #[test]
    fn test_trailing_nul_empty_effective_name() {
        let opts = ValidateOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // Empty effective name (just NULs)
        assert_eq!(
            validate_with_options(b"\x00", &opts),
            Err(SafeNameError::InvalidLength { len: 0, max: 255 })
        );
        assert_eq!(
            validate_with_options(b"\x00\x00\x00", &opts),
            Err(SafeNameError::InvalidLength { len: 0, max: 255 })
        );
    }

    #[test]
    fn test_trailing_nul_length_check() {
        let opts = ValidateOptions {
            max_len: 5,
            allow_trailing_nul: true,
        };

        // Effective length is under limit
        assert!(validate_with_options(b"file\x00\x00\x00", &opts).is_ok());

        // Effective length exceeds limit
        assert_eq!(
            validate_with_options(b"toolong\x00", &opts),
            Err(SafeNameError::InvalidLength { len: 7, max: 5 })
        );
    }

    #[test]
    fn test_trailing_nul_validation_still_applies() {
        let opts = ValidateOptions {
            allow_trailing_nul: true,
            ..Default::default()
        };

        // Leading dash still blocked (effective name is "-rf")
        assert_eq!(
            validate_with_options(b"-rf\x00", &opts),
            Err(SafeNameError::InvalidByte {
                index: 0,
                byte: b'-'
            })
        );

        // Trailing space still blocked (effective last char is space)
        assert_eq!(
            validate_with_options(b"file \x00", &opts),
            Err(SafeNameError::InvalidByte {
                index: 4,
                byte: b' '
            })
        );
    }
}

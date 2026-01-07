//! Path validation and sanitization.
//!
//! This module validates paths by splitting on `/` and validating each component
//! independently. It does **not** perform path canonicalization or normalization.
//!
//! # What This Module Does NOT Do
//!
//! - **No canonicalization**: Paths are not resolved to absolute paths
//! - **No symlink resolution**: Symbolic links are not followed
//! - **No `..` handling**: Parent directory references are validated as literal names
//! - **No normalization**: Consecutive slashes and `.` components are preserved
//!
//! This is intentional. Path canonicalization has security implications (TOCTOU races,
//! symlink attacks) and should be handled separately by the caller if needed.
//!
//! # Example
//!
//! ```
//! use safename::is_path_safe;
//!
//! // Validates each component, doesn't resolve the path
//! assert!(is_path_safe("/home/../etc/passwd")); // ".." is a valid component name
//! assert!(!is_path_safe("/home/-rf"));          // "-rf" starts with dash
//! ```

use crate::constants::DEFAULT_MAX_PATH_LEN;
use crate::error::{PathError, PathResult, SafeNameError};
use crate::name::{
    FileSanitizationOptions, FileValidationOptions, sanitize_file_with_options,
    validate_file_with_options,
};

/// Configuration for path validation.
#[derive(Debug, Clone)]
pub struct PathValidationOptions {
    /// Options for validating each path component (filename)
    pub file_options: FileValidationOptions,
    /// Maximum total path length (default: 4096)
    pub max_path_len: usize,
}

impl Default for PathValidationOptions {
    fn default() -> Self {
        Self {
            file_options: FileValidationOptions::default(),
            max_path_len: DEFAULT_MAX_PATH_LEN,
        }
    }
}

/// Configuration for path sanitization.
#[derive(Debug, Clone)]
pub struct PathSanitizationOptions<'a> {
    /// Options for sanitizing each path component (filename)
    pub file_options: FileSanitizationOptions<'a>,
    /// Maximum total path length (default: 4096)
    pub max_path_len: usize,
}

impl Default for PathSanitizationOptions<'_> {
    fn default() -> Self {
        Self {
            file_options: FileSanitizationOptions::default(),
            max_path_len: DEFAULT_MAX_PATH_LEN,
        }
    }
}

/// Validates a full path by splitting on `/` and validating each component.
///
/// Accepts any type that can be referenced as bytes: `&[u8]`, `&str`, `String`,
/// `Vec<u8>`, etc.
///
/// # Errors
///
/// Returns [`PathError`] if any path component violates validation rules.
/// The error includes the component index and the underlying [`SafeNameError`].
///
/// [`SafeNameError`]: crate::SafeNameError
///
/// # Example
///
/// ```
/// use safename::{validate_path, SafeNameError};
///
/// assert!(validate_path(b"/home/user/file.txt").is_ok());
/// assert!(validate_path("/home/user/file.txt").is_ok());
/// assert!(validate_path(b"relative/path/file.txt").is_ok());
///
/// // Component 1 starts with dash
/// let result = validate_path(b"/home/-rf");
/// assert!(result.is_err());
/// ```
pub fn validate_path(path: impl AsRef<[u8]>) -> PathResult<()> {
    validate_path_with_options(path, &PathValidationOptions::default())
}

/// Validates a full path with custom options.
///
/// # Errors
///
/// Returns [`PathError`] if the path is empty, exceeds max length, or any component
/// violates validation rules.
pub fn validate_path_with_options(
    path: impl AsRef<[u8]>,
    options: &PathValidationOptions,
) -> PathResult<()> {
    let path = path.as_ref();

    // Empty path is invalid
    if path.is_empty() {
        return Err(PathError::new(
            0,
            SafeNameError::InvalidLength {
                len: 0,
                max: options.max_path_len,
            },
        ));
    }

    // Check total path length
    if path.len() > options.max_path_len {
        return Err(PathError::new(
            0,
            SafeNameError::InvalidLength {
                len: path.len(),
                max: options.max_path_len,
            },
        ));
    }

    let mut component_idx = 0;
    let mut start = 0;

    for (idx, &byte) in path.iter().enumerate() {
        if byte == b'/' {
            // Skip empty components (leading/trailing/consecutive slashes)
            if idx > start {
                let component = &path[start..idx];
                validate_file_with_options(component, &options.file_options)
                    .map_err(|err| PathError::new(component_idx, err))?;
                component_idx += 1;
            }
            start = idx + 1;
        }
    }

    // Handle final component (if any)
    if start < path.len() {
        let component = &path[start..];
        validate_file_with_options(component, &options.file_options)
            .map_err(|err| PathError::new(component_idx, err))?;
    }

    Ok(())
}

/// Checks if a full path is safe according to all enabled validation rules.
///
/// Accepts any type that can be referenced as bytes: `&[u8]`, `&str`, `String`,
/// `Vec<u8>`, etc.
///
/// # Example
///
/// ```
/// use safename::is_path_safe;
///
/// assert!(is_path_safe("/home/user/file.txt"));
/// assert!(is_path_safe(b"/home/user/file.txt"));
/// assert!(!is_path_safe("/home/-rf"));
/// ```
pub fn is_path_safe(path: impl AsRef<[u8]>) -> bool {
    validate_path(path).is_ok()
}

/// Sanitizes a full path by sanitizing each component.
///
/// Accepts any type that can be referenced as bytes: `&[u8]`, `&str`, `String`,
/// `Vec<u8>`, etc.
///
/// # Errors
///
/// Returns [`PathError`] if the sanitized path exceeds max length.
///
/// # Example
///
/// ```
/// use safename::sanitize_path;
///
/// assert_eq!(sanitize_path(b"/home/-rf").unwrap(), b"/home/_rf");
/// assert_eq!(sanitize_path("/home/-rf").unwrap(), b"/home/_rf");
/// ```
pub fn sanitize_path(path: impl AsRef<[u8]>) -> PathResult<Vec<u8>> {
    sanitize_path_with_options(path, &PathSanitizationOptions::default())
}

/// Sanitizes a full path with custom options.
///
/// # Errors
///
/// Returns [`PathError`] if any component exceeds max length after sanitization,
/// or if the total path exceeds max path length.
pub fn sanitize_path_with_options(
    path: impl AsRef<[u8]>,
    options: &PathSanitizationOptions<'_>,
) -> PathResult<Vec<u8>> {
    let path = path.as_ref();

    // Empty path becomes the replacement character
    if path.is_empty() {
        return Ok(options.file_options.replacement.to_vec());
    }

    let mut result = Vec::with_capacity(path.len());
    let mut component_idx = 0;
    let mut start = 0;

    for (idx, &byte) in path.iter().enumerate() {
        if byte == b'/' {
            // Add any accumulated component
            if idx > start {
                let component = &path[start..idx];
                let sanitized = sanitize_file_with_options(component, &options.file_options)
                    .map_err(|err| PathError::new(component_idx, err))?;
                result.extend_from_slice(&sanitized);
                component_idx += 1;
            }
            result.push(b'/');
            start = idx + 1;
        }
    }

    // Handle final component
    if start < path.len() {
        let component = &path[start..];
        let sanitized = sanitize_file_with_options(component, &options.file_options)
            .map_err(|err| PathError::new(component_idx, err))?;
        result.extend_from_slice(&sanitized);
    }

    // Check total path length
    if result.len() > options.max_path_len {
        return Err(PathError::new(
            0,
            SafeNameError::InvalidLength {
                len: result.len(),
                max: options.max_path_len,
            },
        ));
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_validation() {
        assert!(validate_path(b"/home/user/file.txt").is_ok());
        assert!(validate_path("/home/user/file.txt").is_ok());
        assert!(validate_path(b"relative/path/file.txt").is_ok());
        assert!(validate_path(b"/").is_ok());
        assert!(validate_path(b"single").is_ok());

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

    #[test]
    fn test_sanitize_path() {
        assert_eq!(sanitize_path(b"/home/user").unwrap(), b"/home/user");
        assert_eq!(sanitize_path("/home/user").unwrap(), b"/home/user");

        let result = sanitize_path(b"/home/-rf").unwrap();
        assert!(validate_path(&result).is_ok());
    }

    #[test]
    fn test_is_path_safe_various_types() {
        assert!(is_path_safe("/home/user"));
        assert!(is_path_safe(b"/home/user"));
        assert!(is_path_safe(String::from("/home/user")));
    }

    #[test]
    fn test_dotdot_passes_validation() {
        // ".." is a valid filename component, not resolved
        assert!(validate_path(b"/home/../etc/passwd").is_ok());
        assert!(validate_path(b"./file.txt").is_ok());
        assert!(validate_path(b"a/./b/../c").is_ok());
    }

    #[test]
    fn test_empty_path() {
        // Empty path is invalid
        let result = validate_path(b"");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.index, 0);
        assert_eq!(
            err.error,
            SafeNameError::InvalidLength { len: 0, max: 4096 }
        );
    }

    #[test]
    fn test_sanitize_empty_path() {
        // Empty path sanitizes to the replacement character
        assert_eq!(sanitize_path(b"").unwrap(), b"_");
    }

    #[test]
    fn test_only_slashes() {
        // Root paths are valid (no components to fail)
        assert!(validate_path(b"/").is_ok());
        assert!(validate_path(b"//").is_ok());
        assert!(validate_path(b"///").is_ok());
    }

    #[test]
    fn test_path_too_long() {
        let long_path = vec![b'a'; 5000];
        let result = validate_path(&long_path);
        assert_eq!(
            result,
            Err(PathError::new(
                0,
                SafeNameError::InvalidLength {
                    len: 5000,
                    max: 4096
                }
            ))
        );
    }

    #[test]
    fn test_sanitize_path_too_long() {
        let long_path = vec![b'a'; 5000];
        let result = sanitize_path(&long_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_sanitize_path_exceeds_max_after_replacement() {
        // Create a path that's under the limit but will exceed it after sanitization
        // Using Unicode replacement char (3 bytes) makes each bad byte expand
        use crate::REPLACEMENT_CHAR;
        use crate::name::FileSanitizationOptions;

        let file_opts = FileSanitizationOptions {
            replacement: REPLACEMENT_CHAR,
            ..Default::default()
        };
        let opts = PathSanitizationOptions {
            file_options: file_opts,
            max_path_len: 20, // Small limit for testing
        };

        // Path with control chars that will be replaced with 3-byte sequences
        // "/a\x00\x00\x00\x00\x00\x00\x00" = 10 bytes input
        // After sanitization: "/a" + 7 * 3 bytes = 23 bytes (exceeds 20)
        let path = b"/a\x00\x00\x00\x00\x00\x00\x00";
        let result = sanitize_path_with_options(path, &opts);
        assert!(result.is_err());
        if let Err(err) = result {
            assert!(matches!(err.error, SafeNameError::InvalidLength { .. }));
        }
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Any sanitized path must pass validation
        #[test]
        fn sanitized_path_is_always_valid(input in prop::collection::vec(any::<u8>(), 0..256)) {
            if let Ok(sanitized) = sanitize_path(&input) {
                prop_assert!(
                    validate_path(&sanitized).is_ok(),
                    "sanitize_path({:?}) = {:?} failed validation",
                    input, sanitized
                );
            }
        }

        /// Valid paths should remain unchanged after sanitization
        #[test]
        fn valid_paths_unchanged(
            components in prop::collection::vec("[a-zA-Z0-9._]{1,10}", 1..5)
        ) {
            let path = components.join("/");
            let bytes = path.as_bytes();
            if validate_path(bytes).is_ok() {
                let sanitized = sanitize_path(bytes).unwrap();
                prop_assert_eq!(
                    sanitized.as_slice(), bytes,
                    "Valid path was modified by sanitization"
                );
            }
        }

        /// Absolute paths with valid components pass validation
        #[test]
        fn absolute_paths_valid(
            components in prop::collection::vec("[a-zA-Z0-9._]{1,10}", 1..5)
        ) {
            let path = format!("/{}", components.join("/"));
            prop_assert!(
                validate_path(path.as_bytes()).is_ok(),
                "Absolute path {:?} was rejected",
                path
            );
        }

        /// Paths with leading-dash components are rejected
        #[test]
        fn leading_dash_component_rejected(
            prefix_components in prop::collection::vec("[a-z]{1,5}", 0..3),
            suffix in "[a-z]{1,5}"
        ) {
            let mut path = prefix_components.join("/");
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(&format!("-{}", suffix));

            let result = validate_path(path.as_bytes());
            prop_assert!(result.is_err(), "Path with leading-dash component was accepted: {:?}", path);
        }

        /// Empty path is rejected
        #[test]
        fn empty_path_rejected(_dummy in Just(())) {
            prop_assert!(validate_path(b"").is_err());
        }

        /// Root path is valid
        #[test]
        fn root_path_valid(_dummy in Just(())) {
            prop_assert!(validate_path(b"/").is_ok());
        }

        /// Consecutive slashes are handled (empty components skipped)
        #[test]
        fn consecutive_slashes_ok(
            prefix in "[a-z]{1,5}",
            suffix in "[a-z]{1,5}",
            slashes in 2usize..5
        ) {
            let path = format!("{}{}{}", prefix, "/".repeat(slashes), suffix);
            prop_assert!(
                validate_path(path.as_bytes()).is_ok(),
                "Path with consecutive slashes was rejected: {:?}",
                path
            );
        }

        /// Dot and dotdot components are valid in paths
        #[test]
        fn dot_components_valid(
            prefix in "[a-z]{1,5}",
            dot in prop_oneof![Just("."), Just("..")],
            suffix in "[a-z]{1,5}"
        ) {
            let path = format!("{}/{}/{}", prefix, dot, suffix);
            prop_assert!(
                validate_path(path.as_bytes()).is_ok(),
                "Path with {:?} component was rejected: {:?}",
                dot, path
            );
        }

        /// Path length limit is enforced
        #[test]
        fn path_length_limit_enforced(extra in 1usize..100) {
            let len = 4096 + extra;
            let path = vec![b'a'; len];
            let result = validate_path(&path);
            prop_assert!(result.is_err(), "Path of length {} was not rejected", len);
        }
    }
}

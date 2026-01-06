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

use crate::error::{PathError, PathResult};
use crate::name::{
    SanitizationOptions, ValidationOptions, sanitize_file_with_options, validate_file_with_options,
};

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
    validate_path_with_options(path, &ValidationOptions::default())
}

/// Validates a full path with custom options.
///
/// # Errors
///
/// Returns [`PathError`] if the path is empty or any component violates validation rules.
pub fn validate_path_with_options(
    path: impl AsRef<[u8]>,
    options: &ValidationOptions,
) -> PathResult<()> {
    use crate::error::SafeNameError;

    let path = path.as_ref();

    // Empty path is invalid
    if path.is_empty() {
        return Err(PathError::new(
            0,
            SafeNameError::InvalidLength {
                len: 0,
                max: options.max_len,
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
                validate_file_with_options(component, options)
                    .map_err(|err| PathError::new(component_idx, err))?;
                component_idx += 1;
            }
            start = idx + 1;
        }
    }

    // Handle final component (if any)
    if start < path.len() {
        let component = &path[start..];
        validate_file_with_options(component, options)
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
/// # Example
///
/// ```
/// use safename::sanitize_path;
///
/// assert_eq!(sanitize_path(b"/home/-rf"), b"/home/_rf");
/// assert_eq!(sanitize_path("/home/-rf"), b"/home/_rf");
/// ```
pub fn sanitize_path(path: impl AsRef<[u8]>) -> Vec<u8> {
    sanitize_path_with_options(path, &SanitizationOptions::default())
}

/// Sanitizes a full path with custom options.
pub fn sanitize_path_with_options(
    path: impl AsRef<[u8]>,
    options: &SanitizationOptions<'_>,
) -> Vec<u8> {
    let path = path.as_ref();

    // Empty path becomes the replacement character
    if path.is_empty() {
        return options.replacement.to_vec();
    }

    let mut result = Vec::with_capacity(path.len());
    let mut start = 0;

    for (idx, &byte) in path.iter().enumerate() {
        if byte == b'/' {
            // Add any accumulated component
            if idx > start {
                let component = &path[start..idx];
                result.extend_from_slice(&sanitize_file_with_options(component, options));
            }
            result.push(b'/');
            start = idx + 1;
        }
    }

    // Handle final component
    if start < path.len() {
        let component = &path[start..];
        result.extend_from_slice(&sanitize_file_with_options(component, options));
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SafeNameError;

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
        assert_eq!(sanitize_path(b"/home/user"), b"/home/user");
        assert_eq!(sanitize_path("/home/user"), b"/home/user");

        let result = sanitize_path(b"/home/-rf");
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
        assert_eq!(err.error, SafeNameError::InvalidLength { len: 0, max: 255 });
    }

    #[test]
    fn test_sanitize_empty_path() {
        // Empty path sanitizes to the replacement character
        assert_eq!(sanitize_path(b""), b"_");
    }

    #[test]
    fn test_only_slashes() {
        // Root paths are valid (no components to fail)
        assert!(validate_path(b"/").is_ok());
        assert!(validate_path(b"//").is_ok());
        assert!(validate_path(b"///").is_ok());
    }
}

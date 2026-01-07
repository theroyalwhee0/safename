//! Filename validation and sanitization.

// Compile-time check: require-ascii and require-utf8 are mutually exclusive
#[cfg(all(feature = "require-ascii", feature = "require-utf8"))]
compile_error!(
    "Features `require-ascii` and `require-utf8` are mutually exclusive. \
     ASCII is a subset of UTF-8, so use only one."
);

mod sanitization;
mod validation;

pub use sanitization::{FileSanitizationOptions, sanitize_file, sanitize_file_with_options};
pub use validation::{
    FileValidationOptions, is_file_safe, validate_file, validate_file_with_options,
};

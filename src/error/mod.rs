//! Error types for safename validation and sanitization.

mod path_error;
mod safename_error;

pub use path_error::{PathError, PathResult};
pub use safename_error::{SafeNameError, SafeNameResult};

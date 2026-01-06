//! Lookup tables for blocked bytes.

/// Bytes blocked at all positions: control chars (0x00-0x1F, 0x7F), 0xFF,
/// plus feature-gated colon and backslash.
pub const BLOCKED_ALWAYS: [bool; 256] = {
    let mut bytes = [false; 256];
    // Control characters: 0x00 (NUL) through 0x1F (US)
    let mut idx = 0;
    while idx <= 0x1F {
        bytes[idx] = true;
        idx += 1;
    }
    // 0x7F: DEL control character
    bytes[0x7F] = true;
    // 0xFF: Invalid UTF-8 leading byte
    bytes[0xFF] = true;
    #[cfg(feature = "block-colon")]
    {
        // Colon: prevents injection in PATH, LD_LIBRARY_PATH, /etc/passwd formats
        bytes[b':' as usize] = true;
    }
    #[cfg(feature = "block-backslash")]
    {
        // Backslash: prevents path traversal via cross-platform normalization
        bytes[b'\\' as usize] = true;
    }
    #[cfg(feature = "block-quotes")]
    {
        // 0x22: Double quote - prevents shell injection
        bytes[b'"' as usize] = true;
        // 0x27: Single quote - prevents shell injection
        bytes[b'\'' as usize] = true;
    }
    #[cfg(feature = "block-chaining")]
    {
        // 0x26: Ampersand - prevents shell command chaining (&&, &)
        bytes[b'&' as usize] = true;
        // 0x3B: Semicolon - prevents shell command chaining
        bytes[b';' as usize] = true;
        // 0x7C: Pipe - prevents shell command chaining (||)
        bytes[b'|' as usize] = true;
    }
    #[cfg(feature = "block-redirection")]
    {
        // 0x7C: Pipe - redirects stdout to another process
        bytes[b'|' as usize] = true;
        // 0x3E: Greater-than - redirects stdout to file
        bytes[b'>' as usize] = true;
        // 0x3C: Less-than - redirects file to stdin
        bytes[b'<' as usize] = true;
    }
    #[cfg(feature = "block-expansion")]
    {
        // 0x24: Dollar - shell variable expansion
        bytes[b'$' as usize] = true;
        // 0x25: Percent - variable expansion (Windows cmd, make, etc.)
        bytes[b'%' as usize] = true;
        // 0x2A: Asterisk - glob expansion (matches multiple chars)
        bytes[b'*' as usize] = true;
        // 0x3F: Question mark - glob expansion (matches single char)
        bytes[b'?' as usize] = true;
        // 0x60: Backtick - command substitution
        bytes[b'`' as usize] = true;
    }
    #[cfg(feature = "block-brackets")]
    {
        // 0x28: Open paren - subshell grouping
        bytes[b'(' as usize] = true;
        // 0x29: Close paren - subshell grouping
        bytes[b')' as usize] = true;
        // 0x5B: Open bracket - glob character class
        bytes[b'[' as usize] = true;
        // 0x5D: Close bracket - glob character class
        bytes[b']' as usize] = true;
    }
    bytes
};

/// Additional bytes blocked at initial position: dash, tilde, space.
pub const BLOCKED_INITIAL: [bool; 256] = {
    let mut bytes = [false; 256];
    // 0x2D: Dash - prevents interpretation as command-line options
    bytes[b'-' as usize] = true;
    // 0x7E: Tilde - prevents shell home directory expansion
    bytes[b'~' as usize] = true;
    // 0x20: Space - prevents quoting bugs and argument splitting
    bytes[b' ' as usize] = true;
    bytes
};

/// Additional bytes blocked at final position: space.
pub const BLOCKED_FINAL: [bool; 256] = {
    let mut bytes = [false; 256];
    // 0x20: Space - prevents quoting bugs and argument splitting
    bytes[b' ' as usize] = true;
    bytes
};

# safename - Project Context for Claude

This file is authored and maintained by Claude (Anthropic's AI assistant) to
provide context for future Claude sessions working on this project.

## Project Overview

Rust library for filename and path validation/sanitization based on David A. Wheeler's proposed Linux safename LSM.

## Architecture

```text
src/
├── lib.rs          # Re-exports public API
├── constants.rs    # DEFAULT_MAX_FILE_LEN (255), DEFAULT_MAX_PATH_LEN (4096), replacement chars
├── error.rs        # SafeNameError, PathError
├── lookup.rs       # [bool; 256] lookup tables: BLOCKED_ALWAYS, BLOCKED_INITIAL, BLOCKED_FINAL
├── name.rs         # File validation/sanitization: validate_file(), sanitize_file(), is_file_safe()
└── path.rs         # Path validation/sanitization: validate_path(), sanitize_path(), is_path_safe()
```

## Key Design Decisions

- **Byte-oriented**: Works with `&[u8]` via `impl AsRef<[u8]>` to handle non-UTF8 filenames
- **O(1) lookup**: Uses `[bool; 256]` arrays for constant-time byte classification
- **Position-aware**: Different rules for initial (`-`, `~`, space), final (space), and all positions
- **Feature flags**: Tiered restrictions (basic → strict → all) via Cargo features
- **No truncation**: Sanitize returns `Result` and errors if result exceeds max length
- **No canonicalization**: Path validation splits on `/` but doesn't resolve `..` or symlinks
- **Error Propagation**: Use `Result` types with descriptive errors

## Validation Rules

Always blocked:

- Control chars (0x00-0x1F, 0x7F)
- Forward slash (`/`) - path separator
- 0xFF - invalid UTF-8

Position-dependent:

- Initial: `-` (option injection), `~` (home expansion), space
- Final: space

Feature-gated (in `basic` default):

- `block-colon`: `:` for PATH injection
- `block-backslash`: `\` for cross-platform path issues
- `require-utf8`: Invalid UTF-8 sequences

Standalone feature:

- `require-ascii`: Blocks bytes >= 0x80 (mutually exclusive with `require-utf8`)

## Code Standards

### Documentation

Document all functions with `///` doc comments, including private and test
functions. Every function should explain its purpose. Include `# Errors`,
`# Panics`, and `# Safety` sections where applicable.

### Scoped Mutability

Prefer hiding `mut` bindings and `#[cfg]` feature branching inside block
expressions to limit their scope:

```rust
// Good: mut is scoped to initialization
let trimmed = {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    &bytes[..end]
};

// Good: cfg branching returns a value
let is_valid = {
    #[cfg(feature = "require-utf8")]
    { std::str::from_utf8(bytes).is_ok() }
    #[cfg(not(feature = "require-utf8"))]
    { true }
};
```

### Strict Linting

- **Forbidden unsafe code**: `unsafe_code = "deny"`
- **Required documentation**: All items must be documented
- **No direct stdout/stderr**: `print_stdout` and `print_stderr` are denied
- **Warnings are errors**: Pre-commit hooks run clippy with `-D warnings`

## Dependencies

- Minimal, well-vetted dependencies
- Feature-gated where appropriate
- **IMPORTANT**: Never add dependencies without giving user a chance to review them BEFORE adding
- Always pin exact versions (e.g., `"2.0.17"` not `"2"`)

## Git Configuration

**No Force Push or Amend**: Repository rules prevent force-pushing.

- **NEVER use `git push --force` or `git push --force-with-lease`**
- **NEVER use `git commit --amend` on commits that have been pushed**
- If you need to fix a pushed commit, create a NEW commit instead

## Development Workflow

```bash
cargo build              # Build
cargo test               # Test
cargo test --all-features     # Test with all features
cargo test --no-default-features  # Test minimal build
cargo clippy             # Lint
cargo fmt                # Format
```

## Common Patterns

```rust
// Simple validation
if is_file_safe(name) { ... }

// Get error details
validate_file(name)?;

// Sanitize (returns Result, errors if too long)
let safe = sanitize_file(name)?;

// Fixed-stride null-padded strings (memory-mapped files)
let opts = ValidationOptions {
    allow_trailing_nul: true,
    ..Default::default()
};
validate_file_with_options(data, &opts)?;

// Path validation with custom limits
let opts = PathValidationOptions {
    max_path_len: 1024,
    ..Default::default()
};
validate_path_with_options(path, &opts)?;
```

## References

- [Wheeler: Fixing Unix/Linux Filenames](https://dwheeler.com/essays/fixing-unix-linux-filenames.html)
- [LWN: Restricting pathnames](https://lwn.net/Articles/686021/)

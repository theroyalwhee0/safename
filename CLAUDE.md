# safename - Project Context for Claude

This file is authored and maintained by Claude (Anthropic's AI assistant) to
provide context for future Claude sessions working on this project. Claude
should update this file when project conventions or architecture change.

## Project Overview

Rust library for filename and path validation/sanitization based on David A. Wheeler's proposed Linux safename LSM.

## Architecture

```text
src/
├── lib.rs              # Re-exports public API
├── constants.rs        # DEFAULT_MAX_FILE_LEN (255), DEFAULT_MAX_PATH_LEN (4096), replacement chars
├── lookup.rs           # [bool; 256] lookup tables: BLOCKED_ALWAYS, BLOCKED_INITIAL, BLOCKED_FINAL
├── error/
│   ├── mod.rs          # Re-exports error types
│   ├── safename_error.rs  # SafeNameError enum
│   └── path_error.rs   # PathError struct
├── name/
│   ├── mod.rs          # Re-exports name validation/sanitization
│   ├── validation.rs   # FileValidationOptions, validate_file(), is_file_safe()
│   └── sanitization.rs # FileSanitizationOptions, sanitize_file()
└── path/
    ├── mod.rs          # Re-exports path validation/sanitization
    ├── validation.rs   # PathValidationOptions, validate_path(), is_path_safe()
    └── sanitization.rs # PathSanitizationOptions, sanitize_path()
```

## Key Design Decisions

- **Byte-oriented**: Works with `&[u8]` via `impl AsRef<[u8]>` to handle non-UTF8 filenames
- **O(1) lookup**: Uses `[bool; 256]` arrays for constant-time byte classification
- **Position-aware**: Different rules for initial (`-`, `~`, space), final (space), and all positions
- **Feature flags**: Tiered restrictions (low → medium → high) via Cargo features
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

Feature-gated (in `low` tier):

- `block-colon`: `:` for PATH injection
- `block-backslash`: `\` for cross-platform path issues

Default features (both enabled):

- `low`: Cross-platform safety tier
- `require-utf8`: Invalid UTF-8 sequences

Standalone feature:

- `require-ascii`: Blocks bytes >= 0x80 (mutually exclusive with `require-utf8`)

## Code Organization

### One Item Per File

- Place one public item (struct, enum, or trait) per file
- File names should match the item name (e.g., `Entry` in `entry.rs`)
- Each file contains the item and all its implementations
- Type aliases are exempt and can be grouped logically
- When violating this guideline, include a comment explaining why

### mod.rs as Table of Contents

`mod.rs` files should **only** contain module declarations and re-exports.

- All implementation code (structs, enums, functions, impls, tests) must be in separate files
- `mod.rs` serves as the module's table of contents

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

## Issue Workflow

**IMPORTANT**: Always use `focus-issue` to start work on GitHub issues.
Do NOT use `gh issue` directly.

```bash
focus-issue <issue-number>
```

This command:

1. Assigns the issue to you (if not already assigned)
2. Creates or switches to an issue branch (e.g., `2-add-block-newline`)
3. Fetches issue content to `.focus/Issue.md` for easy reference

The `.focus/` directory is gitignored and contains local working context
for the current issue.

After completing work:

0. Pause and let your coworker review the git diffs.
1. Commit changes to the issue branch
2. Push and create a PR via `gh pr create`
3. After merge, switch back to main: `git checkout main && git pull`

## Git Configuration

**No Force Push or Amend**: Repository rules prevent force-pushing.

- **NEVER use `git push --force` or `git push --force-with-lease`**
- **NEVER use `git commit --amend` on commits that have been pushed**
- If you need to fix a pushed commit, create a NEW commit instead

**Whitelist .gitignore**: This project uses a whitelist approach. New file
types must be explicitly added to `.gitignore` with specific extensions.

## Development Workflow

```bash
cargo build              # Build
cargo nextest run        # Test (preferred)
cargo test               # Test (alternative)
cargo clippy             # Lint
cargo fmt                # Format
```

Note: Pre-commit hooks handle coverage via `.precommit.toml` feature sets
since `--all-features` fails with mutually exclusive features.

## Common Patterns

```rust
// Simple validation
if is_file_safe(name) { ... }

// Get error details
validate_file(name)?;

// Sanitize (returns Result, errors if too long)
let safe = sanitize_file(name)?;

// Fixed-stride null-padded strings (memory-mapped files)
let opts = FileValidationOptions {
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

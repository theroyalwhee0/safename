# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2025-01-07

### Added

- Filename validation with `validate_file()` and `is_file_safe()`
- Path validation with `validate_path()` and `is_path_safe()`
- Filename sanitization with `sanitize_file()`
- Path sanitization with `sanitize_path()`
- Configurable options for validation and sanitization
- Support for trailing NUL handling (memory-mapped files)
- Tiered feature flags for different security levels:
  - `low` (default): Blocks colon and backslash
  - `medium`: Adds shell metacharacter blocking
  - `high`: Maximum restriction including brackets and spaces
- `require-utf8` (default) and `require-ascii` encoding validation

[Unreleased]: https://github.com/theroyalwhee0/safename/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/theroyalwhee0/safename/releases/tag/v0.1.0

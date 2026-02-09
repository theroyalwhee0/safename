//! Unicode code point classification for non-text characters.

/// Returns `true` if the character is a non-text code point per RFC 9839.
///
/// This includes:
/// - **C1 controls** (U+0080..=U+009F): 32 invisible legacy control characters
/// - **Noncharacters** (U+FDD0..=U+FDEF, U+xFFFE/U+xFFFF for all 17 planes):
///   66 permanently reserved code points not intended for interchange
#[cfg(feature = "block-nontext")]
pub(crate) fn is_nontext_codepoint(c: char) -> bool {
    let cp = c as u32;
    // C1 controls
    (0x0080..=0x009F).contains(&cp)
    // FDD0..FDEF noncharacters
    || (0xFDD0..=0xFDEF).contains(&cp)
    // Plane-end noncharacters: U+xFFFE and U+xFFFF for all 17 planes
    || (cp & 0xFFFF) >= 0xFFFE
}

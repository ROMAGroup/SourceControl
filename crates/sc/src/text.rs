//! Small text helpers shared by modules that show or match untrusted names.

/// True for invisible Unicode format characters (general category Cf): bidi
/// overrides, zero-width characters and similar. They can make a name read as
/// something it is not, so names refuse them and reports replace them.
pub fn is_format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2
        | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
        | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

/// Format characters, and others that show nothing: variation selectors,
/// which can carry a whole hidden message, and letters that are blank. For
/// text from strangers; not for file names, where an emoji may use one.
pub fn is_invisible(c: char) -> bool {
    is_format_char(c)
        || matches!(c as u32,
            0x034F | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F | 0x2065 | 0x2800
            | 0x3164 | 0xFE00..=0xFE0F | 0xFFA0 | 0xFFF0..=0xFFF8 | 0xE0000..=0xE0FFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_chars() {
        for c in ['\u{202E}', '\u{200B}', '\u{FEFF}', '\u{2066}'] {
            assert!(is_format_char(c), "{c:?}");
        }
        for c in ['a', 'é', '中', ' '] {
            assert!(!is_format_char(c), "{c:?}");
        }
    }
}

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

/// What does not belong into words of a stranger on one line: it acts on a
/// terminal, breaks the line, or cannot be seen.
pub fn is_hidden(c: char) -> bool {
    c.is_control() || is_invisible(c) || matches!(c, '\u{2028}' | '\u{2029}')
}

/// A stranger's words on one line, `most` characters of them at most, without
/// what [`is_hidden`] and without whole escape sequences.
pub fn plain(s: &str, most: usize) -> String {
    let s = without_escapes(s, "");
    s.chars().filter(|c| !is_hidden(*c)).take(most).collect()
}

/// Text without the sequences that colour or move things on a terminal, each
/// replaced by `with`.
pub fn without_escapes(s: &str, with: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut c = s.chars().peekable();
    while let Some(x) = c.next() {
        if x != '\u{1b}' {
            out.push(x);
            continue;
        }
        out.push_str(with);
        match c.next() {
            // ESC [ parameters, then one letter.
            Some('[') => {
                while c.next_if(|x| (' '..='?').contains(x)).is_some() {}
                c.next_if(|x| ('@'..='~').contains(x));
            }
            // ESC ] a title or link, up to BEL or ESC \.
            Some(']') => {
                while let Some(x) = c.next_if(|x| *x != '\n') {
                    if x == '\u{7}' || x == '\u{1b}' && c.next_if_eq(&'\\').is_some() {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_go() {
        let s = "a\u{1b}[01;31m\u{1b}[Kb\u{1b}[m c\u{1b}]8;;x\u{1b}\\d\u{1b}(e\u{1b}[";
        assert_eq!(without_escapes(s, ""), "ab cde");
        assert_eq!(without_escapes("x\u{1b}[31mghp", " "), "x ghp");
    }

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

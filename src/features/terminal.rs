use std::borrow::Cow;

pub(super) fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

// Keep untrusted values on one line and make direction changes visible.
pub(super) fn field(value: &str) -> Cow<'_, str> {
    if !value.contains(needs_escape) {
        return Cow::Borrowed(value);
    }
    let mut output = String::with_capacity(value.len());
    for c in value.chars() {
        if needs_escape(c) {
            output.extend(c.escape_debug());
        } else {
            output.push(c);
        }
    }
    Cow::Owned(output)
}

#[cfg(test)]
mod tests {
    use super::field;

    #[test]
    fn keeps_printable_paths_and_escapes_controls() {
        let path = r"C:\Usuarios\José\東京 'datos'.txt";
        assert_eq!(field(path), path);
        assert_eq!(field("a\nb\rc\td"), r"a\nb\rc\td");
        for c in [
            '\u{1b}', '\u{7f}', '\u{9b}', '\u{061c}', '\u{200f}', '\u{2028}', '\u{2029}',
            '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            assert_eq!(field(&c.to_string()), c.escape_unicode().to_string());
        }
    }
}

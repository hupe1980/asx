//! RFC 2822 `msg-id`s, as AS2 `Message-ID` and `eb:MessageId` use them.

/// A fresh `msg-id`, without angle brackets.
pub(crate) fn fresh() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the operating system provides randomness");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{hex}@asx")
}

/// `id-left@id-right` without angle brackets, at most 255 bytes, printable
/// ASCII without spaces.
pub(crate) fn is_valid(id: &str) -> bool {
    let Some((left, right)) = id.split_once('@') else {
        return false;
    };
    !left.is_empty()
        && !right.is_empty()
        && !right.contains('@')
        && id.len() <= 255
        && id
            .bytes()
            .all(|b| (0x21..0x7f).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'\\'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_msg_ids_without_brackets() {
        assert!(is_valid("abc@example.org"));
        assert!(is_valid(&fresh()));
        assert_ne!(fresh(), fresh());
        for bad in ["", "abc", "@x", "a@", "a@b@c", "<abc@example.org>", "a b@c"] {
            assert!(!is_valid(bad), "{bad:?}");
        }
        assert!(!is_valid(&format!("{}@x", "a".repeat(260))));
    }
}

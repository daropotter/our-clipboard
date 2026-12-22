//! UTF-16 clipboard text, measured in UTF-8 bytes before it is converted.
use crate::text::{TextError, validate};

/// Decode up to the first NUL. Invalid surrogates become U+FFFD, like Windows'
/// own conversion. `units` may be cut one unit after the limit: each unit takes
/// at least one UTF-8 byte, so a cut value is always reported as oversized.
pub(super) fn decode(units: &[u16], limit: usize) -> Result<String, TextError> {
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    let units = &units[..end];
    let characters = || {
        char::decode_utf16(units.iter().copied())
            .map(|character| character.unwrap_or(char::REPLACEMENT_CHARACTER))
    };
    let bytes: usize = characters().map(char::len_utf8).sum();
    if bytes > limit {
        return Err(TextError::TooLarge);
    }
    let mut text = String::with_capacity(bytes);
    text.extend(characters());
    validate(&text)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn preserves_text_and_ignores_data_after_the_terminator() {
        let sample = " Zażółć 🦀\r\ne\u{301}\t";
        let mut value = units(sample);
        value.push(0);
        value.extend([u16::from(b'x'); 64]);
        assert!(decode(&value, sample.len()).unwrap() == sample);
        assert_eq!(decode(&[0, 120], 32).unwrap_err(), TextError::Empty);
        assert!(decode(&[97, 0xd800, 98], 32).unwrap() == "a\u{fffd}b");
    }

    #[test]
    fn limit_counts_utf8_bytes_and_is_inclusive() {
        for text in ["xxxxxxxx", "żżżż", "🦀🦀"] {
            assert!(decode(&units(text), 8).unwrap() == text);
            assert_eq!(
                decode(&units(&format!("{text}x")), 8).unwrap_err(),
                TextError::TooLarge
            );
        }
    }
}

//! macOS pasteboard text, measured before it is copied out of AppKit.
//!
//! `NSPasteboard` offers no size query, partial read or cancellation: AppKit
//! materialises the complete string, and a promised value is requested from its
//! owner synchronously. Only the copy made after that call is capped.
use crate::text::{MAX_TEXT_BYTES, TextError, validate};
use objc2::rc::autoreleasepool;
use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
use objc2_foundation::NSString;

pub(crate) fn read_text() -> Result<String, TextError> {
    autoreleasepool(|_| {
        let items = NSPasteboard::generalPasteboard()
            .pasteboardItems()
            .ok_or(TextError::ReadFailed)?;
        // The first text item only, never a concatenation of several.
        for item in items {
            // The constant is provided by AppKit and lives for the process lifetime.
            if let Some(string) = item.stringForType(unsafe { NSPasteboardTypeString }) {
                return copy(&string, MAX_TEXT_BYTES);
            }
        }
        Err(TextError::Empty)
    })
}

fn copy(string: &NSString, limit: usize) -> Result<String, TextError> {
    // UTF-8 length, computed by Foundation without converting the string.
    if string.len() > limit {
        return Err(TextError::TooLarge);
    }
    let text = string.to_string();
    validate(&text)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Foundation strings only: these tests never touch a pasteboard.
    #[test]
    fn copies_text_unchanged_up_to_an_inclusive_utf8_limit() {
        for text in ["xxxxxxxx", "żżżż", "🦀🦀", " \r\n\te\u{301}\n"] {
            assert!(copy(&NSString::from_str(text), 8).unwrap() == text);
            let over = NSString::from_str(&format!("{text}xx"));
            assert_eq!(copy(&over, 8).unwrap_err(), TextError::TooLarge);
        }
    }

    #[test]
    fn empty_and_nul_are_rejected() {
        assert_eq!(copy(&NSString::from_str(""), 8), Err(TextError::Empty));
        assert_eq!(
            copy(&NSString::from_str("a\0b"), 8),
            Err(TextError::ContainsNul)
        );
    }
}

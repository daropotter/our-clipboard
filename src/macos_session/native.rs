//! Only public framework functions; IOConsoleLocked is an experimental registry schema.
//! Sources/limitations: docs/OUTBOUND-PILOT.md. No clipboard, usernames or logs here.
use super::{Observation, Session};
use std::ffi::{c_int, c_void};
type Ref = *const c_void;
const NUMBER_SINT64: isize = 4;
const STRING_UTF8: u32 = 0x0800_0100;
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGSessionCopyCurrentDictionary() -> Ref;
}
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(value: Ref);
    fn CFGetTypeID(value: Ref) -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
    #[cfg(test)]
    fn CFDictionaryCreate(
        allocator: Ref,
        keys: *const Ref,
        values: *const Ref,
        count: isize,
        key_callbacks: *const u8,
        value_callbacks: *const u8,
    ) -> Ref;
    // Opaque callback structs: only their addresses are ever used.
    #[cfg(test)]
    static kCFTypeDictionaryKeyCallBacks: u8;
    #[cfg(test)]
    static kCFTypeDictionaryValueCallBacks: u8;
    #[cfg(test)]
    static kCFBooleanTrue: Ref;
    #[cfg(test)]
    static kCFBooleanFalse: Ref;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(value: Ref) -> u8;
    fn CFNumberGetTypeID() -> usize;
    #[cfg(test)]
    fn CFNumberCreate(allocator: Ref, kind: isize, value: *const c_void) -> Ref;
    fn CFNumberGetValue(value: Ref, kind: isize, output: *mut c_void) -> u8;
    fn CFStringCreateWithBytes(
        allocator: Ref,
        bytes: *const u8,
        length: isize,
        encoding: u32,
        external: u8,
    ) -> Ref;
}
#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegistryGetRootEntry(port: u32) -> u32;
    fn IORegistryEntryCreateCFProperty(entry: u32, key: Ref, allocator: Ref, options: u32) -> Ref;
    fn IOObjectRelease(object: u32) -> c_int;
}
#[link(name = "bsm")]
unsafe extern "C" {
    fn audit_token_to_asid(token: mach2::message::audit_token_t) -> c_int;
}
fn process_audit_token() -> Option<mach2::message::audit_token_t> {
    use mach2::{
        kern_return::KERN_SUCCESS,
        task::task_info,
        task_info::{TASK_AUDIT_TOKEN, TASK_AUDIT_TOKEN_COUNT},
    };
    let mut token = mach2::message::audit_token_t::default();
    let mut count = TASK_AUDIT_TOKEN_COUNT;
    // SAFETY: self task port, exact audit-token storage and matching word count.
    let result = unsafe {
        task_info(
            mach2::traps::mach_task_self(),
            TASK_AUDIT_TOKEN,
            (&mut token as *mut mach2::message::audit_token_t).cast(),
            &mut count,
        )
    };
    if result != KERN_SUCCESS || count != TASK_AUDIT_TOKEN_COUNT {
        return None;
    }
    Some(token)
}
fn process_audit() -> Option<u32> {
    let token = process_audit_token()?;
    // SAFETY: public libbsm accessor receives a fully initialized kernel token.
    let audit = unsafe { audit_token_to_asid(token) } as u32;
    (audit != 0 && audit != u32::MAX).then_some(audit)
}

struct Owned(Ref);
impl Owned {
    fn new(value: Ref) -> Option<Self> {
        if value.is_null() {
            None
        } else {
            Some(Self(value))
        }
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: exclusively owns a nonnull Create/Copy-rule CF reference.
        unsafe {
            CFRelease(self.0);
        }
    }
}
struct Entry(u32);
impl Drop for Entry {
    fn drop(&mut self) {
        // SAFETY: owns the successful IORegistryGetRootEntry reference.
        unsafe {
            IOObjectRelease(self.0);
        }
    }
}
fn key(name: &str) -> Option<Owned> {
    // SAFETY: bytes remain valid for this synchronous copy; null allocator means default.
    Owned::new(unsafe {
        CFStringCreateWithBytes(
            std::ptr::null(),
            name.as_ptr(),
            name.len().try_into().ok()?,
            STRING_UTF8,
            0,
        )
    })
}
fn boolean(value: Ref) -> Option<bool> {
    // SAFETY: nonnull borrowed CF object, checked for exact CFBoolean type before access.
    if value.is_null() || unsafe { CFGetTypeID(value) != CFBooleanGetTypeID() } {
        return None;
    }
    Some(unsafe { CFBooleanGetValue(value) != 0 })
}
fn number(value: Ref) -> Option<u32> {
    // SAFETY: check exact CFNumber type, then request kCFNumberSInt64Type into i64 storage.
    if value.is_null() || unsafe { CFGetTypeID(value) != CFNumberGetTypeID() } {
        return None;
    }
    let mut n = 0i64;
    if unsafe { CFNumberGetValue(value, NUMBER_SINT64, (&mut n as *mut i64).cast()) } == 0 {
        return None;
    }
    n.try_into().ok()
}
fn property(dictionary: &Owned, name: &str) -> Option<Ref> {
    let key = key(name)?;
    // SAFETY: caller retains a validated dictionary, key is a live CFString;
    // returned object remains borrowed from dictionary until caller finishes parsing.
    let value = unsafe { CFDictionaryGetValue(dictionary.0, key.0) };
    (!value.is_null()).then_some(value)
}
fn session() -> Option<Session> {
    // SAFETY: public Copy-rule API may return null outside a Quartz GUI session.
    let dictionary = Owned::new(unsafe { CGSessionCopyCurrentDictionary() })?;
    parse_session(&dictionary)
}
fn parse_session(dictionary: &Owned) -> Option<Session> {
    // SAFETY: owned nonnull CF object, type checked before any dictionary access.
    if unsafe { CFGetTypeID(dictionary.0) != CFDictionaryGetTypeID() } {
        return None;
    }
    Some(Session {
        uid: number(property(dictionary, "kCGSSessionUserIDKey")?)?,
        console: match property(dictionary, "kCGSSessionConsoleSetKey") {
            Some(value) => Some(number(value)?),
            None => None,
        },
        audit: number(property(dictionary, "kCGSSessionAuditIDKey")?)?,
        on_console: boolean(property(dictionary, "kCGSSessionOnConsoleKey")?)?,
        login_done: boolean(property(dictionary, "kCGSessionLoginDoneKey")?)?,
        // A positive extra lock hint can only restrict access. Its absence is
        // not an unlock signal: explicit IOConsoleLocked=false is still required.
        locked_hint: match property(dictionary, "CGSSessionScreenIsLocked") {
            Some(value) => Some(boolean(value)?),
            None => None,
        },
    })
}
fn locked() -> Option<bool> {
    let key = key("IOConsoleLocked")?;
    // SAFETY: zero is kIOMainPortDefault. Successful root entries are reference-counted.
    let root = unsafe { IORegistryGetRootEntry(0) };
    if root == 0 {
        return None;
    }
    let root = Entry(root);
    // SAFETY: live root/key; public Create-rule API returns an owned CF object or null.
    let value =
        Owned::new(unsafe { IORegistryEntryCreateCFProperty(root.0, key.0, std::ptr::null(), 0) })?;
    boolean(value.0)
}
pub(super) fn read() -> Option<Observation> {
    let process_before = process_audit()?;
    let before = session()?;
    let locked = locked()?;
    let after = session()?;
    let process_after = process_audit()?;
    Some(Observation {
        before,
        after,
        locked,
        process_before,
        process_after,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_self_audit_token_is_available_without_clipboard_access() {
        let token = process_audit_token().expect("Self task audit token unavailable");
        // Exercise the native accessor without printing identifiers or assuming
        // this CI process belongs to a Quartz login session.
        let _audit = unsafe { audit_token_to_asid(token) };
    }
    #[test]
    fn null_and_wrong_native_types_are_unknown() {
        assert_eq!(boolean(std::ptr::null()), None);
        assert_eq!(number(std::ptr::null()), None);
        let string = key("false").unwrap();
        assert_eq!(boolean(string.0), None);
        assert_eq!(number(string.0), None);
    }
    #[test]
    fn explicit_native_booleans_and_uid_numbers_keep_exact_types() {
        // SAFETY: framework globals are permanent CFBoolean references.
        assert_eq!(boolean(unsafe { kCFBooleanFalse }), Some(false));
        assert_eq!(boolean(unsafe { kCFBooleanTrue }), Some(true));
        assert_eq!(number(unsafe { kCFBooleanFalse }), None);
        for (input, expected) in [
            (1000i64, Some(1000u32)),
            (-1, None),
            (i64::from(u32::MAX) + 1, None),
        ] {
            let value = native_number(input);
            assert_eq!(number(value.0), expected);
            assert_eq!(boolean(value.0), None);
        }
    }
    const UID: &str = "kCGSSessionUserIDKey";
    const CONSOLE: &str = "kCGSSessionConsoleSetKey";
    const AUDIT: &str = "kCGSSessionAuditIDKey";
    const ON_CONSOLE: &str = "kCGSSessionOnConsoleKey";
    const LOGIN_DONE: &str = "kCGSessionLoginDoneKey";
    const LOCK_HINT: &str = "CGSSessionScreenIsLocked";

    #[derive(Clone, Copy)]
    enum Value {
        Number(i64),
        Bool(bool),
        Text(&'static str),
    }

    /// Synthetic, fully valid session dictionary entries; no real session data.
    fn entries() -> Vec<(&'static str, Value)> {
        vec![
            (UID, Value::Number(1000)),
            (CONSOLE, Value::Number(7)),
            (AUDIT, Value::Number(42)),
            (ON_CONSOLE, Value::Bool(true)),
            (LOGIN_DONE, Value::Bool(false)),
        ]
    }
    fn without(name: &str) -> Vec<(&'static str, Value)> {
        let mut entries = entries();
        entries.retain(|(key, _)| *key != name);
        entries
    }
    fn with(name: &'static str, value: Value) -> Vec<(&'static str, Value)> {
        let mut entries = without(name);
        entries.push((name, value));
        entries
    }
    fn native_number(input: i64) -> Owned {
        // SAFETY: the API copies one valid i64, with the same exact numeric type.
        Owned::new(unsafe {
            CFNumberCreate(
                std::ptr::null(),
                NUMBER_SINT64,
                (&input as *const i64).cast(),
            )
        })
        .unwrap()
    }
    fn parse(entries: &[(&str, Value)]) -> Option<Session> {
        let keys: Vec<Owned> = entries.iter().map(|(name, _)| key(name).unwrap()).collect();
        // Keeps created objects alive until the dictionary has retained them.
        let mut created = Vec::new();
        let values: Vec<Ref> = entries
            .iter()
            .map(|(_, value)| {
                let object = match *value {
                    Value::Number(input) => native_number(input),
                    Value::Text(text) => key(text).unwrap(),
                    // SAFETY: framework globals are permanent CFBoolean references.
                    Value::Bool(true) => return unsafe { kCFBooleanTrue },
                    Value::Bool(false) => return unsafe { kCFBooleanFalse },
                };
                let reference = object.0;
                created.push(object);
                reference
            })
            .collect();
        let keys_raw: Vec<Ref> = keys.iter().map(|key| key.0).collect();
        // SAFETY: equally sized arrays of live CF objects; CF type callbacks
        // retain every key and value for the dictionary's own lifetime.
        let dictionary = Owned::new(unsafe {
            CFDictionaryCreate(
                std::ptr::null(),
                keys_raw.as_ptr(),
                values.as_ptr(),
                keys_raw.len().try_into().unwrap(),
                std::ptr::addr_of!(kCFTypeDictionaryKeyCallBacks),
                std::ptr::addr_of!(kCFTypeDictionaryValueCallBacks),
            )
        })
        .unwrap();
        parse_session(&dictionary)
    }
    fn expected() -> Session {
        Session {
            uid: 1000,
            console: Some(7),
            audit: 42,
            on_console: true,
            login_done: false,
            locked_hint: None,
        }
    }

    #[test]
    fn dictionary_with_numeric_console_set_parses_every_field() {
        // `assert!` rather than `assert_eq!`: session values are never printed.
        assert!(parse(&entries()) == Some(expected()));
    }
    #[test]
    fn dictionary_without_console_set_parses_as_no_console() {
        let session = Session {
            console: None,
            ..expected()
        };
        assert!(parse(&without(CONSOLE)) == Some(session));
    }
    #[test]
    fn dictionary_with_invalid_console_set_is_rejected() {
        for value in [
            Value::Text("7"),
            Value::Bool(true),
            Value::Number(-1),
            Value::Number(i64::from(u32::MAX) + 1),
        ] {
            assert!(parse(&with(CONSOLE, value)).is_none());
        }
    }
    #[test]
    fn dictionary_missing_a_required_field_is_rejected() {
        for name in [UID, AUDIT, ON_CONSOLE, LOGIN_DONE] {
            assert!(parse(&without(name)).is_none(), "{name}");
        }
    }
    #[test]
    fn dictionary_with_a_wrong_typed_required_field_is_rejected() {
        for name in [UID, AUDIT] {
            for value in [
                Value::Text("42"),
                Value::Bool(true),
                Value::Number(-1),
                Value::Number(i64::from(u32::MAX) + 1),
            ] {
                assert!(parse(&with(name, value)).is_none(), "{name}");
            }
        }
        for name in [ON_CONSOLE, LOGIN_DONE] {
            for value in [Value::Text("true"), Value::Number(0), Value::Number(1)] {
                assert!(parse(&with(name, value)).is_none(), "{name}");
            }
        }
    }
    #[test]
    fn dictionary_lock_hint_is_optional_but_must_be_boolean() {
        for hint in [false, true] {
            let session = Session {
                locked_hint: Some(hint),
                ..expected()
            };
            assert!(parse(&with(LOCK_HINT, Value::Bool(hint))) == Some(session));
        }
        for value in [Value::Text("false"), Value::Number(0), Value::Number(1)] {
            assert!(parse(&with(LOCK_HINT, value)).is_none());
        }
    }
    #[test]
    fn non_dictionary_session_object_is_rejected() {
        assert!(parse_session(&key("kCGSSessionUserIDKey").unwrap()).is_none());
        assert!(parse_session(&native_number(1000)).is_none());
    }
    #[test]
    fn native_read_does_not_require_clipboard_or_assume_gui_session() {
        // CI can be outside a GUI login: None is safe, never interpreted as unlocked.
        let mut policy = super::super::Policy::default();
        let _state = policy.observe(read(), rustix::process::geteuid().as_raw());
    }
}

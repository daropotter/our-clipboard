//! The registry part.
use super::super::{Entry, State, background};
use super::{command_line, name, started};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
    System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
        RRF_NOEXPAND, RRF_RT_ANY, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW,
        RegOpenKeyExW, RegSetValueExW,
    },
};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const UNAVAILABLE: &str = "The Run key of this user could not be read or changed.";
const FOREIGN: &str = "This program did not write the value which is there, or it was changed since. Nothing was replaced or removed; remove it yourself if you do not need it.";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
fn nothing(profile: &str) -> String {
    format!("Nothing started a client of profile {profile} at login.")
}
/// A key of the current user, opened for its values.
struct Key {
    handle: HKEY,
    path: String,
}
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by this type and is closed only here.
        unsafe { RegCloseKey(self.handle) };
    }
}
/// The text of a value, or None in it for one which is no text or too long to be ours.
type Value = Option<Option<String>>;
impl Key {
    /// Without creating it; None if there is none.
    fn existing(path: &str, access: u32) -> Result<Option<Self>, &'static str> {
        let (name, mut handle) = (wide(path), null_mut());
        // SAFETY: the name is NUL-terminated and `handle` is a writable slot.
        let result =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, access, &mut handle) };
        match result {
            ERROR_SUCCESS => Ok(Some(Self {
                handle,
                path: path.into(),
            })),
            ERROR_FILE_NOT_FOUND => Ok(None),
            _ => Err(UNAVAILABLE),
        }
    }
    fn create(path: &str) -> Result<Self, &'static str> {
        let (name, mut handle) = (wide(path), null_mut());
        // SAFETY: the name is NUL-terminated and `handle` is a writable slot; the other pointers may be null.
        let result = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                name.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                null(),
                &mut handle,
                null_mut(),
            )
        };
        if result != ERROR_SUCCESS {
            return Err(UNAVAILABLE);
        }
        Ok(Self {
            handle,
            path: path.into(),
        })
    }
    fn value(&self, name: &str) -> Result<Value, &'static str> {
        let (name, mut kind) = (wide(name), 0);
        let mut buffer = [0u16; 512];
        let mut bytes = size_of_val(&buffer) as u32;
        // SAFETY: the handle is open, the name is NUL-terminated, and the buffer is writable for the number
        // of bytes given.
        let result = unsafe {
            RegGetValueW(
                self.handle,
                null(),
                name.as_ptr(),
                // Otherwise a text with variables comes back replaced, and as an ordinary one.
                RRF_RT_ANY | RRF_NOEXPAND,
                &mut kind,
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        const ERROR_MORE_DATA: u32 = 234;
        match result {
            ERROR_FILE_NOT_FOUND => Ok(None),
            ERROR_MORE_DATA => Ok(Some(None)),
            ERROR_SUCCESS if kind == REG_SZ => {
                let units = &buffer[..bytes as usize / 2];
                let text = units.strip_suffix(&[0]).unwrap_or(units);
                Ok(Some(String::from_utf16(text).ok()))
            }
            ERROR_SUCCESS => Ok(Some(None)),
            _ => Err(UNAVAILABLE),
        }
    }
    fn state(&self, profile: &str) -> Result<State, &'static str> {
        Ok(match self.value(&name(profile))? {
            None => State::Absent,
            Some(text) => match text.and_then(|text| started(&text, profile)) {
                Some(started) => State::On(started),
                None => State::Foreign,
            },
        })
    }
    /// Whether there is a value and it is ours.
    fn ours(&self, profile: &str) -> Result<bool, &'static str> {
        match self.state(profile)? {
            State::Absent => Ok(false),
            State::Foreign => {
                eprintln!(r"HKEY_CURRENT_USER\{}: {}", self.path, name(profile));
                Err(FOREIGN)
            }
            State::On(_) | State::Off(_) => Ok(true),
        }
    }
    fn enable(&self, entry: &Entry) -> Result<String, &'static str> {
        let (line, profile) = (command_line(entry)?, &entry.profile);
        self.ours(profile)?;
        let (value, data) = (wide(&name(profile)), wide(&line));
        // SAFETY: the handle is open, the name is NUL-terminated, and the data is readable for the number of
        // bytes given, its NUL included.
        let result = unsafe {
            RegSetValueExW(
                self.handle,
                value.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                size_of_val(&*data) as u32,
            )
        };
        if result != ERROR_SUCCESS {
            return Err(UNAVAILABLE);
        }
        Ok(format!(
            "The client of profile {profile} starts at the next login; nothing was started now.\nKey: HKEY_CURRENT_USER\\{}\nValue: {}\nCommand: {line}\n{}\nEnd a client which runs with: our-clipboard client stop --profile {profile}\nRemove the value with: our-clipboard client autostart disable --profile {profile}",
            self.path,
            name(profile),
            place(profile)
        ))
    }
    fn disable(&self, profile: &str) -> Result<String, &'static str> {
        if !self.ours(profile)? {
            return Ok(nothing(profile));
        }
        let value = wide(&name(profile));
        // SAFETY: the handle is open and the name is NUL-terminated.
        if unsafe { RegDeleteValueW(self.handle, value.as_ptr()) } != ERROR_SUCCESS {
            return Err(UNAVAILABLE);
        }
        Ok(format!(
            "The client of profile {profile} does not start at login any more. One which runs goes on until `our-clipboard client stop --profile {profile}` or the end of the session."
        ))
    }
}
pub(in super::super) fn ready(entry: &Entry) -> Result<(), &'static str> {
    command_line(entry).map(|_| ())
}
pub(in super::super) fn enable(entry: &Entry) -> Result<String, &'static str> {
    Key::create(RUN)?.enable(entry)
}
pub(in super::super) fn disable(profile: &str) -> Result<String, &'static str> {
    match Key::existing(RUN, KEY_QUERY_VALUE | KEY_SET_VALUE)? {
        Some(key) => key.disable(profile),
        None => Ok(nothing(profile)),
    }
}
pub(in super::super) fn state(profile: &str) -> Result<State, &'static str> {
    match Key::existing(RUN, KEY_QUERY_VALUE)? {
        Some(key) => key.state(profile),
        None => Ok(State::Absent),
    }
}
pub(in super::super) use background::place;

/// In a key of its own, never the one which Windows reads.
#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{REG_EXPAND_SZ, RegDeleteKeyW};

    struct Scratch(Key);
    impl Scratch {
        fn new() -> Self {
            let id = std::process::id();
            let path = format!(r"Software\our-clipboard-test-{id}");
            assert!(Key::existing(&path, KEY_QUERY_VALUE).unwrap().is_none());
            let key = Key::create(&path).unwrap();
            assert!(Key::existing(&path, KEY_QUERY_VALUE).unwrap().is_some());
            Self(key)
        }
        fn put(&self, kind: u32, text: &str) {
            let (value, data) = (wide(&name("work")), wide(text));
            let bytes = size_of_val(&*data) as u32;
            // SAFETY: as in `Key::enable`.
            let result = unsafe {
                RegSetValueExW(
                    self.0.handle,
                    value.as_ptr(),
                    0,
                    kind,
                    data.as_ptr().cast(),
                    bytes,
                )
            };
            assert_eq!(result, ERROR_SUCCESS);
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let path = wide(&self.0.path);
            // SAFETY: the name is NUL-terminated. The key is the one which this test created.
            let result = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr()) };
            assert!(result == ERROR_SUCCESS || std::thread::panicking());
        }
    }
    #[test]
    fn enable_writes_one_value_and_disable_removes_only_ours() {
        let scratch = Scratch::new();
        let key = &scratch.0;
        let entry = |launch: &str| Entry {
            profile: "work".into(),
            without_clipboard: false,
            program: r"C:\a b\our-clipboard.exe".into(),
            launch: launch.into(),
        };
        assert_eq!(key.state("work"), Ok(State::Absent));
        assert!(key.disable("work").unwrap().starts_with("Nothing"));
        for launch in [r"C:\one.json", r"C:\żółć.json"] {
            let said = key.enable(&entry(launch)).unwrap();
            assert!(said.contains(&command_line(&entry(launch)).unwrap()));
            let started = (entry(launch).program, launch.to_owned());
            assert_eq!(key.state("work"), Ok(State::On(started)));
        }
        assert_eq!(key.state("other"), Ok(State::Absent));
        // Windows finds the value and the profile by this name too.
        assert!(matches!(key.state("WORK"), Ok(State::On(_))));
        key.disable("WORK").unwrap();
        assert_eq!(key.state("work"), Ok(State::Absent));

        let ours = command_line(&entry(r"C:\one.json")).unwrap();
        let long = "x".repeat(2000);
        for (kind, text) in [
            (REG_SZ, "notepad.exe"),
            (REG_SZ, &long),
            (REG_SZ, &format!("{ours} ")),
            (REG_EXPAND_SZ, &ours),
        ] {
            scratch.put(kind, text);
            assert_eq!(key.state("work"), Ok(State::Foreign));
            assert_eq!(key.enable(&entry(r"C:\one.json")), Err(FOREIGN));
            assert_eq!(key.disable("work"), Err(FOREIGN));
            assert_eq!(key.state("work"), Ok(State::Foreign));
        }
    }
}

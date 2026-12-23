//! The hidden prompt on a Windows console, and the token file.
//!
//! The input mode belongs to the console, not to this process: the shell keeps
//! what a program leaves behind. While the token is typed, Ctrl+C arrives as a
//! character and cancels like any other. Ctrl+Break, and Ctrl+C sent by another
//! process, are always signals which end the process, whether or not it unwinds, so
//! a handler restores the mode first. Only a forced termination leaves it changed.
use super::{TERMINAL, Token, typed_line};
use std::{
    fs::File,
    io::{self, Stdin},
    os::windows::io::{AsHandle, AsRawHandle},
    path::Path,
    ptr::null,
    sync::{Mutex, MutexGuard, PoisonError},
};
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        System::Console::{
            CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
            ENABLE_VIRTUAL_TERMINAL_INPUT, FlushConsoleInputBuffer, GetConsoleMode, ReadConsoleW,
            SetConsoleCtrlHandler, SetConsoleMode,
        },
    },
    core::BOOL,
};

pub(super) fn open(path: &Path) -> Result<File, &'static str> {
    crate::private::open_token(path).map_err(|_| "The token file must be a regular file, not a link, which belongs to the current user or Administrators and allows nobody except the current user, SYSTEM and Administrators; nothing was saved. See docs/WINDOWS-PILOT.md.")
}

pub(super) fn unbuffered(input: &Stdin) -> io::Result<File> {
    Ok(input.as_handle().try_clone_to_owned()?.into())
}

pub(super) fn hidden_line(input: &Stdin) -> Result<Token, &'static str> {
    let console = input.as_raw_handle();
    let _hidden = Hidden::start(console).map_err(|_| TERMINAL)?;
    eprint!("Relay token (not shown): ");
    let line = typed_line(|| read_unit(console).map(byte));
    eprintln!();
    line
}

/// A UTF-16 unit as a byte of the line. No token contains anything but ASCII; the
/// rest becomes a byte which is refused later, not one which is left out.
fn byte(unit: u16) -> u8 {
    u8::try_from(unit)
        .ok()
        .filter(u8::is_ascii)
        .unwrap_or(u8::MAX)
}

fn read_unit(console: HANDLE) -> Option<u16> {
    let (mut unit, mut read) = (0_u16, 0);
    // SAFETY: `unit` is writable for the one character asked for, `read` is
    // writable, and no control structure is passed.
    let ok = unsafe { ReadConsoleW(console, (&raw mut unit).cast(), 1, &mut read, null()) };
    (ok != 0 && read == 1).then_some(unit)
}

fn check(result: BOOL) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Shared with the signal handler, which runs on a thread of its own.
struct State {
    /// The console and its mode before the prompt, until that is restored. The
    /// address of the handle, because a pointer cannot be in a `static`.
    changed: Option<(usize, CONSOLE_MODE)>,
    /// A signal is ending the process: nothing may be changed any more.
    ending: bool,
}
static STATE: Mutex<State> = Mutex::new(State {
    changed: None,
    ending: false,
});
fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}
impl State {
    fn restore(&mut self) {
        if let Some((console, mode)) = self.changed.take() {
            let console = console as HANDLE;
            // The rest of a pasted text must not reach the shell.
            // SAFETY: the standard input handle, which nothing here closes. A
            // failure cannot be handled and is ignored.
            unsafe {
                FlushConsoleInputBuffer(console);
                SetConsoleMode(console, mode);
            }
        }
    }
}

unsafe extern "system" fn on_signal(_: u32) -> BOOL {
    let mut state = state();
    state.ending = true;
    state.restore();
    // Not handled: the default handler ends the process.
    0
}

/// Echo, line editing and Ctrl+C processing are off while this lives.
struct Hidden;
impl Hidden {
    fn start(console: HANDLE) -> io::Result<Self> {
        let mut mode = 0;
        // SAFETY: `mode` is writable. Anything but a console is an error.
        check(unsafe { GetConsoleMode(console, &mut mode) })?;
        // First, so that no signal can end the process between the two changes.
        // SAFETY: the handler is a function of this program and stays valid.
        check(unsafe { SetConsoleCtrlHandler(Some(on_signal), 1) })?;
        // Dropped after the lock on every return below.
        let hidden = Self;
        let mut state = state();
        if state.ending {
            return Err(io::ErrorKind::Interrupted.into());
        }
        // What was typed before the prompt is not part of the token.
        // SAFETY: a console handle, as just shown.
        check(unsafe { FlushConsoleInputBuffer(console) })?;
        state.changed = Some((console as usize, mode));
        let visible = ENABLE_ECHO_INPUT
            | ENABLE_LINE_INPUT
            | ENABLE_PROCESSED_INPUT
            // Arrow keys would arrive as escape sequences.
            | ENABLE_VIRTUAL_TERMINAL_INPUT;
        // SAFETY: as above.
        check(unsafe { SetConsoleMode(console, mode & !visible) })?;
        drop(state);
        Ok(hidden)
    }
}
impl Drop for Hidden {
    fn drop(&mut self) {
        state().restore();
        // SAFETY: removes the handler that `start` added.
        unsafe { SetConsoleCtrlHandler(Some(on_signal), 0) };
    }
}

#[cfg(test)]
mod tests;

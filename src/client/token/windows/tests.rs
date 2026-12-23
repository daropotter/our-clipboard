//! The real prompt on a real console, which the test creates without a window. The
//! console of the caller and its input are never touched.
use super::*;
use std::{
    env,
    os::windows::process::CommandExt,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};
use windows_sys::Win32::System::{
    Console::{
        CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent, INPUT_RECORD, INPUT_RECORD_0, KEY_EVENT,
        KEY_EVENT_RECORD, KEY_EVENT_RECORD_0, PeekConsoleInputW, WriteConsoleInputW,
    },
    Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW},
};

const ROLE: &str = "OUR_CLIPBOARD_TEST_CONSOLE_ROLE";
const LIMIT: Duration = Duration::from_secs(30);
/// STATUS_CONTROL_C_EXIT, how the default handler ends a process.
const SIGNALLED: i32 = 0xC000_013A_u32 as i32;

/// This test in another process, with a part to play.
fn role(name: &str) -> Command {
    let module = module_path!().split_once("::").unwrap().1;
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .args(["--exact", "--nocapture"])
        .arg(format!(
            "{module}::echo_is_off_only_while_the_token_is_typed"
        ))
        .env(ROLE, name)
        .stdout(Stdio::piped());
    command
}

#[test]
fn echo_is_off_only_while_the_token_is_typed() {
    match env::var(ROLE).as_deref() {
        Ok("prompt") => match super::super::input(None) {
            Ok(line) => println!("[line:{}]", line.escape_ascii()),
            Err(message) => println!("[error:{message}]"),
        },
        Ok("console") => type_into_prompts(),
        _ => {
            let output = role("console")
                .stdin(Stdio::null())
                .stderr(Stdio::piped())
                // A console of its own, which is never shown.
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && text.contains("[console checked]"),
                "{text}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

/// Never leaves a prompt waiting for a key which will not come.
struct Prompt(Child);
impl Drop for Prompt {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Prompt {
    /// Returns once the prompt has turned echo off.
    fn start(console: &File, before: CONSOLE_MODE) -> Self {
        let prompt = Self(
            role("prompt")
                .stdin(console.try_clone().unwrap())
                // Its own group, so that a signal reaches it alone.
                .creation_flags(CREATE_NEW_PROCESS_GROUP)
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        while mode(console) & ENABLE_ECHO_INPUT != 0 {
            assert!(start.elapsed() < LIMIT, "echo was never turned off");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            mode(console),
            before & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT)
        );
        prompt
    }
    fn finish(mut self) -> (ExitStatus, String) {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < LIMIT, "the prompt did not end");
            std::thread::sleep(Duration::from_millis(5));
        };
        let mut text = String::new();
        io::Read::read_to_string(&mut self.0.stdout.take().unwrap(), &mut text).unwrap();
        (status, text)
    }
}

fn type_into_prompts() {
    let console = File::options()
        .read(true)
        .write(true)
        .open("CONIN$")
        .unwrap();
    // A shell may leave this on; the prompt must turn it off and give it back.
    let before = mode(&console) | ENABLE_VIRTUAL_TERMINAL_INPUT;
    // SAFETY: an open console handle.
    check(unsafe { SetConsoleMode(console.as_raw_handle(), before) }).unwrap();
    let before = mode(&console);
    let usual = ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;
    assert_eq!(before & usual, usual);

    for (typed, expected) in [
        // A pasted line end has two parts, of which the first ends the entry.
        ("abX\x08c\r\n", "[line:abc]"),
        ("wrong\x15ok\r", "[line:ok]"),
        ("aż\r", "[line:a\\xff]"),
        (
            "abc\x03",
            "[error:Token entry cancelled; nothing was saved.]",
        ),
        ("\x1a", "[error:Token entry cancelled; nothing was saved.]"),
    ] {
        // Typed before the prompt appeared.
        press(&console, "early");
        let prompt = Prompt::start(&console, before & !ENABLE_VIRTUAL_TERMINAL_INPUT);
        press(&console, typed);
        let (status, text) = prompt.finish();
        assert!(status.success(), "{text}");
        assert!(text.contains(expected), "{typed:?}: {text}");
        assert_eq!(mode(&console), before, "{typed:?} left the mode changed");
        assert_eq!(keys_waiting(&console), 0, "{typed:?} left input behind");
    }

    // Ctrl+Break ends the process at once, but not before the mode is restored.
    let prompt = Prompt::start(&console, before & !ENABLE_VIRTUAL_TERMINAL_INPUT);
    press(&console, "abc");
    // SAFETY: only takes numbers; the group is the running prompt's own.
    check(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, prompt.0.id()) }).unwrap();
    let (status, text) = prompt.finish();
    assert_eq!(status.code(), Some(SIGNALLED), "{text}");
    assert!(!text.contains("[line:") && !text.contains("[error:"));
    assert_eq!(mode(&console), before, "Ctrl+Break left the mode changed");
    assert_eq!(keys_waiting(&console), 0);
    println!("[console checked]");
}

fn mode(console: &File) -> CONSOLE_MODE {
    let mut mode = 0;
    // SAFETY: an open console handle and a writable mode.
    check(unsafe { GetConsoleMode(console.as_raw_handle(), &mut mode) }).unwrap();
    mode
}

/// All keys at once, as a paste delivers them.
fn press(console: &File, text: &str) {
    let events: Vec<INPUT_RECORD> = text
        .encode_utf16()
        .map(|unit| INPUT_RECORD {
            EventType: KEY_EVENT as u16,
            Event: INPUT_RECORD_0 {
                KeyEvent: KEY_EVENT_RECORD {
                    bKeyDown: 1,
                    wRepeatCount: 1,
                    wVirtualKeyCode: 0,
                    wVirtualScanCode: 0,
                    uChar: KEY_EVENT_RECORD_0 { UnicodeChar: unit },
                    dwControlKeyState: 0,
                },
            },
        })
        .collect();
    let mut written = 0;
    // SAFETY: the records are readable for their stated count.
    check(unsafe {
        WriteConsoleInputW(
            console.as_raw_handle(),
            events.as_ptr(),
            events.len() as u32,
            &mut written,
        )
    })
    .unwrap();
    assert_eq!(written as usize, events.len());
}

fn keys_waiting(console: &File) -> usize {
    let mut events = [INPUT_RECORD::default(); 32];
    let mut read = 0;
    // SAFETY: the records are writable for their stated count.
    check(unsafe {
        PeekConsoleInputW(
            console.as_raw_handle(),
            events.as_mut_ptr(),
            events.len() as u32,
            &mut read,
        )
    })
    .unwrap();
    events[..read as usize]
        .iter()
        .filter(|event| u32::from(event.EventType) == KEY_EVENT)
        .count()
}

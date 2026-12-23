//! Entry of the relay token for `client relay set`: from the terminal without
//! echo, from standard input, or from a file which only its user can use.
use std::{
    io::{ErrorKind, IsTerminal, Read},
    path::Path,
};
use zeroize::Zeroizing;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

type Token = Zeroizing<Vec<u8>>;

const TERMINAL: &str = "Could not turn terminal echo off; nothing was read or saved.";
const UNREADABLE: &str = "Could not read the token; nothing was saved.";
/// Longer than any valid token with its line end, so excess is noticed.
const INPUT: usize = 259;

/// Errors never contain the token or anything else that was read.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(super) fn input(file: Option<&str>) -> Result<Token, &'static str> {
    if let Some(path) = file {
        return read_all(platform::open(Path::new(path))?);
    }
    let input = std::io::stdin();
    // On Windows this includes the pipes which stand for a terminal in Git Bash and
    // similar programs. Echo cannot be turned off there, so the prompt refuses.
    if input.is_terminal() {
        return platform::hidden_line(&input);
    }
    read_all(platform::unbuffered(&input).map_err(|_| UNREADABLE)?)
}

/// Without reallocation, and the source must not buffer, so that no copy of the
/// token is left behind.
fn read_all(mut source: impl Read) -> Result<Token, &'static str> {
    let mut buffer = Zeroizing::new(vec![0; INPUT]);
    let mut length = 0;
    while length < INPUT {
        match source.read(&mut buffer[length..]) {
            Ok(0) => break,
            Ok(n) => length += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(UNREADABLE),
        }
    }
    // One line end, as an editor or `echo` adds it.
    if length > 0 && buffer[length - 1] == b'\n' {
        length -= 1;
        if length > 0 && buffer[length - 1] == b'\r' {
            length -= 1;
        }
    }
    buffer.truncate(length);
    Ok(buffer)
}

/// Minimal line editing of the hidden prompt.
fn typed_line(mut next: impl FnMut() -> Option<u8>) -> Result<Token, &'static str> {
    const CANCELLED: &str = "Token entry cancelled; nothing was saved.";
    let mut line = Zeroizing::new(Vec::with_capacity(INPUT));
    loop {
        match next().ok_or(CANCELLED)? {
            b'\n' | b'\r' => return Ok(line),
            // Ctrl+C, Ctrl+D, Ctrl+Z, Ctrl+\
            3 | 4 | 26 | 28 => return Err(CANCELLED),
            8 | 127 => {
                line.pop();
            }
            // Ctrl+U
            21 => line.clear(),
            byte if line.len() < INPUT => line.push(byte),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_line_editing_and_cancellation() {
        let typed = |bytes: &[u8]| {
            let mut bytes = bytes.iter().copied();
            typed_line(move || bytes.next()).map(|line| line.to_vec())
        };
        assert_eq!(typed(b"abX\x7fc\n"), Ok(b"abc".to_vec()));
        assert_eq!(typed(b"wrong\x15ok\r"), Ok(b"ok".to_vec()));
        assert!(typed(b"abc\x03\n").is_err());
        assert!(typed(b"abc").is_err());
        let long = typed(&[[b'a'; 1000].as_slice(), b"\n"].concat()).unwrap();
        assert_eq!(long.len(), INPUT);
    }

    #[test]
    fn one_line_end_is_dropped_and_excess_is_noticed() {
        let read = |bytes: &[u8]| read_all(bytes).unwrap().to_vec();
        for (given, expected) in [
            ("token", "token"),
            ("token\n", "token"),
            ("token\r\n", "token"),
            ("token\r\n\r\n", "token\r\n"),
            ("token\r", "token\r"),
            ("\r\n", ""),
            ("", ""),
        ] {
            assert_eq!(read(given.as_bytes()), expected.as_bytes());
        }
        assert_eq!(read(&[b'a'; 1000]).len(), INPUT);
    }
}

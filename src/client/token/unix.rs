use super::{TERMINAL, Token, typed_line};
use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex};
use std::{
    fs::File,
    io::{self, Stdin},
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

pub(super) fn open(path: &Path) -> Result<File, &'static str> {
    const FILE: &str = "The token file must be a regular file of the current user without group or other access; nothing was saved.";
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|_| FILE)?;
    let meta = file.metadata().map_err(|_| FILE)?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(FILE);
    }
    Ok(file)
}

pub(super) fn unbuffered(input: &Stdin) -> io::Result<File> {
    Ok(input.as_fd().try_clone_to_owned()?.into())
}

pub(super) fn hidden_line(input: &Stdin) -> Result<Token, &'static str> {
    struct Restore(termios::Termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = termios::tcsetattr(std::io::stdin(), OptionalActions::Flush, &self.0);
        }
    }
    let saved = termios::tcgetattr(input).map_err(|_| TERMINAL)?;
    let mut hidden = saved.clone();
    // Ctrl+C arrives as a byte, so that echo is always restored.
    hidden
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
    hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
    hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
    termios::tcsetattr(input, OptionalActions::Flush, &hidden).map_err(|_| TERMINAL)?;
    let _restore = Restore(saved);
    eprint!("Relay token (not shown): ");
    let line = typed_line(|| {
        let mut byte = [0];
        matches!(rustix::io::read(input, &mut byte), Ok(1)).then_some(byte[0])
    });
    eprintln!();
    line
}

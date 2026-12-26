//! Files which say themselves that this program wrote them, and that nobody has changed them since:
//! one line holds the hash of all the rest. It recognises our own files and is no protection against
//! somebody who imitates one.
use ring::digest;
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::Path,
};

/// Goes into a comment at the start of a new file, once.
pub(super) const SEAL: &str = "our-clipboard client autostart, sha256 of the rest ";
const MAX_BYTES: u64 = 64 * 1024;
const PLACE: &str = "The directory of the start entry could not be used safely: it must be yours and not writable by others.";
pub(super) const FOREIGN: &str = "This program did not write what is there, or it was changed since. Nothing was replaced or removed; remove it yourself if you do not need it.";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Found {
    Nothing,
    Ours(String),
    Foreign,
}
fn hash(text: &str) -> String {
    let digest = digest::digest(&digest::SHA256, text.as_bytes());
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
/// `text` has one [`SEAL`], before anything which comes from elsewhere.
pub(super) fn seal(text: &str) -> String {
    text.replacen(SEAL, &format!("{SEAL}{}", hash(text)), 1)
}
fn is_sealed(text: &str) -> bool {
    let Some((before, rest)) = text.split_once(SEAL) else {
        return false;
    };
    rest.split_at_checked(64)
        .is_some_and(|(seal, after)| seal == hash(&format!("{before}{SEAL}{after}")))
}
pub(super) fn find(path: &Path) -> Result<Found, &'static str> {
    const UNREADABLE: &str = "The start entry could not be read.";
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Found::Nothing),
        Err(_) => return Err(UNREADABLE),
    };
    if !meta.is_file() || !own(&meta) {
        return Ok(Found::Foreign);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_BYTES).read_to_end(&mut bytes))
        .map_err(|_| UNREADABLE)?;
    Ok(match String::from_utf8(bytes) {
        Ok(text) if is_sealed(&text) => Found::Ours(text),
        _ => Found::Foreign,
    })
}
#[cfg(unix)]
fn own(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == rustix::process::geteuid().as_raw()
}
#[cfg(not(unix))]
fn own(_: &fs::Metadata) -> bool {
    true
}
/// Create the directory of an entry if it is missing, and refuse one which others could write to.
pub(super) fn directory(path: &Path) -> Result<(), &'static str> {
    crate::private::create_directory_all(path).map_err(|_| PLACE)?;
    let meta = fs::metadata(path).map_err(|_| PLACE)?;
    #[cfg(unix)]
    let closed = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o022 == 0
    };
    #[cfg(not(unix))]
    let closed = true;
    if meta.is_dir() && own(&meta) && closed {
        Ok(())
    } else {
        eprintln!("{}", path.display());
        Err(PLACE)
    }
}
/// Write a sealed file, mode 0600, in one step. Only one of ours is replaced.
pub(super) fn write(path: &Path, text: &str) -> Result<(), &'static str> {
    const FAILED: &str = "The start entry could not be written.";
    let parent = path.parent().ok_or(FAILED)?;
    directory(parent)?;
    let found = find(path)?;
    if found == Found::Foreign {
        eprintln!("{}", path.display());
        return Err(FOREIGN);
    }
    let mut file = crate::private::temp_in(parent).map_err(|_| FAILED)?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| FAILED)?;
    if found == Found::Nothing {
        file.persist_noclobber(path).map_err(|_| FAILED)?;
    } else {
        file.persist(path).map_err(|_| FAILED)?;
    }
    Ok(())
}
/// Remove a file of ours; true if there was one.
pub(super) fn remove(path: &Path) -> Result<bool, &'static str> {
    match find(path)? {
        Found::Nothing => Ok(false),
        Found::Ours(_) => fs::remove_file(path)
            .map(|()| true)
            .map_err(|_| "The start entry could not be removed."),
        Found::Foreign => {
            eprintln!("{}", path.display());
            Err(FOREIGN)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_ours_only_as_it_was_written() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("directory/entry");
        assert_eq!(find(&path), Ok(Found::Nothing));
        assert_eq!(remove(&path), Ok(false));
        // The text of a user can look like a seal.
        let text = seal(&format!("# {SEAL}\npath={SEAL}\n"));
        crate::private::create_directory_all(path.parent().unwrap()).unwrap();
        write(&path, &text).unwrap();
        assert_eq!(find(&path), Ok(Found::Ours(text.clone())));
        write(&path, &seal(&format!("# {SEAL}\nother\n"))).unwrap();
        assert_ne!(find(&path), Ok(Found::Ours(text.clone())));
        assert_eq!(remove(&path), Ok(true));
        assert!(!path.exists());

        let changed = text.replace("path=", "path =");
        let unsealed = format!("# {SEAL}\n");
        for other in [changed.as_str(), &unsealed, "somebody else's", ""] {
            fs::write(&path, other).unwrap();
            assert_eq!(find(&path), Ok(Found::Foreign));
            assert_eq!(write(&path, &text), Err(FOREIGN));
            assert_eq!(remove(&path), Err(FOREIGN));
            assert_eq!(fs::read(&path).unwrap(), other.as_bytes());
        }
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }
    #[test]
    #[cfg(unix)]
    fn links_and_open_directories_are_refused_and_files_are_private() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let text = seal(&format!("# {SEAL}\n"));
        let (target, link) = (root.path().join("target"), root.path().join("link"));
        write(&target, &text).unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        symlink(&target, &link).unwrap();
        assert_eq!(write(&link, &text), Err(FOREIGN));
        assert_eq!(remove(&link), Err(FOREIGN));
        assert!(target.exists() && link.is_symlink());

        let open = root.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(write(&open.join("entry"), &text), Err(PLACE));
        assert_eq!(fs::read_dir(&open).unwrap().count(), 0);
    }
}

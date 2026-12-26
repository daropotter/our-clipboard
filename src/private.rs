//! Owner-only local files: the one place that creates them and checks them.
//!
//! On Unix "private" means mode 0600/0700, as before; call sites that also check
//! the owner keep doing so themselves. On Windows it means owned by the current
//! user, with a protected DACL that allows nobody else, and not a reparse point.
//! See docs/WINDOWS-PILOT.md for what that does and does not protect against.
use std::{
    fs::{self, File, Metadata},
    io,
    path::Path,
};
use tempfile::NamedTempFile;

#[cfg(any(windows, test))]
mod acl;
#[cfg(windows)]
mod windows;

/// Whether an entry that was just inspected grants nothing to other users.
/// The caller has already checked that it is of the expected type.
#[cfg(unix)]
pub(crate) fn is_private(_path: &Path, metadata: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o077 == 0
}
#[cfg(windows)]
pub(crate) fn is_private(path: &Path, metadata: &Metadata) -> bool {
    windows::check(path, metadata.is_dir()).is_ok()
}
#[cfg(not(any(unix, windows)))]
pub(crate) fn is_private(_path: &Path, _metadata: &Metadata) -> bool {
    false
}

/// [`is_private`] for a file that a library creates beside ours, such as a SQLite
/// journal. On Windows it has only what it inherits from its checked directory.
#[cfg(not(windows))]
pub(crate) fn is_private_sidecar(path: &Path, metadata: &Metadata) -> bool {
    is_private(path, metadata)
}
#[cfg(windows)]
pub(crate) fn is_private_sidecar(path: &Path, _metadata: &Metadata) -> bool {
    windows::check_sidecar(path).is_ok()
}

/// The Windows check alone, for places whose Unix rule is different or absent.
/// Always true elsewhere.
pub(crate) fn windows_acl_allows(_path: &Path, _directory: bool) -> bool {
    #[cfg(windows)]
    return windows::check(_path, _directory).is_ok();
    #[cfg(not(windows))]
    true
}

/// Open for reading. On Windows the returned handle itself is what was checked,
/// so the content cannot be swapped between the check and the read; a refusal is
/// `PermissionDenied`.
pub(crate) fn open(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    return windows::open(path);
    #[cfg(not(windows))]
    File::open(path)
}

/// Open a token file which the user wrote with another program, for a single read
/// from the returned handle. Unlike [`open`] this accepts what an ordinary file in a
/// home directory inherits; see docs/WINDOWS-PILOT.md for the rule.
#[cfg(windows)]
#[cfg_attr(
    not(all(feature = "clipboard", feature = "os-keyring")),
    allow(dead_code)
)]
pub(crate) fn open_token(path: &Path) -> io::Result<File> {
    windows::open_token(path)
}

/// Open a lock file for reading and writing, optionally creating it private.
pub(crate) fn open_lock(path: &Path, create: bool) -> io::Result<File> {
    #[cfg(windows)]
    return windows::open_lock(path, create);
    #[cfg(not(windows))]
    {
        let mut options = fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(create)
            .truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)
    }
}

/// Create a private file that must not exist yet.
pub(crate) fn create_new(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    return windows::create_new(path);
    #[cfg(not(windows))]
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)
    }
}

/// Attributes for an object which only the current user may use. Windows only.
#[cfg(windows)]
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(crate) fn with_owner_only_security<T>(
    directory: bool,
    call: impl FnOnce(&windows_sys::Win32::Security::SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    windows::with_owner_only_security(directory, call)
}

/// Whether another process runs as this user, from its process token. Windows only.
#[cfg(windows)]
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(crate) fn process_belongs_to_current_user(pid: u32) -> io::Result<bool> {
    windows::process_belongs_to_current_user(pid)
}

/// A private temporary file, to be renamed into place.
pub(crate) fn temp_in(directory: &Path) -> io::Result<NamedTempFile> {
    #[cfg(windows)]
    return tempfile::Builder::new().make_in(directory, windows::create_new);
    #[cfg(not(windows))]
    NamedTempFile::new_in(directory)
}

/// Create one private directory; the parent must exist.
pub(crate) fn create_directory(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    return windows::create_directory(path);
    #[cfg(not(windows))]
    {
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder.create(path)
    }
}

/// Create a private directory and any missing parent. An existing directory is
/// left as it is; the caller checks it. On Windows the parents above the last one
/// inherit from their own parent.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(crate) fn create_directory_all(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        if path.is_dir() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        match windows::create_directory(path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
            other => other,
        }
    }
    #[cfg(not(windows))]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)
    }
}

/// Make a file or directory that this process has just created private. Never
/// for something that already held data: that is refused, not repaired.
pub(crate) fn restrict(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if fs::metadata(path)?.is_dir() {
            0o700
        } else {
            0o600
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(windows)]
    return windows::restrict(path);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod windows_tests;

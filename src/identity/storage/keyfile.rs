//! An explicit owner-only key file for one identity profile.
use super::{IdentityError, SecretStore};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MARKER: &str = "identity.key-file";
const MARKER_HEADER: &str = "our-clipboard-key-file-v1";
const MAX_MARKER: u64 = 4096;

/// Absolute, lexically normalized path without resolving symlinks.
pub(super) fn normalized(path: &Path) -> Result<PathBuf, IdentityError> {
    use std::path::Component;
    let absolute = std::path::absolute(path).map_err(|_| IdentityError::Configuration)?;
    let mut parts = Vec::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                _ => return Err(IdentityError::Configuration),
            },
            other => parts.push(other),
        }
    }
    let mut normalized = PathBuf::new();
    for part in parts {
        normalized.push(part.as_os_str());
    }
    Ok(normalized)
}

/// An explicit key file path: absolute, normalized and naming a file.
pub(super) fn key_path(path: &Path) -> Result<PathBuf, IdentityError> {
    let normalized = normalized(path)?;
    if !matches!(
        normalized.components().next_back(),
        Some(std::path::Component::Normal(_))
    ) {
        return Err(IdentityError::UnsafeKeyFile);
    }
    Ok(normalized)
}

/// A key file the user chose explicitly for this profile. Its path is stored
/// in the private profile directory, never in the OS credential store.
pub(super) struct FileStore {
    path: PathBuf,
}
impl FileStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}
const SECRET_LEN: usize = 37;
impl SecretStore for FileStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        match read_key(&self.path)? {
            Some(secret) if secret.len() == SECRET_LEN => Ok(Some(Zeroizing::new(secret))),
            Some(_) => Err(IdentityError::CorruptSecret),
            None => Ok(None),
        }
    }
    fn save(&self, secret: &[u8]) -> Result<(), IdentityError> {
        if secret.len() != SECRET_LEN {
            return Err(IdentityError::CorruptSecret);
        }
        create_key(&self.path, secret)
    }
    fn delete(&self) -> Result<(), IdentityError> {
        // Removing the explicit key file is never part of an identity command.
        Err(IdentityError::Configuration)
    }
}

fn read_bounded(file: File, limit: u64, error: IdentityError) -> Result<Vec<u8>, IdentityError> {
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| error)?;
    if bytes.len() as u64 > limit {
        return Err(error);
    }
    Ok(bytes)
}

#[cfg(unix)]
fn verify_unix(file: &File) -> Result<(), IdentityError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata().map_err(|_| IdentityError::Configuration)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(IdentityError::UnsafeKeyFile);
    }
    Ok(())
}
#[cfg(unix)]
fn read_key(path: &Path) -> Result<Option<Vec<u8>>, IdentityError> {
    use std::os::unix::fs::OpenOptionsExt;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(IdentityError::Configuration),
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(IdentityError::UnsafeKeyFile);
        }
        Ok(_) => {}
    }
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(IdentityError::UnsafeKeyFile);
        }
        Err(_) => return Err(IdentityError::UnsafeKeyFile),
    };
    verify_unix(&file)?;
    read_bounded(file, SECRET_LEN as u64, IdentityError::CorruptSecret).map(Some)
}
#[cfg(unix)]
fn create_key(path: &Path, secret: &[u8]) -> Result<(), IdentityError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| IdentityError::StorageFailed)?;
    let result = (|| {
        verify_unix(&file)?;
        file.write_all(secret)
            .and_then(|()| file.sync_all())
            .map_err(|_| IdentityError::StorageFailed)
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(windows)]
fn read_key(path: &Path) -> Result<Option<Vec<u8>>, IdentityError> {
    let file = match crate::private::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(IdentityError::UnsafeKeyFile);
        }
        Err(_) => return Err(IdentityError::UnsafeKeyFile),
    };
    let metadata = file.metadata().map_err(|_| IdentityError::Configuration)?;
    if !metadata.file_type().is_file() {
        return Err(IdentityError::UnsafeKeyFile);
    }
    read_bounded(file, SECRET_LEN as u64, IdentityError::CorruptSecret).map(Some)
}
#[cfg(windows)]
fn create_key(path: &Path, secret: &[u8]) -> Result<(), IdentityError> {
    let mut file = crate::private::create_new(path).map_err(|_| IdentityError::StorageFailed)?;
    let result = file
        .write_all(secret)
        .and_then(|()| file.sync_all())
        .map_err(|_| IdentityError::StorageFailed);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(not(any(unix, windows)))]
fn read_key(_: &Path) -> Result<Option<Vec<u8>>, IdentityError> {
    Err(IdentityError::Configuration)
}
#[cfg(not(any(unix, windows)))]
fn create_key(_: &Path, _: &[u8]) -> Result<(), IdentityError> {
    Err(IdentityError::Configuration)
}

/// Read a file inside an already checked private profile directory.
fn open_marker(path: &Path) -> Result<Option<File>, IdentityError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(IdentityError::Configuration),
            Ok(metadata)
                if !metadata.file_type().is_file()
                    || !crate::private::is_private(path, &metadata) =>
            {
                return Err(IdentityError::Configuration);
            }
            Ok(_) => {}
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| IdentityError::Configuration)?;
        let metadata = file.metadata().map_err(|_| IdentityError::Configuration)?;
        use std::os::unix::fs::MetadataExt;
        if !metadata.file_type().is_file()
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err(IdentityError::Configuration);
        }
        Ok(Some(file))
    }
    #[cfg(windows)]
    {
        match crate::private::open(path) {
            Ok(file) => {
                let metadata = file.metadata().map_err(|_| IdentityError::Configuration)?;
                if !metadata.file_type().is_file() {
                    return Err(IdentityError::Configuration);
                }
                Ok(Some(file))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(IdentityError::Configuration),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(None)
    }
}

pub(super) fn read_marker(root: &Path, profile: &str) -> Result<Option<PathBuf>, IdentityError> {
    let directory = root.join(profile);
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(IdentityError::Configuration),
        Ok(metadata)
            if !metadata.file_type().is_dir()
                || !crate::private::is_private(&directory, &metadata) =>
        {
            return Err(IdentityError::Configuration);
        }
        Ok(_) => {}
    }
    let path = directory.join(MARKER);
    let Some(file) = open_marker(&path)? else {
        return Ok(None);
    };
    let bytes = read_bounded(file, MAX_MARKER, IdentityError::Configuration)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| IdentityError::Configuration)?;
    let mut lines = text.split('\n');
    if lines.next() != Some(MARKER_HEADER) {
        return Err(IdentityError::Configuration);
    }
    let value = lines.next().ok_or(IdentityError::Configuration)?;
    if lines.next().is_some()
        || value.is_empty()
        || value.contains(['\0', '\r'])
        || !Path::new(value).is_absolute()
    {
        return Err(IdentityError::Configuration);
    }
    Ok(Some(PathBuf::from(value)))
}
pub(super) fn write_marker(
    root: &Path,
    profile: &str,
    key_file: &Path,
) -> Result<(), IdentityError> {
    let value = key_file.to_str().ok_or(IdentityError::Configuration)?;
    if value.is_empty() || value.contains(['\n', '\r', '\0']) {
        return Err(IdentityError::Configuration);
    }
    match read_marker(root, profile)? {
        Some(existing) if existing == key_file => return Ok(()),
        Some(_) => return Err(IdentityError::Configuration),
        None => {}
    }
    let directory = root.join(profile);
    let content = format!("{MARKER_HEADER}\n{value}");
    let mut file = crate::private::temp_in(&directory).map_err(|_| IdentityError::Configuration)?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| IdentityError::Configuration)?;
    let path = directory.join(MARKER);
    match file.persist_noclobber(&path) {
        Ok(_) => {
            #[cfg(unix)]
            if let Ok(directory_file) = File::open(&directory) {
                let _ = directory_file.sync_all();
            }
            Ok(())
        }
        Err(_) => match read_marker(root, profile)? {
            Some(existing) if existing == key_file => Ok(()),
            _ => Err(IdentityError::Configuration),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile_root() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("server");
        crate::private::create_directory(&directory).unwrap();
        (root, directory)
    }
    #[test]
    fn the_marker_round_trips_and_refuses_another_key_file() {
        let (root, directory) = profile_root();
        assert_eq!(read_marker(root.path(), "server").unwrap(), None);
        let key = directory.join("server.key");
        let absolute = std::path::absolute(&key).unwrap();
        write_marker(root.path(), "server", &absolute).unwrap();
        assert_eq!(
            read_marker(root.path(), "server").unwrap(),
            Some(absolute.clone())
        );
        write_marker(root.path(), "server", &absolute).unwrap();
        let other = directory.join("other.key");
        assert_eq!(
            write_marker(root.path(), "server", &other).unwrap_err(),
            IdentityError::Configuration
        );
        assert_eq!(read_marker(root.path(), "server").unwrap(), Some(absolute));
    }
    #[test]
    fn a_corrupt_or_unsafe_marker_is_refused() {
        let (root, directory) = profile_root();
        let marker = directory.join(MARKER);
        std::fs::write(&marker, format!("{MARKER_HEADER}\nrelative/key")).unwrap();
        assert_eq!(
            read_marker(root.path(), "server").unwrap_err(),
            IdentityError::Configuration
        );
        std::fs::write(&marker, "wrong header\n/absolute/key").unwrap();
        assert_eq!(
            read_marker(root.path(), "server").unwrap_err(),
            IdentityError::Configuration
        );
        std::fs::write(&marker, format!("{MARKER_HEADER}\n/absolute/key\nextra")).unwrap();
        assert_eq!(
            read_marker(root.path(), "server").unwrap_err(),
            IdentityError::Configuration
        );
        let too_long = format!("{MARKER_HEADER}\n/{}", "a".repeat(MAX_MARKER as usize));
        std::fs::write(&marker, too_long).unwrap();
        assert_eq!(
            read_marker(root.path(), "server").unwrap_err(),
            IdentityError::Configuration
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&marker, format!("{MARKER_HEADER}\n/absolute/key")).unwrap();
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                read_marker(root.path(), "server").unwrap_err(),
                IdentityError::Configuration
            );
        }
    }
    #[test]
    fn the_key_file_is_created_owner_only_and_loaded_without_changes() {
        let directory = tempdir_private();
        let path = directory.path().join("server.key");
        let store = FileStore::new(path.clone());
        assert!(store.load().unwrap().is_none());
        let secret: &[u8; 37] = b"OCSK\x010123456789abcdef0123456789abcdef";
        store.save(secret).unwrap();
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.as_slice(), secret);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(store.load().unwrap().unwrap().as_slice(), secret);
    }
    #[test]
    fn a_different_secret_cannot_overwrite_an_existing_key_file() {
        let directory = tempdir_private();
        let path = directory.path().join("server.key");
        let store = FileStore::new(path.clone());
        let first: &[u8; 37] = b"OCSK\x010123456789abcdef0123456789abcdef";
        store.save(first).unwrap();
        assert!(matches!(
            store.save(b"OCSK\x02fedcba9876543210fedcba9876543210"),
            Err(IdentityError::StorageFailed)
        ));
        assert_eq!(store.load().unwrap().unwrap().as_slice(), first);
    }
    #[test]
    fn corrupt_or_oversized_key_files_are_refused() {
        let directory = tempdir_private();
        let path = directory.path().join("server.key");
        let store = FileStore::new(path.clone());
        store
            .save(b"OCSK\x010123456789abcdef0123456789abcdef")
            .unwrap();
        std::fs::write(&path, b"too short").unwrap();
        assert!(matches!(store.load(), Err(IdentityError::CorruptSecret)));
        std::fs::write(&path, [b'X'; 40]).unwrap();
        assert!(matches!(store.load(), Err(IdentityError::CorruptSecret)));
    }
    #[cfg(unix)]
    #[test]
    fn a_link_or_open_key_file_is_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempdir_private();
        let real = directory.path().join("real.key");
        let store = FileStore::new(real.clone());
        store
            .save(b"OCSK\x010123456789abcdef0123456789abcdef")
            .unwrap();
        let link = directory.path().join("link.key");
        symlink(&real, &link).unwrap();
        let linked = FileStore::new(link);
        assert!(matches!(linked.load(), Err(IdentityError::UnsafeKeyFile)));
        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(store.load(), Err(IdentityError::UnsafeKeyFile)));
    }
    fn tempdir_private() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(windows)]
        crate::private::restrict(directory.path()).unwrap();
        directory
    }
}

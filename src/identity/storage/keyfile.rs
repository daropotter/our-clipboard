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

/// Resolve the existing part of a path (including symlinked ancestors and
/// Windows casing) and append the missing trailing components lexically.
pub(super) fn resolved(path: &Path) -> Result<PathBuf, IdentityError> {
    let mut tail = Vec::new();
    let mut current = std::path::absolute(path).map_err(|_| IdentityError::Configuration)?;
    loop {
        match fs::canonicalize(&current) {
            Ok(mut target) => {
                for part in tail.iter().rev() {
                    target.push(part);
                }
                return Ok(target);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = current.file_name() else {
                    return Err(IdentityError::Configuration);
                };
                tail.push(name.to_os_string());
                if !current.pop() {
                    return Err(IdentityError::Configuration);
                }
            }
            Err(_) => return Err(IdentityError::Configuration),
        }
    }
}

#[cfg(not(windows))]
pub(super) fn starts_with(base: &Path, path: &Path) -> bool {
    path.starts_with(base)
}
#[cfg(windows)]
pub(super) fn starts_with(base: &Path, path: &Path) -> bool {
    use std::path::Component;
    fn same(left: Component<'_>, right: Component<'_>) -> bool {
        match (left, right) {
            (Component::Prefix(left), Component::Prefix(right)) => left
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&right.as_os_str().to_string_lossy()),
            (Component::Normal(left), Component::Normal(right)) => {
                left.to_string_lossy().to_lowercase() == right.to_string_lossy().to_lowercase()
            }
            (left, right) => left == right,
        }
    }
    let mut path = path.components();
    for part in base.components() {
        let Some(candidate) = path.next() else {
            return false;
        };
        if !same(part, candidate) {
            return false;
        }
    }
    true
}

fn comparable(path: &Path) -> Result<PathBuf, IdentityError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let parent = path.parent().ok_or(IdentityError::Configuration)?;
            let name = path.file_name().ok_or(IdentityError::Configuration)?;
            let mut resolved_parent = resolved(parent)?;
            resolved_parent.push(name);
            Ok(resolved_parent)
        }
        Ok(_) => resolved(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => resolved(path),
        Err(_) => Err(IdentityError::Configuration),
    }
}

/// Whether two spellings resolve to the same existing path, including Windows
/// case and symlinked ancestors. A final symlink is not treated as its target.
pub(super) fn same_path(left: &Path, right: &Path) -> Result<bool, IdentityError> {
    let left = comparable(left)?;
    let right = comparable(right)?;
    Ok(starts_with(&left, &right) && starts_with(&right, &left))
}

/// Whether a marker value fits the header and the marker read bound.
pub(super) fn check_key_text(text: &str) -> Result<(), IdentityError> {
    if text.is_empty()
        || text.contains(['\n', '\r', '\0'])
        || MARKER_HEADER.len() + 1 + text.len() > MAX_MARKER as usize
    {
        Err(IdentityError::Configuration)
    } else {
        Ok(())
    }
}

/// A key file the user chose explicitly for this profile. Its path is stored
/// in the private profile directory, never in the OS credential store.
pub(super) struct FileStore {
    path: PathBuf,
    metadata_directory: Option<PathBuf>,
}
impl FileStore {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            metadata_directory: None,
        }
    }
    pub fn bound(path: PathBuf, metadata_directory: PathBuf) -> Self {
        Self {
            path,
            metadata_directory: Some(metadata_directory),
        }
    }
    fn refuse_metadata_directory(&self) -> Result<(), IdentityError> {
        let Some(directory) = &self.metadata_directory else {
            return Ok(());
        };
        let directory = fs::canonicalize(directory).map_err(|_| IdentityError::Configuration)?;
        let parent = self.path.parent().ok_or(IdentityError::Configuration)?;
        let parent = match fs::canonicalize(parent) {
            Ok(parent) => parent,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(IdentityError::Configuration),
        };
        if starts_with(&directory, &parent) {
            return Err(IdentityError::Configuration);
        }
        Ok(())
    }
}
const SECRET_LEN: usize = 37;
impl SecretStore for FileStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        self.refuse_metadata_directory()?;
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
        self.refuse_metadata_directory()?;
        create_key(&self.path, secret)
    }
    fn sync(&self) -> Result<(), IdentityError> {
        let directory = self.path.parent().ok_or(IdentityError::StorageFailed)?;
        sync_directory(directory).map_err(|_| IdentityError::StorageFailed)
    }
    fn delete(&self) -> Result<(), IdentityError> {
        // Removing the explicit key file is never part of an identity command.
        Err(IdentityError::Configuration)
    }
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> std::io::Result<()> {
    File::open(directory).and_then(|file| file.sync_all())
}
#[cfg(not(unix))]
fn sync_directory(_: &Path) -> std::io::Result<()> {
    Ok(())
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
#[cfg(any(unix, windows))]
fn create_key(path: &Path, secret: &[u8]) -> Result<(), IdentityError> {
    let directory = path.parent().ok_or(IdentityError::StorageFailed)?;
    let mut file = crate::private::temp_in(directory).map_err(|_| IdentityError::StorageFailed)?;
    file.write_all(secret)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| IdentityError::StorageFailed)?;
    file.persist_noclobber(path)
        .map_err(|_| IdentityError::StorageFailed)?;
    sync_directory(directory).map_err(|_| IdentityError::StorageFailed)?;
    Ok(())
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
    check_key_text(value)?;
    let directory = root.join(profile);
    if let Some(existing) = read_marker(root, profile)? {
        if !same_path(&existing, key_file)? {
            return Err(IdentityError::Configuration);
        }
        sync_directory(&directory).map_err(|_| IdentityError::Configuration)?;
        return Ok(());
    }
    let content = format!("{MARKER_HEADER}\n{value}");
    let mut file = crate::private::temp_in(&directory).map_err(|_| IdentityError::Configuration)?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| IdentityError::Configuration)?;
    let path = directory.join(MARKER);
    match file.persist_noclobber(&path) {
        Ok(_) => {
            sync_directory(&directory).map_err(|_| IdentityError::Configuration)?;
            Ok(())
        }
        Err(_) => match read_marker(root, profile)? {
            Some(existing) if same_path(&existing, key_file)? => {
                sync_directory(&directory).map_err(|_| IdentityError::Configuration)?;
                Ok(())
            }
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
    fn write_private_marker(directory: &Path, content: &str) {
        let path = directory.join(MARKER);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("{error}"),
        }
        let mut file = crate::private::create_new(&path).unwrap();
        std::io::Write::write_all(&mut file, content.as_bytes()).unwrap();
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
        write_private_marker(&directory, &format!("{MARKER_HEADER}\nrelative/key"));
        assert_eq!(
            read_marker(root.path(), "server").unwrap_err(),
            IdentityError::Configuration
        );
        write_private_marker(&directory, "wrong header\n/absolute/key");
        assert_eq!(
            read_marker(root.path(), "server").unwrap_err(),
            IdentityError::Configuration
        );
        write_private_marker(
            &directory,
            &format!("{MARKER_HEADER}\n/absolute/key\nextra"),
        );
        assert_eq!(
            read_marker(root.path(), "server").unwrap_err(),
            IdentityError::Configuration
        );
        let too_long = format!("{MARKER_HEADER}\n/{}", "a".repeat(MAX_MARKER as usize));
        write_private_marker(&directory, &too_long);
        assert_eq!(
            read_marker(root.path(), "server").unwrap_err(),
            IdentityError::Configuration
        );
        let overlong_key = directory.join("a".repeat(MAX_MARKER as usize));
        assert_eq!(
            write_marker(root.path(), "server", &overlong_key).unwrap_err(),
            IdentityError::Configuration
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let marker = directory.join(MARKER);
            write_private_marker(&directory, &format!("{MARKER_HEADER}\n/absolute/key"));
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                read_marker(root.path(), "server").unwrap_err(),
                IdentityError::Configuration
            );
        }
    }
    #[test]
    fn resolved_paths_handle_missing_relative_directories() {
        let path = resolved(Path::new("missing-relative-parent/child")).unwrap();
        assert!(path.is_absolute(), "{path:?}");
        assert!(path.ends_with("missing-relative-parent/child"), "{path:?}");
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
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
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
    #[cfg(unix)]
    #[test]
    fn a_bound_store_refuses_a_symlinked_parent_inside_the_metadata_directory() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config");
        let profile = config.join("server");
        crate::private::create_directory_all(&profile).unwrap();
        let alias = root.path().join("alias");
        symlink(&config, &alias).unwrap();
        let store = FileStore::bound(alias.join("server").join("device.pub"), profile.clone());
        assert!(matches!(store.load(), Err(IdentityError::Configuration)));
        let secret: &[u8; 37] = b"OCSK\x010123456789abcdef0123456789abcdef";
        assert!(matches!(
            store.save(secret),
            Err(IdentityError::Configuration)
        ));
        assert!(!profile.join("device.pub").exists());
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

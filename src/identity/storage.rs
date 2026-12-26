use super::*;
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
mod keyfile;
const SECRET_MAGIC: &[u8; 5] = b"OCSK\x01";
const PIN_MAGIC: &[u8; 5] = b"OCIP\x01";
#[cfg(feature = "os-keyring")]
const SERVICE: &str = "org.daropotter.our-clipboard";
#[cfg(all(feature = "os-keyring", target_os = "linux"))]
mod linux;

/// One named item of the credential store. An identity profile may instead be
/// explicitly bound to one owner-only key file.
pub(crate) trait SecretStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError>;
    fn save(&self, secret: &[u8]) -> Result<(), IdentityError>;
    /// Confirm a newly created or adopted store entry is durable.
    fn sync(&self) -> Result<(), IdentityError> {
        Ok(())
    }
    /// Removing an absent item succeeds.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    fn delete(&self) -> Result<(), IdentityError>;
}
pub(crate) fn validate_profile(profile: &str) -> Result<(), IdentityError> {
    if profile.is_empty()
        || profile.len() > 64
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Err(IdentityError::InvalidProfile)
    } else {
        Ok(())
    }
}
pub(super) fn lock(root: &Path, profile: &str) -> Result<(File, PathBuf), IdentityError> {
    lock_profile(root, profile, true)
}
pub(super) fn lock_existing(root: &Path, profile: &str) -> Result<(File, PathBuf), IdentityError> {
    lock_profile(root, profile, false)
}
fn lock_profile(
    root: &Path,
    profile: &str,
    create: bool,
) -> Result<(File, PathBuf), IdentityError> {
    validate_profile(profile)?;
    let directory = root.join(profile);
    if create {
        crate::private::create_directory_all(&directory)
            .map_err(|_| IdentityError::Configuration)?;
    }
    let directory_meta = fs::symlink_metadata(&directory).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            IdentityError::Missing
        } else {
            IdentityError::Configuration
        }
    })?;
    if !directory_meta.file_type().is_dir() || directory_meta.file_type().is_symlink() {
        return Err(IdentityError::Configuration);
    }
    if !crate::private::is_private(&directory, &directory_meta) {
        return Err(IdentityError::Configuration);
    }
    let path = directory.join("identity.lock");
    match fs::symlink_metadata(&path) {
        Ok(meta) if !meta.file_type().is_file() || meta.file_type().is_symlink() => {
            return Err(IdentityError::Configuration);
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(IdentityError::Missing),
        Err(_) => return Err(IdentityError::Configuration),
    }
    let file =
        crate::private::open_lock(&path, create).map_err(|_| IdentityError::Configuration)?;
    file.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => IdentityError::Busy,
        _ => IdentityError::Configuration,
    })?;
    Ok((file, directory.join("device.pub")))
}
pub(super) fn read_pin(path: &Path) -> Result<Option<[u8; 32]>, IdentityError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(meta) if !meta.file_type().is_file() => return Err(IdentityError::Configuration),
        Err(_) => return Err(IdentityError::Configuration),
        _ => {}
    }
    let mut bytes = Vec::new();
    crate::private::open(path)
        .map_err(|_| IdentityError::Configuration)?
        .take(38)
        .read_to_end(&mut bytes)
        .map_err(|_| IdentityError::Configuration)?;
    if bytes.len() != 37 || &bytes[..5] != PIN_MAGIC {
        return Err(IdentityError::CorruptPin);
    }
    Ok(Some(
        bytes[5..]
            .try_into()
            .map_err(|_| IdentityError::CorruptPin)?,
    ))
}
fn write_pin(path: &Path, public: &[u8; 32]) -> Result<(), IdentityError> {
    let mut file = crate::private::temp_in(path.parent().ok_or(IdentityError::Configuration)?)
        .map_err(|_| IdentityError::Configuration)?;
    file.write_all(PIN_MAGIC)
        .and_then(|_| file.write_all(public))
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| IdentityError::Configuration)?;
    file.persist_noclobber(path)
        .map_err(|_| IdentityError::Configuration)?;
    Ok(())
}
fn stored_identity(bytes: &[u8]) -> Result<DeviceIdentity, IdentityError> {
    if bytes.len() != 37 || &bytes[..5] != SECRET_MAGIC {
        return Err(IdentityError::CorruptSecret);
    }
    DeviceIdentity::from_seed(
        bytes[5..]
            .try_into()
            .map_err(|_| IdentityError::CorruptSecret)?,
    )
}
fn load(
    store: &impl SecretStore,
    root: &Path,
    profile: &str,
    initialize: bool,
) -> Result<DeviceIdentity, IdentityError> {
    load_complete(store, root, profile, initialize, || Ok(()))
}

fn load_complete(
    store: &impl SecretStore,
    root: &Path,
    profile: &str,
    initialize: bool,
    mut complete: impl FnMut() -> Result<(), IdentityError>,
) -> Result<DeviceIdentity, IdentityError> {
    let (_guard, path) = if initialize {
        lock(root, profile)?
    } else {
        lock_existing(root, profile)?
    };
    let pin = read_pin(&path)?;
    if let Some(secret) = store.load()? {
        let identity = stored_identity(&secret)?;
        let pinned = match pin {
            Some(public) if public != identity.public_key() => {
                return Err(IdentityError::PinMismatch);
            }
            None if !initialize => return Err(IdentityError::Missing),
            _ => pin.is_some(),
        };
        if initialize {
            store.sync()?;
            if !pinned {
                write_pin(&path, &identity.public_key())?;
            }
        }
        complete()?;
        return Ok(identity);
    }
    if !initialize || pin.is_some() {
        return Err(IdentityError::Missing);
    }
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| IdentityError::StorageFailed)?;
    let identity = DeviceIdentity::from_seed(&seed)?;
    let mut encoded = Zeroizing::new(SECRET_MAGIC.to_vec());
    encoded.extend_from_slice(seed.as_ref());
    store.save(&encoded)?;
    let saved = store.load()?.ok_or(IdentityError::StorageFailed)?;
    if stored_identity(&saved)?.public_key() != identity.public_key() {
        return Err(IdentityError::StorageFailed);
    }
    write_pin(&path, &identity.public_key())?;
    complete()?;
    Ok(identity)
}

#[cfg(all(feature = "os-keyring", not(target_os = "linux")))]
struct PlatformStore(keyring::Entry);
#[cfg(all(feature = "os-keyring", not(target_os = "linux")))]
impl SecretStore for PlatformStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        match self.0.get_secret() {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(IdentityError::Unavailable),
        }
    }
    fn save(&self, secret: &[u8]) -> Result<(), IdentityError> {
        self.0
            .set_secret(secret)
            .map_err(|_| IdentityError::StorageFailed)
    }
    fn delete(&self) -> Result<(), IdentityError> {
        match self.0.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(IdentityError::Unavailable),
        }
    }
}
/// Another item of the same service. The account must not start with
/// `client-v1:`, which holds identities.
#[cfg(all(feature = "os-keyring", feature = "clipboard"))]
pub(crate) fn secret_store(account: String) -> Result<impl SecretStore, IdentityError> {
    platform_store(account)
}
/// Hold the lock of an existing profile; returns its directory.
#[cfg(any(all(feature = "os-keyring", feature = "clipboard"), test))]
#[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
pub(crate) fn lock_directory(root: &Path, profile: &str) -> Result<(File, PathBuf), IdentityError> {
    let (guard, pin) = lock_existing(root, profile)?;
    let directory = pin.parent().ok_or(IdentityError::Configuration)?;
    Ok((guard, directory.to_path_buf()))
}
#[cfg(feature = "os-keyring")]
pub fn manage(
    action: &str,
    profile: &str,
    key_file: Option<&Path>,
) -> Result<String, IdentityError> {
    let root = configuration_root()?;
    manage_at(action, profile, &root, key_file, || {
        platform_store(format!("client-v1:{profile}"))
    })
}

fn manage_at<S: SecretStore>(
    action: &str,
    profile: &str,
    root: &Path,
    key_file: Option<&Path>,
    platform: impl FnOnce() -> Result<S, IdentityError>,
) -> Result<String, IdentityError> {
    validate_profile(profile)?;
    let initialize = match action {
        "init" => true,
        "show" => false,
        _ => return Err(IdentityError::Configuration),
    };
    if !initialize && key_file.is_some() {
        return Err(IdentityError::Configuration);
    }
    let marked = keyfile::read_marker(root, profile)?;
    let (identity, storage) = if initialize {
        match key_file {
            Some(path) => {
                let absolute = keyfile::key_path(path)?;
                let text = absolute.to_str().ok_or(IdentityError::Configuration)?;
                keyfile::check_key_text(text)?;
                let profile_directory = root.join(profile);
                let resolved_profile = keyfile::resolved(&profile_directory)?;
                let resolved_key = keyfile::resolved(&absolute)?;
                if keyfile::starts_with(&profile_directory, &absolute)
                    || keyfile::starts_with(&resolved_profile, &resolved_key)
                {
                    return Err(IdentityError::Configuration);
                }
                if let Some(existing) = &marked
                    && !keyfile::same_path(existing, &absolute)?
                {
                    return Err(IdentityError::Configuration);
                }
                let store = keyfile::FileStore::bound(absolute.clone(), profile_directory);
                let identity = load_complete(&store, root, profile, true, || {
                    keyfile::write_marker(root, profile, &absolute)
                })?;
                let storage = format!("owner-only key file {}", absolute.display());
                (identity, storage)
            }
            None => {
                if marked.is_some() {
                    return Err(IdentityError::Configuration);
                }
                let store = platform()?;
                let identity = load(&store, root, profile, true)?;
                (identity, "system credential store".to_owned())
            }
        }
    } else {
        match marked {
            Some(path) => {
                let store = keyfile::FileStore::bound(path.clone(), root.join(profile));
                let identity = load(&store, root, profile, false)?;
                (identity, format!("owner-only key file {}", path.display()))
            }
            None => {
                let store = platform()?;
                let identity = load(&store, root, profile, false)?;
                (identity, "system credential store".to_owned())
            }
        }
    };
    Ok(format!(
        "Client device identity: {}\nStorage: {storage}",
        identity.id().fingerprint()
    ))
}

/// Where an existing profile keeps its local metadata; nothing is created.
#[cfg(feature = "os-keyring")]
pub fn profile_directory(profile: &str) -> Result<PathBuf, IdentityError> {
    validate_profile(profile)?;
    Ok(configuration_root()?.join(profile))
}

/// Load an existing profile only: never initializes, rotates or repairs its pin.
/// A profile bound to an explicit key file never falls back to the credential store.
#[cfg(feature = "os-keyring")]
pub fn open_existing(profile: &str) -> Result<DeviceIdentity, IdentityError> {
    let root = configuration_root()?;
    open_existing_at(&root, profile, || {
        platform_store(format!("client-v1:{profile}"))
    })
}

fn open_existing_at<S: SecretStore>(
    root: &Path,
    profile: &str,
    platform: impl FnOnce() -> Result<S, IdentityError>,
) -> Result<DeviceIdentity, IdentityError> {
    validate_profile(profile)?;
    match keyfile::read_marker(root, profile)? {
        Some(path) => load(
            &keyfile::FileStore::bound(path, root.join(profile)),
            root,
            profile,
            false,
        ),
        None => {
            let store = platform()?;
            load(&store, root, profile, false)
        }
    }
}
#[cfg(all(feature = "os-keyring", target_os = "linux"))]
fn platform_store(user: String) -> Result<linux::Store, IdentityError> {
    linux::Store::open(user)
}
#[cfg(all(feature = "os-keyring", not(target_os = "linux")))]
fn platform_store(user: String) -> Result<PlatformStore, IdentityError> {
    keyring::Entry::new(SERVICE, &user)
        .map(PlatformStore)
        .map_err(|_| IdentityError::Unavailable)
}

#[cfg(feature = "os-keyring")]
pub(super) fn configuration_root() -> Result<PathBuf, IdentityError> {
    let root = if let Some(directory) = std::env::var_os("OUR_CLIPBOARD_CONFIG_DIR") {
        PathBuf::from(directory)
    } else {
        directories::ProjectDirs::from("org", "daropotter", "our-clipboard")
            .ok_or(IdentityError::Configuration)?
            .config_dir()
            .to_path_buf()
    };
    Ok(root)
}

/// The in-memory store of the unit tests.
#[cfg(test)]
pub(crate) mod memory {
    use super::*;
    use std::cell::{Cell, RefCell};
    #[derive(Default)]
    pub(crate) struct Memory {
        pub(crate) secret: RefCell<Option<Zeroizing<Vec<u8>>>>,
        pub(crate) writes: Cell<usize>,
        pub(crate) unavailable: Cell<bool>,
    }
    impl SecretStore for Memory {
        fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
            if self.unavailable.get() {
                Err(IdentityError::Unavailable)
            } else {
                Ok(self
                    .secret
                    .borrow()
                    .as_ref()
                    .map(|s| Zeroizing::new(s.to_vec())))
            }
        }
        fn save(&self, secret: &[u8]) -> Result<(), IdentityError> {
            self.writes.set(self.writes.get() + 1);
            self.secret.replace(Some(Zeroizing::new(secret.to_vec())));
            Ok(())
        }
        fn delete(&self) -> Result<(), IdentityError> {
            if self.unavailable.get() {
                return Err(IdentityError::Unavailable);
            }
            self.writes.set(self.writes.get() + 1);
            self.secret.replace(None);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Processes which other tests are just starting inherit the lock of a profile for a moment.
    use crate::membership::store::tests::serial;
    use memory::Memory;
    #[test]
    fn opening_a_profile_never_creates_a_key_or_recovers_a_missing_pin() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let store = Memory::default();
        assert!(matches!(
            load(&store, root.path(), "pilot", false),
            Err(IdentityError::Missing)
        ));
        assert_eq!(store.writes.get(), 0);
        assert!(!root.path().join("pilot").exists());
        assert!(!root.path().join("pilot/device.pub").exists());
        let initialized = tempfile::tempdir().unwrap();
        load(&store, initialized.path(), "pilot", true).unwrap();
        assert!(matches!(
            load(&store, root.path(), "pilot", false),
            Err(IdentityError::Missing)
        ));
        assert_eq!(store.writes.get(), 1);
        assert!(!root.path().join("pilot/device.pub").exists());
    }
    #[test]
    fn reopening_does_not_repair_a_missing_lock_but_explicit_init_can() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let store = Memory::default();
        let original = load(&store, root.path(), "pilot", true).unwrap().id();
        let path = root.path().join("pilot/identity.lock");
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            load(&store, root.path(), "pilot", false),
            Err(IdentityError::Missing)
        ));
        assert!(!path.exists());
        assert_eq!(
            load(&store, root.path(), "pilot", true).unwrap().id(),
            original
        );
        assert!(path.exists());
        assert_eq!(store.writes.get(), 1);
    }
    #[test]
    fn initializes_once_and_reloads_the_same_identity() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let store = Memory::default();
        let a = load(&store, dir.path(), "default", true).unwrap();
        let b = load(&store, dir.path(), "default", false).unwrap();
        let c = load(&store, dir.path(), "default", true).unwrap();
        assert_eq!(a.id(), b.id());
        assert_eq!(b.id(), c.id());
        assert_eq!(store.writes.get(), 1);
        assert_eq!(
            std::fs::metadata(dir.path().join("default/device.pub"))
                .unwrap()
                .len(),
            37
        );
    }
    #[test]
    fn missing_or_unavailable_credentials_never_replace_a_pinned_identity() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let store = Memory::default();
        load(&store, dir.path(), "default", true).unwrap();
        store.secret.replace(None);
        assert!(matches!(
            load(&store, dir.path(), "default", true),
            Err(IdentityError::Missing)
        ));
        store.unavailable.set(true);
        assert!(matches!(
            load(&store, dir.path(), "default", true),
            Err(IdentityError::Unavailable)
        ));
        assert_eq!(store.writes.get(), 1);
    }
    #[test]
    fn corrupt_secret_or_public_pin_fails_closed() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let store = Memory::default();
        load(&store, dir.path(), "default", true).unwrap();
        store.secret.replace(Some(Zeroizing::new(vec![0; 31])));
        assert!(matches!(
            load(&store, dir.path(), "default", true),
            Err(IdentityError::CorruptSecret)
        ));
        std::fs::write(dir.path().join("default/device.pub"), b"invalid").unwrap();
        assert!(matches!(
            load(&store, dir.path(), "default", true),
            Err(IdentityError::CorruptPin)
        ));
        assert_eq!(store.writes.get(), 1);
    }
    #[test]
    fn existing_credential_recovers_missing_pin_without_key_rotation() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let store = Memory::default();
        let a = load(&store, dir.path(), "default", true).unwrap();
        let b = load(&store, other.path(), "default", true).unwrap();
        assert_eq!(a.id(), b.id());
        assert_eq!(store.writes.get(), 1);
    }
    #[test]
    fn concurrent_profile_access_is_rejected_before_storage_mutation() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let store = Memory::default();
        let (_lock, _) = lock(dir.path(), "default").unwrap();
        assert!(matches!(
            load(&store, dir.path(), "default", true),
            Err(IdentityError::Busy)
        ));
        assert_eq!(store.writes.get(), 0);
        assert!(load(&store, dir.path(), "../other", true).is_err());
    }
    #[test]
    fn replacement_key_is_detected_without_overwriting_it() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let store = Memory::default();
        load(&store, dir.path(), "default", true).unwrap();
        let replacement = Memory::default();
        load(&replacement, other.path(), "default", true).unwrap();
        store.secret.replace(replacement.secret.borrow_mut().take());
        assert!(matches!(
            load(&store, dir.path(), "default", true),
            Err(IdentityError::PinMismatch)
        ));
        assert_eq!(store.writes.get(), 1);
    }
    #[test]
    fn a_key_file_profile_never_consults_the_credential_store() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        let key = std::path::absolute(keys.path().join("server.key")).unwrap();
        let init = manage_at(
            "init",
            "server",
            root.path(),
            Some(&key),
            || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
        )
        .unwrap();
        assert!(init.contains(key.to_str().unwrap()), "{init}");
        assert!(init.contains("Client device identity:"), "{init}");
        assert_eq!(
            keyfile::read_marker(root.path(), "server").unwrap(),
            Some(key.clone())
        );
        let shown = manage_at(
            "show",
            "server",
            root.path(),
            None,
            || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
        )
        .unwrap();
        assert_eq!(shown, init);
        let opened = open_existing_at(
            root.path(),
            "server",
            || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
        )
        .unwrap();
        assert!(shown.contains(&opened.id().fingerprint()));
        std::fs::remove_file(&key).unwrap();
        assert!(matches!(
            open_existing_at(
                root.path(),
                "server",
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Missing)
        ));
    }
    #[test]
    fn a_credential_store_profile_never_selects_a_key_file() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let store = Memory::default();
        let original = load(&store, root.path(), "pilot", true).unwrap();
        let key = root.path().join("pilot/identity.key");
        keyfile::FileStore::new(key).save(&[1; 37]).unwrap();
        let copy = || {
            let fresh = Memory::default();
            fresh.secret.replace(store.secret.borrow().clone());
            fresh
        };
        assert!(matches!(
            open_existing_at(root.path(), "pilot", || -> Result<Memory, IdentityError> {
                Err(IdentityError::Unavailable)
            }),
            Err(IdentityError::Unavailable)
        ));
        assert_eq!(
            open_existing_at(root.path(), "pilot", || Ok(copy()))
                .unwrap()
                .id(),
            original.id()
        );
        let marker = root.path().join("pilot/identity.key-file");
        let mut file = crate::private::create_new(&marker).unwrap();
        file.write_all(b"corrupt").unwrap();
        assert!(matches!(
            open_existing_at(root.path(), "pilot", || -> Result<Memory, IdentityError> {
                panic!("credential store consulted")
            }),
            Err(IdentityError::Configuration)
        ));
    }
    #[test]
    fn an_existing_profile_can_be_bound_to_one_key_file_only() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        let key = std::path::absolute(keys.path().join("server.key")).unwrap();
        let init = manage_at(
            "init",
            "server",
            root.path(),
            Some(&key),
            || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
        )
        .unwrap();
        assert!(matches!(
            manage_at(
                "init",
                "server",
                root.path(),
                None,
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Configuration)
        ));
        let other = std::path::absolute(keys.path().join("other.key")).unwrap();
        assert!(matches!(
            manage_at(
                "init",
                "server",
                root.path(),
                Some(&other),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Configuration)
        ));
        assert!(!other.exists());
        assert!(matches!(
            manage_at(
                "show",
                "server",
                root.path(),
                Some(&key),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Configuration)
        ));
        assert_eq!(
            manage_at(
                "init",
                "server",
                root.path(),
                Some(&key),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            )
            .unwrap(),
            init
        );
    }
    #[test]
    fn a_credential_store_profile_cannot_switch_to_a_key_file() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        let store = Memory::default();
        load(&store, root.path(), "pilot", true).unwrap();
        let missing = std::path::absolute(keys.path().join("missing.key")).unwrap();
        assert!(matches!(
            manage_at(
                "init",
                "pilot",
                root.path(),
                Some(&missing),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Missing)
        ));
        assert!(!missing.exists());
        let other = std::path::absolute(keys.path().join("other.key")).unwrap();
        let mut secret = Vec::from(b"OCSK\x01".as_slice());
        secret.extend_from_slice(&[7; 32]);
        keyfile::FileStore::new(other.clone())
            .save(&secret)
            .unwrap();
        assert!(matches!(
            manage_at(
                "init",
                "pilot",
                root.path(),
                Some(&other),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::PinMismatch)
        ));
        assert_eq!(keyfile::read_marker(root.path(), "pilot").unwrap(), None);
        assert_eq!(store.writes.get(), 1);
    }
    #[cfg(unix)]
    #[test]
    fn a_marker_replaced_by_a_symlink_cannot_be_rebound_to_its_target() {
        let _serial = serial();
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        let key = std::path::absolute(keys.path().join("server.key")).unwrap();
        let init = manage_at(
            "init",
            "server",
            root.path(),
            Some(&key),
            || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
        )
        .unwrap();
        let moved = std::path::absolute(keys.path().join("moved.key")).unwrap();
        std::fs::rename(&key, &moved).unwrap();
        symlink(&moved, &key).unwrap();
        assert!(matches!(
            manage_at(
                "init",
                "server",
                root.path(),
                Some(&moved),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Configuration)
        ));
        assert_eq!(
            keyfile::read_marker(root.path(), "server").unwrap(),
            Some(key.clone())
        );
        assert!(matches!(
            manage_at(
                "show",
                "server",
                root.path(),
                None,
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::UnsafeKeyFile)
        ));
        assert_eq!(
            manage_at(
                "init",
                "server",
                root.path(),
                Some(&key),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            )
            .unwrap_err(),
            IdentityError::UnsafeKeyFile
        );
        assert!(init.contains("Client device identity:"));
    }
    #[cfg(unix)]
    #[test]
    fn a_symlink_key_file_is_refused_when_binding() {
        let _serial = serial();
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        let real = keys.path().join("real.key");
        let mut secret = Vec::from(b"OCSK\x01".as_slice());
        secret.extend_from_slice(&[3; 32]);
        keyfile::FileStore::new(real.clone()).save(&secret).unwrap();
        let link = keys.path().join("link.key");
        symlink(&real, &link).unwrap();
        let absolute = std::path::absolute(&link).unwrap();
        assert!(matches!(
            manage_at(
                "init",
                "server",
                root.path(),
                Some(&absolute),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::UnsafeKeyFile)
        ));
        assert_eq!(keyfile::read_marker(root.path(), "server").unwrap(), None);
        assert!(!root.path().join("server/device.pub").exists());
    }
    #[test]
    fn a_key_file_inside_the_profile_metadata_directory_is_refused() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        for name in [
            "identity.key-file",
            "device.pub",
            "identity.lock",
            "server.key",
        ] {
            let key = root.path().join("server").join(name);
            assert!(matches!(
                manage_at(
                    "init",
                    "server",
                    root.path(),
                    Some(&key),
                    || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
                ),
                Err(IdentityError::Configuration)
            ));
            assert!(!key.exists());
        }
        let escaped = root.path().join("other/../server/key");
        assert!(matches!(
            manage_at(
                "init",
                "server",
                root.path(),
                Some(&escaped),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Configuration)
        ));
        assert!(!root.path().join("server").exists());
    }
    #[cfg(unix)]
    #[test]
    fn a_key_file_inside_the_metadata_directory_through_a_symlink_is_refused() {
        let _serial = serial();
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("config");
        std::fs::create_dir(&root).unwrap();
        let alias = outer.path().join("alias");
        symlink(&root, &alias).unwrap();
        let key = alias.join("server").join("device.pub");
        assert!(matches!(
            manage_at(
                "init",
                "server",
                &root,
                Some(&key),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Configuration)
        ));
        assert!(!root.join("server").exists());
        assert!(!key.exists());
    }
    #[cfg(unix)]
    #[test]
    fn a_symlinked_config_root_with_dot_dot_cannot_hide_the_profile_metadata() {
        let _serial = serial();
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(outer.path().join("some/dir")).unwrap();
        let alias = outer.path().join("alias");
        symlink(outer.path().join("some/dir"), &alias).unwrap();
        let root = outer.path().join("alias/../config");
        let key = outer.path().join("some/config/server/device.pub");
        assert!(matches!(
            manage_at(
                "init",
                "server",
                &root,
                Some(&key),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Configuration)
        ));
        assert!(!outer.path().join("some/config/server").exists());
        assert!(!key.exists());
    }
    #[test]
    fn an_overlong_key_path_is_refused_before_creating_profile_metadata() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("a".repeat(4090));
        assert!(matches!(
            manage_at(
                "init",
                "server",
                root.path(),
                Some(&key),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            ),
            Err(IdentityError::Configuration)
        ));
        assert!(!root.path().join("server").exists());
        assert!(!key.exists());
    }
    #[test]
    fn a_relative_dot_dot_key_path_is_bound_to_its_normalized_path() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        std::fs::create_dir(keys.path().join("sub")).unwrap();
        let key = keys.path().join("server.key");
        let spelling = keys.path().join("sub/../server.key");
        let init = manage_at(
            "init",
            "server",
            root.path(),
            Some(&spelling),
            || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
        )
        .unwrap();
        let normalized = keyfile::key_path(&key).unwrap();
        assert_eq!(
            keyfile::read_marker(root.path(), "server").unwrap(),
            Some(normalized.clone())
        );
        assert!(init.contains(&format!("{}", normalized.display())));
        assert_eq!(
            manage_at(
                "init",
                "server",
                root.path(),
                Some(&normalized),
                || -> Result<Memory, IdentityError> { panic!("credential store consulted") },
            )
            .unwrap(),
            init
        );
    }
}

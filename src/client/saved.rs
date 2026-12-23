//! Relay settings and clipboard consent of one identity profile. The token lives
//! in the credential store only; the profile directory holds the address and a
//! consent record signed by the device key.
use super::stored::Relay;
use crate::identity::{DeviceIdentity, IdentityError, SecretStore, lock_directory};
use crate::transport::outbound::{self, AccessToken};
use ring::digest;
#[cfg(unix)]
use std::fs::File;
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;

const SETTINGS: &str = "relay.json";
const CONSENT: &str = "clipboard-consent";
/// magic | owner key | SHA-256 of the relay address | token
const TOKEN_MAGIC: &[u8; 5] = b"OCRT\x01";
const TOKEN_HEADER: usize = 5 + 32 + 32;
/// magic | signature over the domain, the owner key and the profile name
const CONSENT_MAGIC: &[u8; 5] = b"OCCC\x01";
const CONSENT_DOMAIN: &[u8] = b"our-clipboard/clipboard-consent/v1\0";
const MAX_SETTINGS: u64 = 16 * 1024;

const FILES: &str = "Saved client settings could not be accessed safely: they must be regular owner-only files in the profile directory.";
const CORRUPT: &str =
    "Saved relay settings are invalid; run `client relay set` or `client relay forget`.";
const STORE: &str = "System credential store unavailable or locked; the relay token was not used or changed. There is no file fallback.";
const BOUND_ELSEWHERE: &str = "The stored relay token was saved for another relay address or device identity; run `client relay set` again. It was not sent.";
const CORRUPT_TOKEN: &str = "The stored relay token is invalid; run `client relay set` again.";
#[cfg(feature = "os-keyring")]
pub(super) const CONSENT_INVALID: &str = "The remembered clipboard consent is not valid for this profile and device identity; it was not used. Run `client consent grant` or pass --replace-clipboard.";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Consent {
    Absent,
    Granted,
    Invalid,
}

#[cfg(feature = "os-keyring")]
pub(super) fn root() -> Result<std::path::PathBuf, &'static str> {
    // Any valid name; only the parent is wanted.
    crate::identity::profile_directory("default")
        .map_err(IdentityError::message)?
        .parent()
        .map(Path::to_path_buf)
        .ok_or(FILES)
}
/// The token item of a profile, beside but distinct from its identity item.
#[cfg(feature = "os-keyring")]
pub(super) fn store(profile: &str) -> Result<impl SecretStore + use<>, &'static str> {
    crate::identity::validate_profile(profile).map_err(IdentityError::message)?;
    crate::identity::secret_store(format!("relay-token-v1:{profile}")).map_err(|_| STORE)
}

/// The bounded content of an owner-only regular file in a private profile
/// directory, or None when either does not exist.
fn read_private(root: &Path, profile: &str, name: &str) -> Result<Option<Vec<u8>>, &'static str> {
    crate::identity::validate_profile(profile).map_err(IdentityError::message)?;
    let directory = root.join(profile);
    for (path, is_directory) in [(directory.clone(), true), (directory.join(name), false)] {
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(FILES),
        };
        if meta.file_type().is_dir() != is_directory || meta.file_type().is_symlink() {
            return Err(FILES);
        }
        if !crate::private::windows_acl_allows(&path, is_directory) {
            return Err(FILES);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.uid() != rustix::process::geteuid().as_raw()
                || meta.permissions().mode() & 0o077 != 0
            {
                return Err(FILES);
            }
        }
    }
    let mut bytes = Vec::new();
    crate::private::open(&directory.join(name))
        .map_err(|_| FILES)?
        .take(MAX_SETTINGS + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FILES)?;
    if bytes.len() as u64 > MAX_SETTINGS {
        return Err(FILES);
    }
    Ok(Some(bytes))
}
/// Atomic replacement, mode 0600. The caller holds the profile lock.
fn write_private(directory: &Path, name: &str, bytes: &[u8]) -> Result<(), &'static str> {
    let mut file = crate::private::temp_in(directory).map_err(|_| FILES)?;
    file.write_all(bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| FILES)?;
    file.persist(directory.join(name)).map_err(|_| FILES)?;
    sync(directory)
}
fn sync(directory: &Path) -> Result<(), &'static str> {
    #[cfg(unix)]
    File::open(directory)
        .and_then(|d| d.sync_all())
        .map_err(|_| FILES)?;
    let _ = directory;
    Ok(())
}
/// Returns whether the file existed.
fn remove(directory: &Path, name: &str) -> Result<bool, &'static str> {
    match fs::remove_file(directory.join(name)) {
        Ok(()) => sync(directory).map(|()| true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(FILES),
    }
}

pub(super) fn read_relay(root: &Path, profile: &str) -> Result<Option<Relay>, &'static str> {
    let Some(bytes) = read_private(root, profile, SETTINGS)? else {
        return Ok(None);
    };
    let data: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| CORRUPT)?;
    if data["version"] != 1 {
        return Err(CORRUPT);
    }
    let url = data["relay"].as_str().ok_or(CORRUPT)?;
    outbound::validate_relay_address(url).map_err(|_| CORRUPT)?;
    let ca = match &data["relay_ca"] {
        serde_json::Value::Null => None,
        value => Some(value.as_str().ok_or(CORRUPT)?.to_owned()),
    };
    Ok(Some(Relay {
        url: url.to_owned(),
        ca,
    }))
}
fn address_hash(url: &str) -> [u8; 32] {
    digest::digest(&digest::SHA256, url.as_bytes())
        .as_ref()
        .try_into()
        .expect("SHA256 has fixed size")
}
/// The token first, so that a failing store leaves the saved settings alone. A
/// token which no longer matches the saved address is never sent.
pub(super) fn save_relay(
    store: &impl SecretStore,
    root: &Path,
    profile: &str,
    owner: &[u8; 32],
    relay: &Relay,
    token: &[u8],
) -> Result<(), &'static str> {
    outbound::validate_relay_address(&relay.url).map_err(|e| e.message())?;
    AccessToken::from_bytes(token)
        .map_err(|_| "A relay token is 32-256 ASCII letters, digits, hyphens or underscores; nothing was saved.")?;
    let (_guard, directory) = lock_directory(root, profile).map_err(IdentityError::message)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(TOKEN_HEADER + token.len()));
    secret.extend_from_slice(TOKEN_MAGIC);
    secret.extend_from_slice(owner);
    secret.extend_from_slice(&address_hash(&relay.url));
    secret.extend_from_slice(token);
    store.save(&secret).map_err(|_| STORE)?;
    if store.load().map_err(|_| STORE)?.as_deref() != Some(&*secret) {
        return Err("System credential store could not save or verify the relay token.");
    }
    let settings = serde_json::json!({"version":1,"relay":relay.url,"relay_ca":relay.ca});
    write_private(&directory, SETTINGS, settings.to_string().as_bytes())
}
pub(super) fn token(
    store: &impl SecretStore,
    owner: &[u8; 32],
    url: &str,
) -> Result<Option<Arc<AccessToken>>, &'static str> {
    let Some(secret) = store.load().map_err(|_| STORE)? else {
        return Ok(None);
    };
    if secret.len() <= TOKEN_HEADER || &secret[..5] != TOKEN_MAGIC {
        return Err(CORRUPT_TOKEN);
    }
    if secret[5..37] != *owner || secret[37..TOKEN_HEADER] != address_hash(url) {
        return Err(BOUND_ELSEWHERE);
    }
    AccessToken::from_bytes(&secret[TOKEN_HEADER..])
        .map(Some)
        .map_err(|_| CORRUPT_TOKEN)
}
/// Whether a token is stored, and nothing about it except that it does not
/// belong to the saved address.
pub(super) fn token_status(
    store: &impl SecretStore,
    relay: Option<&Relay>,
) -> Result<&'static str, &'static str> {
    Ok(match store.load().map_err(|_| STORE)? {
        None => "not stored",
        Some(secret)
            if relay.is_some_and(|relay| {
                secret.get(37..TOKEN_HEADER) != Some(&address_hash(&relay.url)[..])
            }) =>
        {
            "stored, but not for this address; run `client relay set` again"
        }
        Some(_) => "stored in the system credential store",
    })
}
/// Removes the token, then the address. A failing store keeps both, so that the
/// removal is visibly incomplete. Needs no identity.
pub(super) fn forget(
    store: &impl SecretStore,
    root: &Path,
    profile: &str,
) -> Result<(), &'static str> {
    let locked = match lock_directory(root, profile) {
        Ok(locked) => Some(locked),
        Err(IdentityError::Missing) => None,
        Err(error) => return Err(error.message()),
    };
    store.delete().map_err(|_| STORE)?;
    if let Some((_guard, directory)) = locked {
        remove(&directory, SETTINGS)?;
    }
    Ok(())
}

fn consent_message(owner: &[u8; 32], profile: &str) -> Vec<u8> {
    let mut message = CONSENT_DOMAIN.to_vec();
    message.extend_from_slice(owner);
    message.extend_from_slice(profile.as_bytes());
    message
}
/// The caller has obtained the consent interactively.
pub(super) fn grant(
    root: &Path,
    profile: &str,
    owner: &DeviceIdentity,
) -> Result<(), &'static str> {
    let (_guard, directory) = lock_directory(root, profile).map_err(IdentityError::message)?;
    let mut record = CONSENT_MAGIC.to_vec();
    record.extend(owner.sign(&consent_message(&owner.public_key(), profile)));
    write_private(&directory, CONSENT, &record)
}
/// Presence only; an unreadable record counts, so that it is verified and refused.
pub(super) fn consent_recorded(root: &Path, profile: &str) -> bool {
    !matches!(read_private(root, profile, CONSENT), Ok(None))
}
pub(super) fn consent(
    root: &Path,
    profile: &str,
    owner: &[u8; 32],
) -> Result<Consent, &'static str> {
    let Some(record) = read_private(root, profile, CONSENT)? else {
        return Ok(Consent::Absent);
    };
    let signature = record
        .strip_prefix(CONSENT_MAGIC)
        .and_then(|bytes| <&[u8; 64]>::try_from(bytes).ok());
    Ok(match signature {
        Some(signature)
            if DeviceIdentity::verify(owner, &consent_message(owner, profile), signature)
                .is_ok() =>
        {
            Consent::Granted
        }
        _ => Consent::Invalid,
    })
}
/// Returns whether anything was remembered. Needs no identity or store.
pub(super) fn revoke(root: &Path, profile: &str) -> Result<bool, &'static str> {
    match lock_directory(root, profile) {
        Ok((_guard, directory)) => remove(&directory, CONSENT),
        Err(IdentityError::Missing) => Ok(false),
        Err(error) => Err(error.message()),
    }
}

#[cfg(test)]
mod tests;

//! Linux identity store over Secret Service.
//!
//! `gnome-keyring-daemon` registers a new client from an idle callback that can
//! run after the client's first method call. `OpenSession` from an unregistered
//! client aborts the daemon, and D-Bus then activates a locked replacement
//! (upstream gnome-keyring issues 190, 196, 206 and 211). Every connection
//! therefore completes a harmless `ReadAlias` round trip first.
//!
//! The collection, item attributes, label, content type and secret bytes are
//! those `keyring` 4 (`zbus-secret-service-keyring-store` 1) wrote, so existing
//! identities open unchanged.
use super::{IdentityError, SERVICE, SecretStore};
use secret_service::{
    EncryptionType,
    blocking::{Item, SecretService},
};
use std::collections::HashMap;
use zbus::blocking::Connection;
use zeroize::Zeroizing;

const CONTENT_TYPE: &str = "application/octet-stream";

pub(super) struct Store {
    service: SecretService<'static>,
    user: String,
}

impl Store {
    pub(super) fn open(user: String) -> Result<Self, IdentityError> {
        let connection = Connection::session().map_err(|_| IdentityError::Unavailable)?;
        // Must precede `OpenSession` on this connection; see the module comment.
        connection
            .call_method(
                Some("org.freedesktop.secrets"),
                "/org/freedesktop/secrets",
                Some("org.freedesktop.Secret.Service"),
                "ReadAlias",
                &("default",),
            )
            .map_err(|_| IdentityError::Unavailable)?;
        let service = SecretService::connect_with_existing(EncryptionType::Dh, connection)
            .map_err(|_| IdentityError::Unavailable)?;
        Ok(Self { service, user })
    }

    fn attributes(&self) -> HashMap<&str, &str> {
        HashMap::from([("service", SERVICE), ("username", self.user.as_str())])
    }

    /// The only matching item in any collection, unlocking it if the service
    /// reports it locked. More than one match is an error, never a choice.
    fn find(&self) -> Result<Option<Item<'_>>, secret_service::Error> {
        let found = self.service.search_items(self.attributes())?;
        if !found.locked.is_empty() {
            self.service
                .unlock_all(&found.locked.iter().collect::<Vec<_>>())?;
        }
        let mut items = found.unlocked;
        items.extend(found.locked);
        if items.len() > 1 {
            return Err(secret_service::Error::Unavailable);
        }
        Ok(items.pop())
    }

    fn write(&self, secret: &[u8]) -> Result<(), secret_service::Error> {
        if let Some(item) = self.find()? {
            return item.set_secret(secret, CONTENT_TYPE);
        }
        let collection = self.service.get_default_collection()?;
        if collection.is_locked()? {
            collection.unlock()?;
        }
        collection.create_item(
            &format!("keyring:{}@{SERVICE}", self.user),
            self.attributes(),
            secret,
            true,
            CONTENT_TYPE,
        )?;
        Ok(())
    }
}

impl SecretStore for Store {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        self.find()
            .and_then(|item| item.map(|item| item.get_secret()).transpose())
            .map(|secret| secret.map(Zeroizing::new))
            .map_err(|_| IdentityError::Unavailable)
    }
    fn save(&self, secret: &[u8]) -> Result<(), IdentityError> {
        self.write(secret).map_err(|_| IdentityError::StorageFailed)
    }
    /// Removes every matching item: a duplicate must not survive a removal.
    fn delete(&self) -> Result<(), IdentityError> {
        (|| {
            let found = self.service.search_items(self.attributes())?;
            if !found.locked.is_empty() {
                self.service
                    .unlock_all(&found.locked.iter().collect::<Vec<_>>())?;
            }
            for item in found.unlocked.iter().chain(&found.locked) {
                item.delete()?;
            }
            Ok::<_, secret_service::Error>(())
        })()
        .map_err(|_| IdentityError::Unavailable)
    }
}

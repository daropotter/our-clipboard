//! What `client run` draws from earlier explicit commands, for this build.
use super::Saved;
#[cfg(feature = "os-keyring")]
use super::saved;
use crate::transport::outbound::AccessToken;
use std::sync::Arc;

/// A saved relay address; never the token.
#[derive(Clone)]
pub(crate) struct Relay {
    pub url: String,
    pub ca: Option<String>,
}

/// The saved settings of the profiles in the configuration directory.
pub(super) struct Profile;
impl Saved for Profile {
    fn consent(&self, profile: &str) -> bool {
        #[cfg(feature = "os-keyring")]
        {
            saved::root().is_ok_and(|root| saved::consent_recorded(&root, profile))
        }
        #[cfg(not(feature = "os-keyring"))]
        {
            let _ = profile;
            false
        }
    }
    fn relay(&self, profile: &str) -> Result<Option<Relay>, &'static str> {
        #[cfg(feature = "os-keyring")]
        {
            saved_relay(profile)
        }
        #[cfg(not(feature = "os-keyring"))]
        {
            let _ = profile;
            Ok(None)
        }
    }
}

#[cfg(feature = "os-keyring")]
pub(crate) fn saved_relay(profile: &str) -> Result<Option<Relay>, &'static str> {
    // An invalid name has nothing saved; the run reports it.
    if crate::identity::validate_profile(profile).is_err() {
        return Ok(None);
    }
    saved::read_relay(&saved::root()?, profile)
}
pub(crate) fn has_saved_relay(profile: &str) -> bool {
    !matches!(Profile.relay(profile), Ok(None))
}
/// The token saved for this device and this address, if any.
pub(crate) fn stored_token(
    profile: &str,
    owner: &[u8; 32],
    url: &str,
) -> Result<Option<Arc<AccessToken>>, &'static str> {
    #[cfg(feature = "os-keyring")]
    {
        saved::token(&saved::store(profile)?, owner, url)
    }
    #[cfg(not(feature = "os-keyring"))]
    {
        let _ = (profile, owner, url);
        Ok(None)
    }
}
pub(crate) fn verify_consent(profile: &str, owner: &[u8; 32]) -> Result<(), &'static str> {
    #[cfg(feature = "os-keyring")]
    {
        match saved::consent(&saved::root()?, profile, owner)? {
            saved::Consent::Granted => Ok(()),
            saved::Consent::Absent | saved::Consent::Invalid => Err(saved::CONSENT_INVALID),
        }
    }
    #[cfg(not(feature = "os-keyring"))]
    {
        let _ = (profile, owner);
        Err("Remembered consent needs the os-keyring feature; pass --replace-clipboard.")
    }
}

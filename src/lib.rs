#[cfg(feature = "clipboard")]
pub mod client;
#[cfg(feature = "clipboard")]
pub mod clipboard;
pub mod events;
pub mod freshness;
#[cfg(all(feature = "clipboard", target_os = "linux"))]
mod gnome;
pub mod identity;
#[cfg(all(feature = "clipboard", target_os = "linux"))]
mod logind;
#[cfg(all(feature = "clipboard", any(target_os = "macos", test)))]
mod macos_session;
pub mod membership;
#[cfg(feature = "clipboard")]
mod native_read;
#[cfg(feature = "clipboard")]
mod origin;
pub mod pairing;
#[cfg(feature = "os-keyring")]
pub mod peer_trust;
mod private;
pub mod receipts;
#[cfg(feature = "clipboard")]
pub mod session;
#[cfg(all(
    feature = "clipboard",
    any(target_os = "linux", target_os = "macos", windows, test)
))]
mod session_watch;
pub mod text;
pub mod transport;
#[cfg(feature = "clipboard")]
pub mod watch;
#[cfg(all(feature = "clipboard", any(windows, test)))]
mod windows_session;

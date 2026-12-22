//! Pairing two computers with a six-digit code.
//!
//! [`session`] is the dialogue, run in a terminal by the `pair` commands; it uses [`pake`] to compare the code and [`limits`] to count the
//! attempts. It ends with the proof that both users share the code. Nothing here approves a
//! device, changes a group or starts synchronization.
#[cfg(feature = "os-keyring")]
pub mod cli;
pub mod limits;
pub mod pake;
pub mod session;

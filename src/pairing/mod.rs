//! Pairing two computers with a six-digit code.
//!
//! [`session`] is the dialogue, run in a terminal by the `pair` commands; it uses [`pake`] to compare
//! the code and [`limits`] to count the attempts. Its first message, [`hello`], names the group
//! change the pairing is for. It ends with the proof that both users share the code, which alone
//! grants nothing. [`commit`] then shows both users the exact member list and stores the change
//! they approve. Nothing here starts synchronization.
#[cfg(feature = "os-keyring")]
pub mod cli;
pub mod commit;
pub mod hello;
pub mod limits;
pub mod pake;
pub mod session;

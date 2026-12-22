//! Pairing two computers with a six-digit code.
//!
//! [`session`] is the dialogue; it uses [`pake`] to compare the code and [`limits`] to count the
//! attempts. It ends with the proof that both users share the code. Nothing here approves a
//! device, changes a group or starts synchronization.
pub mod limits;
pub mod pake;
pub mod session;

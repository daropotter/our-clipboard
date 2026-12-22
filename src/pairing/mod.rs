//! Pairing two computers with a six-digit code.
//!
//! Only the password-authenticated key exchange exists so far. Nothing in the application calls it
//! yet: there is no network exchange, attempt limit or command for pairing.
pub mod pake;

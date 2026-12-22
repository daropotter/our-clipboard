//! Pairing two computers with a six-digit code.
//!
//! Only the password-authenticated key exchange and the durable attempt limits exist so far.
//! Nothing in the application calls them yet: there is no network exchange or command for pairing.
pub mod limits;
pub mod pake;

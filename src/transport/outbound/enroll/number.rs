//! The connection number: how two devices which do not know each other yet meet on the relay.
use super::{EnrollError, Room, Side};

/// Crockford's Base32 alphabet: no I, L, O or U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const SYMBOLS: usize = 8;
const RANDOM_BYTES: usize = SYMBOLS * 5 / 8;
const ROOM_DOMAIN: &[u8] = b"our-clipboard/pairing-room/v1\0";

/// Eight symbols, 40 random bits, shown as `XXXX-XXXX` on one device and typed on the other.
///
/// It is **public and grants no trust**. It only selects a relay room; whoever knows or guesses it
/// can occupy that room or appear as the unverified partner. It has nothing to do with the
/// six-digit code, which must never be used to find a partner: the relay could try every code.
///
/// There is no checksum. A mistyped number leads to an empty room, so the attempt times out.
///
/// The device which generates the number is side B, the one on which it is typed is side A. A
/// number is used up by its connection attempt, and a typed number cannot be offered as an own
/// one. Deliberately without `Debug`, so that it does not end up in a log.
pub struct ConnectionNumber {
    symbols: [u8; SYMBOLS],
    side: Side,
}
impl ConnectionNumber {
    /// A new number for this device to show.
    pub fn generate() -> Result<Self, EnrollError> {
        let mut random = [0; RANDOM_BYTES];
        getrandom::fill(&mut random).map_err(|_| EnrollError::RandomUnavailable)?;
        Ok(Self::from_random(random))
    }
    fn from_random(random: [u8; RANDOM_BYTES]) -> Self {
        let bits = random.iter().fold(0u64, |all, b| all << 8 | u64::from(*b));
        Self {
            symbols: std::array::from_fn(|i| {
                ALPHABET[(bits >> (5 * (SYMBOLS - 1 - i))) as usize & 31]
            }),
            side: Side::B,
        }
    }
    /// The number typed by the user. Letter case does not matter, one hyphen or space may
    /// separate the halves, and O, I and L are read as the digits they resemble.
    pub fn parse(typed: &str) -> Result<Self, EnrollError> {
        let symbols: [u8; SYMBOLS] = match typed.as_bytes() {
            [a, b, c, d, b'-' | b' ', e, f, g, h] => [*a, *b, *c, *d, *e, *f, *g, *h],
            plain => plain.try_into().map_err(|_| EnrollError::InvalidNumber)?,
        };
        let mut canonical = [0; SYMBOLS];
        for (out, symbol) in canonical.iter_mut().zip(symbols) {
            *out = match symbol.to_ascii_uppercase() {
                b'O' => b'0',
                b'I' | b'L' => b'1',
                s if ALPHABET.contains(&s) => s,
                _ => return Err(EnrollError::InvalidNumber),
            };
        }
        Ok(Self {
            symbols: canonical,
            side: Side::A,
        })
    }
    /// The form to show to the user, `XXXX-XXXX`.
    pub fn text(&self) -> String {
        let mut text: String = self.symbols.iter().map(|b| char::from(*b)).collect();
        text.insert(SYMBOLS / 2, '-');
        text
    }
    /// No API offers a chosen number; an attacker can, so the tests must.
    #[cfg(test)]
    pub(super) fn into_shown(self) -> Self {
        Self {
            side: Side::B,
            ..self
        }
    }
    pub(super) fn side(&self) -> Side {
        self.side
    }
    /// `SHA-256(domain || the eight canonical ASCII symbols)`.
    pub(super) fn room(&self) -> Room {
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        digest.update(ROOM_DOMAIN);
        digest.update(&self.symbols);
        Room(
            digest
                .finish()
                .as_ref()
                .try_into()
                .expect("SHA-256 has 32 bytes"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical(typed: &str) -> Option<String> {
        ConnectionNumber::parse(typed).ok().map(|n| n.text())
    }
    #[test]
    fn random_bits_map_to_symbols_and_back() {
        // Computed independently.
        for (random, text) in [
            ([0; 5], "0000-0000"),
            ([0x01, 0x23, 0x45, 0x67, 0x89], "04HM-ASW9"),
            ([0xff; 5], "ZZZZ-ZZZZ"),
        ] {
            let number = ConnectionNumber::from_random(random);
            assert_eq!(number.text(), text);
            assert_eq!(canonical(text).as_deref(), Some(text));
        }
        // Every bit changes the number, so all 40 of them count.
        for bit in 0..40 {
            let mut random = [0; 5];
            random[bit / 8] = 1 << (bit % 8);
            assert_ne!(ConnectionNumber::from_random(random).text(), "0000-0000");
        }
        let (a, b) = (
            ConnectionNumber::generate().unwrap(),
            ConnectionNumber::generate().unwrap(),
        );
        assert_ne!(a.text(), b.text());
    }
    #[test]
    fn typing_variants_reach_the_same_number() {
        for typed in [
            "AB1D-0Z34",
            "ab1d0z34",
            "aBiD oz34",
            "ABLDOZ34",
            "abld-Oz34",
        ] {
            assert_eq!(canonical(typed).as_deref(), Some("AB1D-0Z34"), "{typed}");
        }
    }
    #[test]
    fn anything_else_is_refused() {
        for typed in [
            "",
            "ABCD123",
            "ABCD-123",
            "ABCD12345",
            "ABCD-12345",
            "ABCD--1234",
            "ABC-D1234",
            "-ABCD1234",
            "ABCD1234-",
            "ABCD_1234",
            " ABCD-1234",
            "ABCD-1234\n",
            "ABCD-123U",
            "ABCD-123u",
            "ABCD-123!",
            "ABCD-12-4",
            "ABCD-12é",
            "ABCD12é",
            "123456",
        ] {
            assert_eq!(canonical(typed), None, "{typed:?}");
        }
        assert_eq!(canonical(&"A".repeat(1 << 20)), None);
    }
    #[test]
    fn room_is_stable_and_separate_from_other_rooms() {
        // Computed independently: SHA-256(domain || symbols).
        for (typed, room) in [
            (
                "abcd-1234",
                "3ce67c5a2092356e52af69e60aba05facbbcb149eed007275d7351ba425d5e41",
            ),
            (
                "0000-0000",
                "8d3653436608d7b96714f3f5da0ba2627797e4a4dc2153b062f024b747f3a418",
            ),
        ] {
            let number = ConnectionNumber::parse(typed).unwrap();
            assert!(number.room() == Room::parse(room).unwrap());
        }
        // Even a pair room over the same hashed bytes would differ by its domain.
        assert!(!ROOM_DOMAIN.starts_with(b"our-clipboard/approved-pair-room/"));
        let undomained = ring::digest::digest(&ring::digest::SHA256, b"ABCD1234");
        let number = ConnectionNumber::parse("ABCD1234").unwrap();
        assert_ne!(number.room().0.as_slice(), undomained.as_ref());
    }
    #[test]
    fn origin_of_the_number_fixes_the_role() {
        let shown = ConnectionNumber::generate().unwrap();
        let typed = ConnectionNumber::parse(&shown.text()).unwrap();
        assert!(shown.side() == Side::B && typed.side() == Side::A);
        assert!(shown.room() == typed.room());
    }
}

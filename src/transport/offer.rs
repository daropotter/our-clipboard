//! What two members say to each other before one of them passes on the event of a third one.
//!
//! An [`Offer`] says "I hold this text". It is not signed: the connection says who has sent it, and
//! nothing in it counts for anything but the decision to ask for the text. The event itself is
//! then judged like every other one. An [`Answer`] says whether the text is wanted. That it is not is
//! no receipt: nobody learns from it what became of the text.
use super::{Error, Result, peer_protocol::MAX_FORWARD_BYTES};
use crate::{
    events::{EventKey, SessionId, SignedTextEvent, TEXT_EVENT_WIRE_OVERHEAD},
    identity::DeviceId,
    text::MAX_TEXT_BYTES,
};

/// source, session, sequence, Lamport clock, creation time, TTL, envelope hash and size.
pub(super) const OFFER_BYTES: usize = 32 + 16 + 8 + 8 + 8 + 4 + 32 + 4;
/// envelope hash and answer
pub(super) const ANSWER_BYTES: usize = 32 + 1;

/// Group and membership head are those of the connection, as for everything which passes on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Offer {
    pub source: DeviceId,
    pub session: SessionId,
    pub sequence: u64,
    pub lamport: u64,
    /// By the boot clock of the source, like the event says it.
    pub created_boot_ms: u64,
    pub ttl_ms: u32,
    pub hash: [u8; 32],
    /// Of the whole event on the wire.
    pub size: u32,
}
impl Offer {
    /// An offer which says anything else about an event than this is a lie of whoever has sent it.
    pub fn of(event: &SignedTextEvent) -> Self {
        let context = event.context();
        Self {
            source: event.source(),
            session: context.session,
            sequence: context.sequence,
            lamport: context.lamport,
            created_boot_ms: context.created_boot_ms,
            ttl_ms: context.ttl_ms,
            hash: event.envelope_hash(),
            // Text has at most 10 MB.
            size: (event.text_bytes() + TEXT_EVENT_WIRE_OVERHEAD) as u32,
        }
    }
    /// Whether it is too long for one frame, so that it can only pass in pieces.
    pub fn is_in_pieces(&self) -> bool {
        self.size as usize > MAX_FORWARD_BYTES
    }
    pub fn text_bytes(&self) -> usize {
        self.size as usize - TEXT_EVENT_WIRE_OVERHEAD
    }
    pub fn key(&self, group: [u8; 32]) -> EventKey {
        EventKey {
            group,
            source: self.source,
            session: self.session,
            sequence: self.sequence,
        }
    }
    pub fn to_wire(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(OFFER_BYTES);
        bytes.extend(self.source.0);
        bytes.extend(self.session.0);
        bytes.extend(self.sequence.to_be_bytes());
        bytes.extend(self.lamport.to_be_bytes());
        bytes.extend(self.created_boot_ms.to_be_bytes());
        bytes.extend(self.ttl_ms.to_be_bytes());
        bytes.extend(self.hash);
        bytes.extend(self.size.to_be_bytes());
        bytes
    }
    /// What no event can say is refused.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; OFFER_BYTES] = bytes.try_into().map_err(|_| Error::Frame)?;
        let mut rest = &bytes[..];
        let offer = Self {
            source: DeviceId(take(&mut rest)?),
            session: SessionId(take(&mut rest)?),
            sequence: u64::from_be_bytes(take(&mut rest)?),
            lamport: u64::from_be_bytes(take(&mut rest)?),
            created_boot_ms: u64::from_be_bytes(take(&mut rest)?),
            ttl_ms: u32::from_be_bytes(take(&mut rest)?),
            hash: take(&mut rest)?,
            size: u32::from_be_bytes(take(&mut rest)?),
        };
        let sizes = TEXT_EVENT_WIRE_OVERHEAD + 1..=MAX_TEXT_BYTES + TEXT_EVENT_WIRE_OVERHEAD;
        let ends = offer.created_boot_ms.checked_add(offer.ttl_ms.into());
        let valid = offer.sequence != 0
            && offer.lamport != 0
            && offer.ttl_ms != 0
            && ends.is_some()
            && sizes.contains(&(offer.size as usize));
        valid.then_some(offer).ok_or(Error::Frame)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Wish {
    /// The text is here, was applied, or is not needed any more.
    Have = 1,
    Want = 2,
}
/// To an offer with this envelope hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Answer {
    pub hash: [u8; 32],
    pub wish: Wish,
}
impl Answer {
    pub fn to_wire(self) -> Vec<u8> {
        let mut bytes = self.hash.to_vec();
        bytes.push(self.wish as u8);
        bytes
    }
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; ANSWER_BYTES] = bytes.try_into().map_err(|_| Error::Frame)?;
        let mut rest = &bytes[..];
        let hash = take(&mut rest)?;
        let wish = match take(&mut rest)? {
            [1] => Wish::Have,
            [2] => Wish::Want,
            _ => return Err(Error::Frame),
        };
        Ok(Self { hash, wish })
    }
}
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N]> {
    let (value, left) = rest.split_first_chunk().ok_or(Error::Frame)?;
    *rest = left;
    Ok(*value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{events::EventContext, identity::DeviceIdentity};
    fn event(text: &str) -> SignedTextEvent {
        let context = EventContext {
            group: [1; 32],
            membership: [2; 32],
            session: SessionId([3; 16]),
            sequence: 0x0405,
            lamport: 0x0607,
            created_unix_ms: 0x0809,
            created_boot_ms: 0x0a0b,
            ttl_ms: 30_000,
        };
        SignedTextEvent::sign(context, text, &DeviceIdentity::from_test_seed(1)).unwrap()
    }
    #[test]
    fn an_offer_describes_exactly_one_event_and_has_one_layout() {
        let event = event("text");
        let offer = Offer::of(&event);
        let wire = offer.to_wire();
        assert_eq!(wire.len(), 112);
        assert_eq!(wire[..32], event.source().0);
        assert_eq!(wire[32..48], [3; 16]);
        assert_eq!(wire[48..56], [0, 0, 0, 0, 0, 0, 4, 5]);
        assert_eq!(wire[56..64], [0, 0, 0, 0, 0, 0, 6, 7]);
        assert_eq!(wire[64..72], [0, 0, 0, 0, 0, 0, 10, 11]);
        assert_eq!(wire[72..76], 30_000u32.to_be_bytes());
        assert_eq!(wire[76..108], event.envelope_hash());
        assert_eq!(wire[108..], (event.to_wire().len() as u32).to_be_bytes());
        assert_eq!(Offer::from_wire(&wire), Ok(offer));
        assert_eq!(offer.key([1; 32]), event.key());
        // It carries no text and nothing which would tell it.
        assert!(!wire.windows(4).any(|part| part == b"text"));
        for changed in 0..wire.len() {
            let mut other = wire.clone();
            other[changed] ^= 1;
            assert_ne!(Offer::from_wire(&other), Ok(offer), "byte {changed}");
        }
    }
    #[test]
    fn an_offer_of_what_no_event_can_be_is_refused() {
        let valid = Offer::of(&event("text"));
        let largest = (MAX_TEXT_BYTES + TEXT_EVENT_WIRE_OVERHEAD) as u32;
        let accepted = |offer: Offer| Offer::from_wire(&offer.to_wire()).is_ok();
        for size in [TEXT_EVENT_WIRE_OVERHEAD as u32 + 1, largest] {
            assert!(accepted(Offer { size, ..valid }));
        }
        for wrong in [
            Offer {
                sequence: 0,
                ..valid
            },
            Offer {
                lamport: 0,
                ..valid
            },
            Offer { ttl_ms: 0, ..valid },
            Offer {
                created_boot_ms: u64::MAX,
                ..valid
            },
            Offer { size: 0, ..valid },
            Offer {
                size: TEXT_EVENT_WIRE_OVERHEAD as u32,
                ..valid
            },
            Offer {
                size: largest + 1,
                ..valid
            },
        ] {
            assert!(!accepted(wrong), "{wrong:?}");
        }
        let wire = valid.to_wire();
        for length in 0..wire.len() {
            assert_eq!(Offer::from_wire(&wire[..length]), Err(Error::Frame));
        }
        assert!(Offer::from_wire(&[wire, vec![0]].concat()).is_err());
    }
    #[test]
    fn an_answer_is_one_of_two_words_about_one_event() {
        for (wish, code) in [(Wish::Have, 1), (Wish::Want, 2)] {
            let answer = Answer {
                hash: [7; 32],
                wish,
            };
            let wire = answer.to_wire();
            assert_eq!(wire, [[7; 32].as_slice(), &[code]].concat());
            assert_eq!(Answer::from_wire(&wire), Ok(answer));
            assert!(Answer::from_wire(&wire[..32]).is_err());
            assert!(Answer::from_wire(&[wire, vec![0]].concat()).is_err());
        }
        for code in [0, 3, 255] {
            assert!(Answer::from_wire(&[[7; 32].as_slice(), &[code]].concat()).is_err());
        }
    }
}

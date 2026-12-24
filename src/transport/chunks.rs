//! How a long text passes between two members: in pieces, and only as many at once as the receiver has
//! room for.
//!
//! Who wants the event of an [`Offer`](super::offer::Offer) which does not fit in one frame asks for it
//! with a [`Fetch`]. It says how much of it is here already, maybe from somebody else, and the hash of
//! that part. Whoever answers has the whole event. It goes on after that part only if its own bytes have
//! the same hash, and starts from the beginning otherwise. So whoever sends the end of an event is
//! answerable for all of it.
//!
//! Each [`Chunk`] answers one [`Fetch`], follows the one before it without a gap, and stays within the
//! room which the receiver has given, first with the [`Fetch`] and then with each [`Room`]. A chunk
//! without bytes says that no more will come. None of this is signed: the event is judged like every
//! other one once all of it is here, and nothing before.
use super::{Error, Result};
use ring::digest::{SHA256, digest};

/// What a [`Kind::Abilities`](super::peer_protocol::Kind::Abilities) frame holds. A bit which is not
/// known here is ignored.
pub(super) const ABILITIES_BYTES: usize = 4;
/// Understands everything in this module, as a receiver and as a sender.
pub(super) const CHUNKS: u32 = 1;
const HEADER_BYTES: usize = 4 + 4;
/// So that a chunk with all of these is a frame of 64 KiB.
pub(super) const CHUNK_BYTES: usize = 64 * 1024 - HEADER_BYTES;
pub(super) const MIN_CHUNK_FRAME: usize = HEADER_BYTES;
pub(super) const MAX_CHUNK_FRAME: usize = HEADER_BYTES + CHUNK_BYTES;
pub(super) const FETCH_BYTES: usize = 4 + 32 + 4 + 4 + 32;
pub(super) const ROOM_BYTES: usize = 4 + 4;

pub(super) fn hash_of(part: &[u8]) -> [u8; 32] {
    let hash = digest(&SHA256, part);
    hash.as_ref().try_into().expect("SHA256 has fixed size")
}
/// Asks for the event with this envelope hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Fetch {
    /// Counts up on each connection.
    pub number: u32,
    pub hash: [u8; 32],
    /// So many bytes are here, and this is their hash.
    pub from: u32,
    pub prefix: [u8; 32],
    /// So many bytes may be sent, wherever they start.
    pub room: u32,
}
impl Fetch {
    pub fn to_wire(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(FETCH_BYTES);
        bytes.extend(self.number.to_be_bytes());
        bytes.extend(self.hash);
        bytes.extend(self.from.to_be_bytes());
        bytes.extend(self.prefix);
        bytes.extend(self.room.to_be_bytes());
        bytes
    }
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; FETCH_BYTES] = bytes.try_into().map_err(|_| Error::Frame)?;
        let mut rest = &bytes[..];
        Ok(Self {
            number: number(&mut rest)?,
            hash: take(&mut rest)?,
            from: number(&mut rest)?,
            prefix: take(&mut rest)?,
            room: number(&mut rest)?,
        })
    }
}
/// The event may be sent up to this byte for the [`Fetch`] with this number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Room {
    pub number: u32,
    pub until: u32,
}
impl Room {
    pub fn to_wire(self) -> Vec<u8> {
        [self.number.to_be_bytes(), self.until.to_be_bytes()].concat()
    }
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; ROOM_BYTES] = bytes.try_into().map_err(|_| Error::Frame)?;
        let mut rest = &bytes[..];
        Ok(Self {
            number: number(&mut rest)?,
            until: number(&mut rest)?,
        })
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Chunk<'a> {
    pub number: u32,
    pub offset: u32,
    pub bytes: &'a [u8],
}
impl<'a> Chunk<'a> {
    pub fn to_wire(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_BYTES + self.bytes.len());
        bytes.extend(self.number.to_be_bytes());
        bytes.extend(self.offset.to_be_bytes());
        bytes.extend(self.bytes);
        bytes
    }
    pub fn from_wire(bytes: &'a [u8]) -> Result<Self> {
        if !(MIN_CHUNK_FRAME..=MAX_CHUNK_FRAME).contains(&bytes.len()) {
            return Err(Error::Frame);
        }
        let mut rest = bytes;
        Ok(Self {
            number: number(&mut rest)?,
            offset: number(&mut rest)?,
            bytes: rest,
        })
    }
}
pub(super) fn abilities(bytes: &[u8]) -> Result<u32> {
    let bytes: &[u8; ABILITIES_BYTES] = bytes.try_into().map_err(|_| Error::Frame)?;
    Ok(u32::from_be_bytes(*bytes))
}
fn number(rest: &mut &[u8]) -> Result<u32> {
    take(rest).map(u32::from_be_bytes)
}
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N]> {
    let (value, left) = rest.split_first_chunk().ok_or(Error::Frame)?;
    *rest = left;
    Ok(*value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn each_message_has_one_layout_and_one_length() {
        let fetch = Fetch {
            number: 0x0102,
            hash: [3; 32],
            from: 0x0405,
            prefix: [6; 32],
            room: 0x0708,
        };
        let wire = fetch.to_wire();
        let expected = [
            [0, 0, 1, 2].as_slice(),
            &[3; 32],
            &[0, 0, 4, 5],
            &[6; 32],
            &[0, 0, 7, 8],
        ];
        assert_eq!(wire, expected.concat());
        assert_eq!(Fetch::from_wire(&wire), Ok(fetch));
        let room = Room {
            number: 0x0102,
            until: 0x0304,
        };
        assert_eq!(room.to_wire(), [0, 0, 1, 2, 0, 0, 3, 4]);
        assert_eq!(Room::from_wire(&room.to_wire()), Ok(room));
        assert_eq!(abilities(&CHUNKS.to_be_bytes()), Ok(1));
        assert_eq!(abilities(&[255; 4]), Ok(u32::MAX));
        for length in (0..100).filter(|length| *length != FETCH_BYTES) {
            assert_eq!(Fetch::from_wire(&vec![0; length]), Err(Error::Frame));
        }
        for length in (0..10).filter(|length| *length != ROOM_BYTES) {
            assert_eq!(Room::from_wire(&vec![0; length]), Err(Error::Frame));
        }
        for length in (0..10).filter(|length| *length != ABILITIES_BYTES) {
            assert_eq!(abilities(&vec![0; length]), Err(Error::Frame));
        }
    }
    #[test]
    fn a_chunk_has_any_number_of_bytes_up_to_a_frame_of_64_kib() {
        for length in [0, 1, CHUNK_BYTES] {
            let bytes = vec![7; length];
            let chunk = Chunk {
                number: 0x0102,
                offset: 0x0304,
                bytes: &bytes,
            };
            let wire = chunk.to_wire();
            assert_eq!(wire[..8], [0, 0, 1, 2, 0, 0, 3, 4]);
            assert_eq!(wire.len(), 8 + length);
            assert!(Chunk::from_wire(&wire) == Ok(chunk));
        }
        assert_eq!(MAX_CHUNK_FRAME, 65_536);
        for length in [0, 7, MAX_CHUNK_FRAME + 1] {
            assert!(Chunk::from_wire(&vec![0; length]).is_err());
        }
    }
    #[test]
    fn the_hash_of_a_part_is_that_of_an_envelope_if_the_part_is_all_of_it() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let hex = |hash: [u8; 32]| hash.map(|byte| format!("{byte:02x}")).concat();
        assert_eq!(hex(hash_of(&[])), empty);
    }
}

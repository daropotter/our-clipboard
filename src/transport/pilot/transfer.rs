//! A long text on its way over one connection, in the pieces of [`chunks`](super::super::chunks).
//! Nothing here knows the clock, the membership or whether the text is still wanted: whoever uses it
//! looks at that before each piece.
use super::super::chunks::{CHUNK_BYTES, Chunk, Fetch, Room};
use ring::digest::{Context, SHA256};

/// What the peer has asked for and is being sent.
pub(super) struct Supply {
    pub number: u32,
    pub hash: [u8; 32],
    next: usize,
    until: usize,
    /// Not further than this, whatever room there is.
    last: usize,
    /// The greatest length of a piece.
    piece: usize,
}
impl Supply {
    /// `wire` is the whole event. What the peer has got from somebody else is only gone on with if it is
    /// the same here. Else this device would have to answer for it. At most `left` bytes are sent.
    pub fn start(fetch: &Fetch, wire: &[u8], left: usize) -> Self {
        let mut parts = fetch.parts.clone();
        parts.sort_unstable();
        let mut hash = Context::new(&SHA256);
        let (mut hashed, mut next) = (0, 0);
        for (length, theirs) in parts {
            let length = length as usize;
            let Some(more) = wire.get(hashed..length) else {
                break;
            };
            hash.update(more);
            hashed = length;
            if hash.clone().finish().as_ref() == theirs {
                next = length;
            }
        }
        let mut supply = Self {
            number: fetch.number,
            hash: fetch.hash,
            next,
            until: next.saturating_add(fetch.room as usize),
            last: next.saturating_add(left),
            piece: 0,
        };
        supply.limit(fetch.piece);
        supply
    }
    fn limit(&mut self, piece: u32) {
        self.piece = (piece as usize).clamp(1, CHUNK_BYTES);
    }
    /// More room, if that is for this request. There is never less than before.
    pub fn give(&mut self, room: Room) {
        if room.number == self.number {
            self.until = self.until.max(room.until as usize);
            self.limit(room.piece);
        }
    }
    pub fn has_room(&self) -> bool {
        self.next < self.until.min(self.last)
    }
    /// Nothing more may be sent, and that is not all of it.
    pub fn is_used_up(&self) -> bool {
        self.next == self.last
    }
    /// How much of the event was sent or was there before.
    pub fn next(&self) -> usize {
        self.next
    }
    /// The next piece, and how much of the event has been sent with it.
    pub fn piece(&self, wire: &[u8]) -> (Vec<u8>, usize) {
        let end = self.until.min(self.last).min(self.next + self.piece);
        let end = end.min(wire.len());
        let piece = Chunk {
            number: self.number,
            // An event has at most 10 MB.
            offset: self.next as u32,
            bytes: &wire[self.next..end],
        };
        (piece.to_wire(), end)
    }
    pub fn sent(&mut self, end: usize) {
        self.next = end;
    }
}
/// Tells the peer that no more will come for this request.
pub(super) fn end_of(number: u32) -> Vec<u8> {
    let nothing = Chunk {
        number,
        offset: 0,
        bytes: &[],
    };
    nothing.to_wire()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::chunks::hash_of;
    fn fetch(parts: &[(usize, [u8; 32])], room: usize) -> Fetch {
        let parts = parts.iter().map(|(length, hash)| (*length as u32, *hash));
        Fetch {
            number: 7,
            hash: [1; 32],
            room: room as u32,
            piece: CHUNK_BYTES as u32,
            parts: parts.collect(),
        }
    }
    fn text(length: usize) -> Vec<u8> {
        (0..length).map(|n| (n % 251) as u8).collect()
    }
    /// Offsets and lengths of what is sent until there is no more room.
    fn pieces(supply: &mut Supply, wire: &[u8]) -> Vec<(usize, usize)> {
        let mut sent = Vec::new();
        while supply.next < wire.len() && supply.has_room() {
            let (piece, end) = supply.piece(wire);
            let piece = Chunk::from_wire(&piece).unwrap();
            let offset = piece.offset as usize;
            assert!(piece.number == 7 && piece.bytes == &wire[offset..end]);
            sent.push((offset, piece.bytes.len()));
            supply.sent(end);
        }
        sent
    }
    #[test]
    fn an_event_is_sent_without_gaps_and_only_as_far_as_there_is_room() {
        let wire = text(3 * CHUNK_BYTES + 5);
        let mut supply = Supply::start(&fetch(&[], CHUNK_BYTES + 10), &wire, usize::MAX);
        let first = [(0, CHUNK_BYTES), (CHUNK_BYTES, 10)];
        assert_eq!(pieces(&mut supply, &wire), first);
        let room = |number, until: usize, piece| Room {
            number,
            until: until as u32,
            piece,
        };
        // For another request, or less than before.
        supply.give(room(6, wire.len(), 5));
        supply.give(room(7, 1, 5));
        assert!(!supply.has_room());
        supply.give(room(7, CHUNK_BYTES + 21, 5));
        let at = CHUNK_BYTES + 10;
        assert_eq!(
            pieces(&mut supply, &wire),
            [(at, 5), (at + 5, 5), (at + 10, 1)]
        );
        // No frame can carry more, and none is empty.
        supply.give(room(7, u32::MAX as usize, u32::MAX));
        let at = at + 11;
        let rest = [
            (at, CHUNK_BYTES),
            (at + CHUNK_BYTES, wire.len() - at - CHUNK_BYTES),
        ];
        assert_eq!(pieces(&mut supply, &wire), rest);
        let mut supply = Supply::start(&fetch(&[], 2), &wire, usize::MAX);
        supply.limit(0);
        assert_eq!(pieces(&mut supply, &wire), [(0, 1), (1, 1)]);
        // Or no further than this.
        let mut supply = Supply::start(&fetch(&[], 100), &wire, 7);
        assert!(!supply.is_used_up());
        assert_eq!(pieces(&mut supply, &wire), [(0, 7)]);
        supply.give(room(7, 200, 5));
        assert!(supply.is_used_up() && !supply.has_room());
    }
    #[test]
    fn the_longest_part_which_is_the_same_here_is_gone_on_with() {
        let wire = text(1000);
        let first = |parts: &[(usize, [u8; 32])]| {
            let mut supply = Supply::start(&fetch(parts, 100), &wire, usize::MAX);
            pieces(&mut supply, &wire)
        };
        let good = |length| (length, hash_of(&wire[..length]));
        let bad = |length| (length, [9; 32]);
        assert_eq!(first(&[]), [(0, 100)]);
        assert_eq!(first(&[good(400)]), [(400, 100)]);
        // The room is a number of bytes, so it is not more than what was meant.
        assert_eq!(first(&[bad(400)]), [(0, 100)]);
        assert_eq!(first(&[(400, hash_of(&wire[..399]))]), [(0, 100)]);
        assert_eq!(first(&[good(200), bad(900), good(300)]), [(300, 100)]);
        assert_eq!(first(&[bad(100), good(300), bad(300)]), [(300, 100)]);
        // Longer than the event.
        let long = [(1001, hash_of(&wire)), (u32::MAX as usize, [0; 32])];
        assert_eq!(first(&long), [(0, 100)]);
        assert_eq!(first(&[long[0], good(20)]), [(20, 100)]);
        // Nothing is left to send.
        assert_eq!(first(&[good(1000)]), []);
    }
}

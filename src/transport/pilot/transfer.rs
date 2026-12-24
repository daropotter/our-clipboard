//! A long text on its way over one connection, in the pieces of [`chunks`](super::super::chunks).
//! Nothing here knows the clock, the membership or whether the text is still wanted: whoever uses it
//! looks at that before each piece.
use super::super::chunks::{CHUNK_BYTES, Chunk, Fetch, Room, hash_of};

/// What the peer has asked for and is being sent.
pub(super) struct Supply {
    pub number: u32,
    pub hash: [u8; 32],
    next: usize,
    until: usize,
}
impl Supply {
    /// `wire` is the whole event. What the peer has got from somebody else is only gone on with if it is
    /// the same here. Else this device would have to answer for it.
    pub fn start(fetch: &Fetch, wire: &[u8]) -> Self {
        let here = wire.get(..fetch.from as usize);
        let same = here.is_some_and(|here| here.is_empty() || hash_of(here) == fetch.prefix);
        let next = if same { fetch.from as usize } else { 0 };
        Self {
            number: fetch.number,
            hash: fetch.hash,
            next,
            until: next.saturating_add(fetch.room as usize),
        }
    }
    /// More room, if that is for this request. There is never less than before.
    pub fn give(&mut self, room: Room) {
        if room.number == self.number {
            self.until = self.until.max(room.until as usize);
        }
    }
    pub fn has_room(&self) -> bool {
        self.next < self.until
    }
    /// The next piece, and how much of the event has been sent with it.
    pub fn piece(&self, wire: &[u8]) -> (Vec<u8>, usize) {
        let end = self.until.min(self.next + CHUNK_BYTES).min(wire.len());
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
    fn fetch(from: usize, prefix: [u8; 32], room: usize) -> Fetch {
        Fetch {
            number: 7,
            hash: [1; 32],
            from: from as u32,
            prefix,
            room: room as u32,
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
        let mut supply = Supply::start(&fetch(0, [0; 32], CHUNK_BYTES + 10), &wire);
        let first = [(0, CHUNK_BYTES), (CHUNK_BYTES, 10)];
        assert_eq!(pieces(&mut supply, &wire), first);
        let room = |number, until: usize| Room {
            number,
            until: until as u32,
        };
        // For another request, or less than before.
        supply.give(room(6, wire.len()));
        supply.give(room(7, 1));
        assert!(!supply.has_room());
        supply.give(room(7, CHUNK_BYTES + 11));
        assert_eq!(pieces(&mut supply, &wire), [(CHUNK_BYTES + 10, 1)]);
        supply.give(room(7, u32::MAX as usize));
        let at = CHUNK_BYTES + 11;
        let rest = [
            (at, CHUNK_BYTES),
            (at + CHUNK_BYTES, wire.len() - at - CHUNK_BYTES),
        ];
        assert_eq!(pieces(&mut supply, &wire), rest);
    }
    #[test]
    fn a_part_from_somebody_else_is_gone_on_with_only_if_it_is_the_same_here() {
        let wire = text(1000);
        let first = |fetch| {
            let mut supply = Supply::start(&fetch, &wire);
            pieces(&mut supply, &wire)
        };
        assert_eq!(first(fetch(400, hash_of(&wire[..400]), 100)), [(400, 100)]);
        let mut other = wire[..400].to_vec();
        other[399] ^= 1;
        // The room is a number of bytes, so it is not more than what was meant.
        assert_eq!(first(fetch(400, hash_of(&other), 100)), [(0, 100)]);
        assert_eq!(first(fetch(400, hash_of(&wire[..399]), 100)), [(0, 100)]);
        assert_eq!(first(fetch(1001, hash_of(&wire), 100)), [(0, 100)]);
        assert_eq!(first(fetch(u32::MAX as usize, [0; 32], 100)), [(0, 100)]);
        // Nothing is left to send.
        let mut supply = Supply::start(&fetch(1000, hash_of(&wire), 100), &wire);
        assert_eq!(pieces(&mut supply, &wire), []);
    }
}

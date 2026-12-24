use super::super::super::chunks::{CHUNK_BYTES, hash_of};
use super::super::flow::{FIRST_PIECE, FIRST_WINDOW};
use super::*;
use crate::{events::SessionId, identity::DeviceId};

fn offer(size: usize) -> Offer {
    Offer {
        source: DeviceId([1; 32]),
        session: SessionId([2; 16]),
        sequence: 3,
        lamport: 4,
        created_boot_ms: 5,
        ttl_ms: 30_000,
        hash: [6; 32],
        size: size as u32,
    }
}
const SIZE: usize = 10 * CHUNK_BYTES + 7;
const ONE: LinkId = 2;
const OTHER: LinkId = 5;
fn text() -> Vec<u8> {
    (0..SIZE).map(|n| (n % 251) as u8).collect()
}
fn piece(offset: usize, bytes: &[u8]) -> Chunk<'_> {
    Chunk {
        number: 1,
        offset: offset as u32,
        bytes,
    }
}
impl Download {
    fn ask(&mut self, link: LinkId, now: u64) -> Fetch {
        let fetch = self.request(link, 1, &Flow::default());
        self.asked(link, fetch.clone(), now);
        fetch
    }
    /// Told of these lengths, longest first unless it has a part of its own.
    fn told(&mut self, link: LinkId) -> Vec<usize> {
        let parts = self.ask(link, 0).parts;
        parts.iter().map(|(length, _)| *length as usize).collect()
    }
    /// The supplier sends this part of the text.
    fn comes(&mut self, from: usize, to: usize, now: u64) -> Result<Progress> {
        self.take(
            &piece(from, &text()[from..to]),
            0,
            &mut Flow::default(),
            now,
        )
    }
    fn length(&self, link: LinkId) -> usize {
        self.text(link).len()
    }
}
fn started() -> Download {
    let mut download = Download::new(offer(SIZE));
    download.ask(ONE, 0);
    download
}

#[test]
fn pieces_make_up_the_text_and_never_leave_the_memory_which_was_reserved() {
    let mut download = Download::new(offer(SIZE));
    let fetch = download.ask(ONE, 0);
    assert_eq!((fetch.parts.len(), fetch.hash), (0, [6; 32]));
    assert_eq!(
        (fetch.room as usize, fetch.piece as usize),
        (FIRST_WINDOW, FIRST_PIECE)
    );
    // Not before it is known where the supplier starts.
    assert_eq!(download.more_room(&Flow::default()), None);
    assert!(!download.waits_for_room());
    assert_eq!(download.comes(0, 9, 5), Ok(Progress::More));
    let memory = download.text(ONE).as_ptr();
    let (mut at, mut until) = (9, FIRST_WINDOW);
    while at < SIZE {
        assert!(until > at && until - at <= 4 * FIRST_WINDOW, "{at}");
        let to = until.min(at + CHUNK_BYTES);
        let expected = match to == SIZE {
            true => Progress::All,
            false => Progress::More,
        };
        assert_eq!(download.comes(at, to, 10), Ok(expected));
        at = to;
        assert_eq!(download.waits_for_room(), at == until);
        if let Some(room) = download.more_room(&Flow::default()) {
            assert_eq!(room.number, 1);
            download.gave(room, 10);
            until = room.until as usize;
        }
    }
    assert!(download.text(ONE) == text());
    assert_eq!(download.text(ONE).as_ptr(), memory);
    assert_eq!(download.more_room(&Flow::default()), None);
}
#[test]
fn a_piece_which_does_not_follow_the_last_one_or_has_no_room_is_refused() {
    let cases: [(&str, usize, usize); 6] = [
        ("a gap", 101, 200),
        ("repeated", 0, 100),
        ("overlapping", 50, 200),
        ("the end first", SIZE - 7, SIZE),
        ("more than there is room for", 100, FIRST_WINDOW + 1),
        ("again from the start", 0, 1),
    ];
    for (what, from, to) in cases {
        let mut download = started();
        assert_eq!(download.comes(0, 100, 1), Ok(Progress::More));
        assert_eq!(download.comes(from, to, 2), Err(Error::Frame), "{what}");
        assert!(download.text(ONE) == &text()[..100], "{what}");
    }
    // The first one is no exception.
    assert_eq!(started().comes(1, 9, 1), Err(Error::Frame));
    assert_eq!(started().comes(0, FIRST_WINDOW + 1, 1), Err(Error::Frame));
    let mut download = started();
    assert_eq!(download.comes(0, 0, 1), Ok(Progress::Ended));
    assert_eq!(download.supplier(), None);
}
#[test]
fn whoever_goes_on_gets_a_part_of_its_own_and_spoils_nothing() {
    let text = text();
    let mut download = started();
    download.comes(0, 1_000, 1).unwrap();
    assert_eq!(download.told(OTHER), [1_000]);
    // It has the same there.
    assert_eq!(download.comes(1_000, 1_500, 2), Ok(Progress::More));
    assert!(download.text(ONE) == &text[..1_000] && download.text(OTHER) == &text[..1_500]);
    // The first one is told of its own part and of the longer one.
    assert_eq!(download.told(ONE), [1_000, 1_500]);
    assert_eq!(download.comes(1_500, 1_600, 3), Ok(Progress::More));
    assert_eq!(
        [ONE, OTHER].map(|link| download.length(link)),
        [1_600, 1_500]
    );
    let hashes = |fetch: Fetch| fetch.parts;
    let expected = [1_600, 1_500].map(|n| (n as u32, hash_of(&text[..n])));
    assert_eq!(hashes(download.ask(ONE, 0)), expected);

    // Somebody has something else there, and sends more of it than anybody else.
    const LIAR: LinkId = 7;
    let other = vec![9; CHUNK_BYTES];
    assert_eq!(download.told(LIAR), [1_600, 1_500]);
    assert_eq!(
        download.take(&piece(0, &other), 0, &mut Flow::default(), 4),
        Ok(Progress::More)
    );
    let lengths = [ONE, OTHER, LIAR].map(|link| download.length(link));
    assert_eq!(lengths, [1_600, 1_500, CHUNK_BYTES]);
    // Whoever is honest goes on with what is right.
    assert_eq!(download.told(OTHER), [1_500, CHUNK_BYTES, 1_600]);
    assert_eq!(download.comes(1_600, 1_700, 5), Ok(Progress::More));
    assert!(download.text(OTHER) == &text[..1_700]);
    assert_eq!((download.parts(), download.here()), (3, CHUNK_BYTES));
    // One which sends something else now loses only its own part.
    download.forget_part(ONE, false);
    assert_eq!((download.parts(), download.length(OTHER)), (2, 1_700));
}
#[test]
fn a_member_stands_by_its_own_part() {
    let mut download = started();
    download.comes(0, 1_000, 1).unwrap();
    download.ask(OTHER, 2);
    download.comes(1_000, 1_500, 3).unwrap();
    for (from, right) in [(0, false), (999, false), (1_200, false), (1_000, true)] {
        download.ask(ONE, 4);
        let result = download.comes(from, from + 10, 5);
        assert_eq!(result.is_ok(), right, "{from}");
    }
    // Where it starts was only told to it if there is a part with that length.
    let mut download = started();
    download.comes(0, 1_000, 1).unwrap();
    download.ask(OTHER, 2);
    assert_eq!(download.comes(500, 600, 3), Err(Error::Frame));
    // The part is gone meanwhile, for which nobody can be blamed.
    download.ask(OTHER, 2);
    download.forget_part(ONE, false);
    assert_eq!(download.comes(1_000, 1_100, 3), Ok(Progress::Lost));
    assert!(download.is_empty());
    // As it is if there is another one of the same length.
    let mut download = started();
    download.comes(0, 1_000, 1).unwrap();
    download.ask(OTHER, 2);
    download.forget_part(ONE, false);
    download.ask(9, 2);
    download
        .take(&piece(0, &[9; 1_000]), 0, &mut Flow::default(), 3)
        .unwrap();
    download.supplier = Some(Supplier {
        link: OTHER,
        parts: vec![(1_000, hash_of(&text()[..1_000]))],
        silent: true,
        ..download.supplier.take().unwrap()
    });
    assert_eq!(download.comes(1_000, 1_100, 3), Ok(Progress::Lost));
}
/// The hash would keep a copy of what is no whole block.
#[test]
fn the_running_hash_is_that_of_the_part_and_holds_whole_blocks_only() {
    let text = text();
    let mut part = Part::new(ONE, SIZE);
    for length in [0, 1, 63, 64, 65, 1, 126, 128, 1_000] {
        let here = part.len();
        part.push(&text[here..here + length]);
        assert_eq!(part.hashed, part.len() / 64 * 64);
        assert_eq!(part.hash(), hash_of(&text[..part.len()]));
        assert_eq!(part.hash(), hash_of(&text[..part.len()]), "looked at twice");
    }
}
/// What it is judged by is how fast it was from its first piece on, and not while more and more is
/// tried.
#[test]
fn a_supplier_is_too_slow_if_it_would_be_late_at_its_speed() {
    let size = 10_000_000;
    let mut download = Download::new(offer(size));
    assert!(download.can_come(1_000) && !download.can_come(999));
    download.ask(ONE, 1_000);
    let zeros = vec![0; CHUNK_BYTES];
    let flow = &mut Flow::default();
    // It begins late, which does not count.
    let first = piece(0, &zeros[..1]);
    download.take(&first, 9_000, flow, 3_900).unwrap();
    let room = Room {
        number: 1,
        until: size as u32,
        piece: 1,
    };
    download.gave(room, 4_000);
    // 100 kB in each second, for three seconds.
    for (sent, at) in (0..5).zip([4_500, 5_000, 5_500, 6_000, 6_900]) {
        let next = piece(1 + sent * 60_000, &zeros[..60_000]);
        download.take(&next, 9_000, flow, at).unwrap();
    }
    assert!(!download.is_too_slow(27_000, flow, 6_899), "too early");
    assert!(
        !download.is_too_slow(27_000, flow, 6_900),
        "it may become faster"
    );
    // A queue has shown that this is all.
    flow.round(flow.window(), false, 1_000, 20);
    assert!(download.is_too_slow(27_000, flow, 6_900));
    assert!(download.is_too_slow(96_000, flow, 6_900));
    assert!(!download.is_too_slow(98_000, flow, 6_900));
    // That it has stopped counts as well.
    assert!(download.is_too_slow(98_000, flow, 7_500));
    // Room which is not used up for so long shows the same as a queue.
    let flow = &Flow::default();
    assert!(!download.is_too_slow(27_000, flow, 6_999));
    assert!(download.is_too_slow(27_000, flow, 7_000));
    let mut other = Download::new(offer(size));
    other.ask(ONE, 1_000);
    assert!(!other.is_too_slow(1, flow, 30_000), "nothing has come");
}

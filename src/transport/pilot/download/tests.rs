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
const LINK: LinkId = 2;
fn text() -> Vec<u8> {
    (0..SIZE).map(|n| (n % 251) as u8).collect()
}
/// Asks at this time, and has this turn.
fn ask(download: &mut Download, number: u32, turn_ends: u64, now: u64) -> Fetch {
    let fetch = Download::request(&download.offer, download.bytes(), number);
    download.asked(LINK, &fetch, turn_ends, now);
    fetch
}
fn started() -> Download {
    let mut download = Download::new(offer(SIZE));
    ask(&mut download, 1, u64::MAX, 0);
    download
}
fn piece(offset: usize, bytes: &[u8]) -> Chunk<'_> {
    Chunk {
        number: 1,
        offset: offset as u32,
        bytes,
    }
}
impl Download {
    /// The next `count` bytes of the text come.
    fn comes(&mut self, count: usize, round_trip_ms: u64, now: u64) -> Result<Progress> {
        let (text, here) = (text(), self.bytes.len());
        let next = piece(here, &text[here..here + count]);
        self.take(&next, round_trip_ms, now)
    }
    fn window(&self) -> usize {
        self.supplier.as_ref().unwrap().window
    }
    /// The most which can be on its way comes all at once, this long after there was room for it.
    fn round(&mut self, delay: u64, round_trip_ms: u64, now: &mut u64) {
        *now += delay;
        while !self.waits_for_room() {
            let left = self.supplier.as_ref().unwrap().until - self.bytes.len();
            self.comes(left.min(CHUNK_BYTES), round_trip_ms, *now)
                .unwrap();
        }
        if let Some(room) = self.more_room() {
            self.gave(room, *now);
        }
    }
}

#[test]
fn pieces_make_up_the_text_and_never_leave_the_memory_which_was_reserved() {
    let mut download = Download::new(offer(SIZE));
    let memory = download.bytes.as_ptr();
    let fetch = ask(&mut download, 1, u64::MAX, 0);
    assert_eq!((fetch.from, fetch.prefix), (0, hash_of(&[])));
    assert_eq!(fetch.room as usize, FIRST_WINDOW);
    // Not before it is known where the supplier starts.
    assert_eq!(download.more_room(), None);
    loop {
        let missing = SIZE - download.bytes.len();
        let expected = match missing <= CHUNK_BYTES {
            true => Progress::All,
            false => Progress::More,
        };
        let came = download.comes(missing.min(CHUNK_BYTES), 0, 10);
        assert_eq!(came, Ok(expected));
        if missing <= CHUNK_BYTES {
            break;
        }
        if let Some(room) = download.more_room() {
            assert_eq!(room.number, 1);
            download.gave(room, 10);
        }
    }
    assert!(download.bytes() == text());
    assert_eq!(download.bytes.as_ptr(), memory);
    assert_eq!(download.more_room(), None);
}
#[test]
fn a_piece_which_does_not_follow_the_last_one_or_has_no_room_is_refused() {
    let text = text();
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
        assert_eq!(download.comes(100, 0, 1), Ok(Progress::More));
        let refused = download.take(&piece(from, &text[from..to]), 0, 2);
        assert_eq!(refused, Err(Error::Frame), "{what}");
        assert!(download.bytes() == &text[..100], "{what}");
    }
    // The first one is no exception if nothing was there before.
    let refused = started().take(&piece(1, &text[1..9]), 0, 1);
    assert_eq!(refused, Err(Error::Frame));
    let mut download = started();
    assert_eq!(download.take(&piece(0, &[]), 0, 1), Ok(Progress::Ended));
    assert_eq!(download.supplier(), None);
}
#[test]
fn another_supplier_goes_on_or_starts_again_and_has_the_same_room() {
    let text = text();
    let mut download = started();
    download.comes(1000, 0, 1).unwrap();
    let fetch = ask(&mut download, 2, u64::MAX, 5);
    assert!(!download.comes_from(LINK, 1) && download.comes_from(LINK, 2));
    assert_eq!((fetch.from, fetch.prefix), (1000, hash_of(&text[..1000])));
    let gap = download.take(&piece(1001, &text[1001..1002]), 0, 6);
    assert_eq!(gap, Err(Error::Frame));

    ask(&mut download, 2, u64::MAX, 5);
    download.comes(1000, 0, 6).unwrap();
    assert!(download.bytes() == &text[..2000]);
    // This one has something else there.
    ask(&mut download, 3, u64::MAX, 7);
    let other = vec![9; CHUNK_BYTES];
    let took = |download: &mut Download, offset| download.take(&piece(offset, &other), 0, 8);
    assert_eq!(took(&mut download, 0), Ok(Progress::More));
    assert!(download.bytes() == other);
    assert_eq!(took(&mut download, CHUNK_BYTES), Ok(Progress::More));
    // The room was meant from where it starts. It may not start again twice.
    let more = download.take(&piece(FIRST_WINDOW, &[9]), 0, 8);
    assert_eq!(more, Err(Error::Frame));
    assert_eq!(took(&mut download, 0), Err(Error::Frame));
}
/// 64 KiB take 52 ms with 10 Mbit/s, 131 ms with 4 Mbit/s and one second with 512 kbit/s.
#[test]
fn as_much_is_on_its_way_as_arrives_soon_enough_for_a_clock_reply_behind_it() {
    for (kbit_per_s, round_trip_ms, expected_ms) in [
        (100_000, 20, 0..=200),
        (10_000, 20, 100..=400),
        (10_000, 300, 100..=400),
        (4_000, 100, 100..=400),
        (512, 100, 200..=400),
        (256, 100, 200..=520),
    ] {
        let mut download = Download::new(offer(crate::text::MAX_TEXT_BYTES));
        let mut now = 1_000;
        ask(&mut download, 1, u64::MAX, now);
        let zeros = vec![0; CHUNK_BYTES];
        let mut slowest = 0;
        for round in 0..12 {
            let given = download.supplier.as_ref().unwrap().until - download.bytes.len();
            let takes = given as u64 * 8 / kbit_per_s;
            now += round_trip_ms + takes;
            while !download.waits_for_room() {
                let left = download.supplier.as_ref().unwrap().until - download.bytes.len();
                let next = piece(download.bytes.len(), &zeros[..left.min(CHUNK_BYTES)]);
                download.take(&next, round_trip_ms, now).unwrap();
            }
            let room = download.more_room().unwrap();
            download.gave(room, now);
            if round > 6 {
                slowest = slowest.max(takes);
            }
        }
        let what = format!("{kbit_per_s} kbit/s: {slowest} ms");
        assert!(expected_ms.contains(&slowest), "{what}");
    }
}
#[test]
fn the_window_follows_the_delay_within_its_bounds_and_once_for_each_round() {
    let mut now = 1_000;
    let mut download = Download::new(offer(crate::text::MAX_TEXT_BYTES));
    ask(&mut download, 1, u64::MAX, now);
    let zeros = vec![0; CHUNK_BYTES];
    let come = |download: &mut Download, count: usize, now| {
        let next = piece(download.bytes.len(), &zeros[..count]);
        download.take(&next, 50, now).unwrap();
    };
    // Two pieces on their way: the first one says nothing yet, since the room was for both.
    come(&mut download, CHUNK_BYTES, now + 700);
    assert_eq!(download.window(), FIRST_WINDOW);
    let room = download.more_room().unwrap();
    download.gave(room, now + 700);
    come(&mut download, CHUNK_BYTES, now + 750);
    assert_eq!(download.window(), FIRST_WINDOW / 2);
    // That one was given room before the change.
    come(&mut download, CHUNK_BYTES, now + 1_500);
    assert_eq!(download.window(), FIRST_WINDOW / 2);
    now += 1_500;
    let mut download = started();
    for _ in 0..3 {
        download.round(50 + LONG_DELAY_MS + 1, 50, &mut now);
    }
    assert_eq!(download.window(), LEAST_WINDOW);
    download.round(50 + LONG_DELAY_MS + 1, 50, &mut now);
    assert_eq!(download.window(), LEAST_WINDOW);
    download.round(50 + SHORT_DELAY_MS, 50, &mut now);
    assert_eq!(download.window(), LEAST_WINDOW);
    download.round(50 + SHORT_DELAY_MS - 1, 50, &mut now);
    assert_eq!(download.window(), LEAST_WINDOW * 3 / 2);
    let mut download = Download::new(offer(crate::text::MAX_TEXT_BYTES));
    ask(&mut download, 1, u64::MAX, now);
    download.supplier.as_mut().unwrap().window = MOST_WINDOW - 1;
    come(&mut download, CHUNK_BYTES, now);
    come(&mut download, CHUNK_BYTES, now);
    assert_eq!(download.window(), MOST_WINDOW);
}
#[test]
fn a_supplier_is_only_too_slow_if_that_is_plain() {
    let size = 10_000_000;
    assert!(Download::can_come(&offer(size), 0, 1_000));
    assert!(!Download::can_come(&offer(size), 0, 999));
    assert!(Download::can_come(&offer(size), size - 1, 1));
    assert!(!Download::can_come(&offer(size), 0, 0));
    let mut download = Download::new(offer(size));
    ask(&mut download, 1, 20_000, 1_000);
    assert!(!download.turn_is_over(19_999) && download.turn_is_over(20_000));
    let zeros = vec![0; CHUNK_BYTES];
    // Nothing has come, so there is nothing to go by.
    assert!(!download.is_too_slow(27_000, 9_000));
    download.take(&piece(0, &zeros), 0, 1_999).unwrap();
    assert!(!download.is_too_slow(27_000, 9_000));
    // 64 KiB a second are 7 MB in the time which is left, if it were four times as fast.
    let next = piece(CHUNK_BYTES, &zeros);
    download.take(&next, 0, 3_000).unwrap();
    assert!(!download.is_too_slow(27_000, 3_999));
    assert!(download.is_too_slow(27_000, 4_000));
    // It was faster before, or has become so.
    download.supplier.as_mut().unwrap().speed = Some(100_000);
    assert!(!download.is_too_slow(27_000, 4_000));
    let room = download.more_room().unwrap();
    download.gave(room, 9_000);
    let next = piece(2 * CHUNK_BYTES, &zeros[..1]);
    download.take(&next, 0, 9_000).unwrap();
    assert!(!download.is_too_slow(27_000, 9_000));
    // Whoever is asked next is judged by what it does itself.
    ask(&mut download, 2, 20_000, 9_000);
    // It may stop for a moment.
    let mut stopped = Download::new(offer(size));
    ask(&mut stopped, 1, 20_000, 1_000);
    stopped.take(&piece(0, &zeros), 0, 9_000).unwrap();
    assert!(!stopped.is_too_slow(19_000, 9_000));
    let next = piece(CHUNK_BYTES, &zeros[..1]);
    stopped.take(&next, 0, 10_000).unwrap();
    assert!(stopped.is_too_slow(18_000, 10_000));
    let next = piece(2 * CHUNK_BYTES + 1, &zeros[..1]);
    download.take(&next, 0, 10_000).unwrap();
    assert!(!download.is_too_slow(27_000, 11_999));
    assert!(download.is_too_slow(27_000, 12_000));
}

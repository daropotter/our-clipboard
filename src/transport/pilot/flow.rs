//! How much of a long text may be on its way at once, and in how long pieces.
//!
//! Everything else which the sender has to say waits behind what is on its way. That is only a wait if
//! there is more than the connection holds by itself, which is its rate times the round trip. So the
//! window grows until pieces begin to queue, and follows how long they do. A clock reply behind them still
//! has to arrive within [`wire::CLOCK_MAX_RTT_MS`]. With a round trip of more than half a second one can
//! be too late now and then all the same. It is repeated in a moment in which no text is sent.
//!
//! Not every delay is a queue of these pieces. Something else can use the connection, or its way has
//! become longer since the last clock probe. If all of that were taken for a queue, the window would
//! shrink for ever and nothing would arrive. So the text has a base delay of its own. The first piece after
//! a request shows it, since nothing of the text is on its way before that. It is never more than the
//! shortest round since then. If the way becomes longer later, two smaller windows one after the other do
//! not make the delay shorter, and what is left then belongs to the way. The second one is needed since
//! the connection can also have become slower, and the round before can still be from the time before that.
//!
//! The first window is a guess. With less than 1.2 Mbit/s it takes more than a second, once for each
//! connection, and a clock probe meanwhile has to be repeated. It must not take longer than a
//! [turn](super::turns), so it is smaller for who has to take turns. If a turn ends before a window has
//! come all the same, what came of it counts.
use super::super::chunks::CHUNK_BYTES;
use super::*;

pub(super) const FIRST_WINDOW: usize = 2 * CHUNK_BYTES;
pub(super) const FIRST_PIECE: usize = 16 * 1024;
const LEAST_WINDOW: usize = 4 * 1024;
/// Enough for 32 Mbit/s with the longest round trip which is accepted. What was sent for nothing if the
/// text is not needed any more is as much at most.
const MOST_WINDOW: usize = 64 * CHUNK_BYTES;
/// How long pieces may queue, unless the round trip itself leaves less time.
const QUEUE_MS: u64 = 200;
const LEAST_QUEUE_MS: u64 = 80;
/// A piece takes about so long on the connection. If it were longer, that would look like a queue.
const PIECE_MS: u64 = 25;
const LEAST_PIECE: usize = 1024;

#[derive(Clone, Copy, Debug)]
pub(super) struct Flow {
    window: usize,
    piece: usize,
    /// No queue was seen yet.
    growing: bool,
    /// How much longer the round trip is than that of the clock probe, whatever is on its way.
    longer_ms: u64,
    /// How long the first piece took after a request, and its length. Nothing was on its way then.
    first: Option<(u64, usize)>,
    cut: Option<Cut>,
}
/// The window was made smaller after a round.
#[derive(Clone, Copy, Debug)]
struct Cut {
    /// What had come in that round, and in how long.
    came: usize,
    took_ms: u64,
    /// The window before that, or before the first one of two cuts.
    window: usize,
    second: bool,
}
impl Default for Flow {
    fn default() -> Self {
        Self {
            window: FIRST_WINDOW,
            piece: FIRST_PIECE,
            growing: true,
            longer_ms: 0,
            first: None,
            cut: None,
        }
    }
}
impl Flow {
    pub fn window(&self) -> usize {
        self.window
    }
    pub fn piece(&self) -> usize {
        self.piece
    }
    /// One which is known to hold the first window, so that nothing smaller is tried.
    #[cfg(test)]
    pub fn known() -> Self {
        Self {
            growing: false,
            ..Self::default()
        }
    }
    /// It is for a turn, which is over soon. That matters as long as nothing is known.
    pub fn begins_a_turn(&mut self) {
        if self.window == FIRST_WINDOW && self.growing {
            (self.window, self.piece) = (FIRST_WINDOW / 4, FIRST_PIECE / 4);
        }
    }
    /// Nobody knows yet how fast the connection can be.
    pub fn is_growing(&self) -> bool {
        self.growing
    }
    /// The first piece after a request has come after this time.
    pub fn begins(&mut self, took_ms: u64, bytes: usize) {
        (self.first, self.cut) = (Some((took_ms, bytes)), None);
    }
    /// So many bytes have come within `took_ms`, since there was room for the last of them. It was `cut_off`
    /// if the text or the turn has ended before the window was full. That can only show that it is too large.
    /// `round_trip_ms` is that of a clock probe on this connection. To be told once for each round, or
    /// a change would be answered before it shows.
    pub fn round(&mut self, came: usize, cut_off: bool, took_ms: u64, round_trip_ms: u64) {
        let took_ms = took_ms.max(1);
        let beyond = took_ms.saturating_sub(round_trip_ms);
        if let Some((first_ms, bytes)) = self.first.take() {
            // The rest of that window came right behind it, so that shows how long the piece itself took.
            let rest_ms = took_ms.saturating_sub(first_ms);
            let rest = came.saturating_sub(bytes).max(1);
            let way_ms = first_ms.saturating_sub(rest_ms * bytes as u64 / rest as u64);
            self.longer_ms = way_ms.saturating_sub(round_trip_ms);
        }
        self.longer_ms = self.longer_ms.min(beyond);
        let allowed_after = |round_trip_ms| {
            let left = wire::CLOCK_MAX_RTT_MS.saturating_sub(round_trip_ms) / 2;
            left.clamp(LEAST_QUEUE_MS, QUEUE_MS)
        };
        if !cut_off && self.cut.as_ref().is_some_and(|cut| came >= cut.came) {
            // There was room for that before the window became smaller.
            return;
        }
        if let Some(cut) = self.cut.take_if(|_| !cut_off) {
            // If all of it were a queue it would be shorter by as much as less has come.
            let queue_ms = cut.took_ms * came as u64 / cut.came as u64;
            if took_ms > (cut.took_ms + queue_ms) / 2 {
                if cut.second {
                    self.longer_ms = beyond;
                    (self.window, self.growing) = (cut.window, true);
                } else {
                    self.window /= 2;
                    self.cut = Some(Cut {
                        came,
                        took_ms,
                        window: cut.window,
                        second: true,
                    });
                }
                return;
            }
        }
        let round_trip_ms = round_trip_ms + self.longer_ms;
        let queued = beyond - self.longer_ms;
        let allowed = allowed_after(round_trip_ms);
        // Of this connection for this text, as it is now.
        let bytes_in = |ms: u64| (came as u64 * ms / took_ms) as usize;
        let piece = bytes_in(PIECE_MS);
        let by_rate = bytes_in(round_trip_ms + allowed);
        let too_long = queued > allowed * 3 / 2;
        if cut_off && !too_long {
            return;
        }
        let window = if queued < allowed / 2 {
            // Fast at first, and then not far beyond what the connection holds.
            let least = self.window / 4 * if self.growing { 8 } else { 5 };
            by_rate.clamp(least, 4 * self.window)
        } else if too_long {
            let window = by_rate.clamp(LEAST_WINDOW, self.window.max(LEAST_WINDOW));
            self.cut = (window < self.window && !cut_off).then_some(Cut {
                came,
                took_ms,
                window: self.window,
                second: false,
            });
            window
        } else {
            by_rate.max(self.window)
        };
        // Or it has only stopped for a while.
        self.growing = cut_off || self.growing && queued < allowed / 2 && window < MOST_WINDOW;
        self.window = window.clamp(LEAST_WINDOW, MOST_WINDOW);
        self.piece = piece.clamp(LEAST_PIECE, CHUNK_BYTES);
    }
}
#[cfg(test)]
mod tests;

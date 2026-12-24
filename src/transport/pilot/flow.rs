//! How much of a long text may be on its way at once, and in how long pieces.
//!
//! Everything else which the sender has to say waits behind what is on its way. That is only a wait if
//! there is more than the connection holds by itself, which is its rate times the round trip. So the
//! window grows until pieces begin to queue, and follows how long they do. A clock reply behind them still
//! has to arrive within [`wire::CLOCK_MAX_RTT_MS`]. With a round trip of more than half a second one can
//! be too late now and then all the same. It is repeated in a moment in which no text is sent.
//!
//! Not every delay is a queue of these pieces. Something else can use the connection, or its way has
//! become longer since the last clock probe. That shows when another window does not change the delay: a
//! smaller one if it is too long, and now and then a little larger one if it is not. Then the delay
//! belongs to the connection until it goes away again, and the window grows as at first. Else it would
//! shrink for ever, or stay as small as it was, and nothing would arrive.
//!
//! The first window is a guess. With less than 1.2 Mbit/s it takes more than a second, once for each
//! connection, and a clock probe meanwhile has to be repeated.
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
/// How many rounds pass before a larger window is tried again.
const TRY_AFTER: u8 = 8;

#[derive(Clone, Copy, Debug)]
pub(super) struct Flow {
    window: usize,
    piece: usize,
    /// No queue was seen yet.
    growing: bool,
    /// How much longer the round trip is than that of the clock probe, whatever is on its way.
    longer_ms: u64,
    /// The window before it was changed to see what that does, and how long the round had taken.
    changed: Option<(usize, u64)>,
    /// The next round is still partly one of the window before.
    settles: bool,
    /// Rounds until a larger window is tried.
    wait: u8,
}
impl Default for Flow {
    fn default() -> Self {
        Self {
            window: FIRST_WINDOW,
            piece: FIRST_PIECE,
            growing: true,
            longer_ms: 0,
            changed: None,
            settles: false,
            wait: 0,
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
    /// Nobody knows yet how fast the connection can be.
    pub fn is_growing(&self) -> bool {
        self.growing
    }
    /// A window full of text has come `took_ms` after there was room for the last part of it.
    /// `round_trip_ms` is that of a clock probe on this connection. To be told once for each round, or
    /// a change would be answered before it shows.
    pub fn round(&mut self, took_ms: u64, round_trip_ms: u64) {
        let took_ms = took_ms.max(1);
        let beyond = took_ms.saturating_sub(round_trip_ms);
        self.longer_ms = self.longer_ms.min(beyond);
        if std::mem::take(&mut self.settles) {
            return;
        }
        if let Some((before, that_took_ms)) = self.changed.take() {
            // If all of it were a queue it would take as much longer or shorter as the window is.
            let queue_ms = that_took_ms * self.window as u64 / before as u64;
            let halfway = (that_took_ms + queue_ms) / 2;
            let smaller = self.window < before;
            if (smaller && took_ms > halfway) || (!smaller && took_ms < halfway) {
                self.longer_ms = beyond;
                // How much it holds with that is not known. It was at least as much as before.
                self.growing |= smaller;
                self.window = self.window.max(before);
                return;
            }
            if !smaller {
                self.window = before;
                return;
            }
        }
        let round_trip_ms = round_trip_ms + self.longer_ms;
        let queued = beyond - self.longer_ms;
        let left = wire::CLOCK_MAX_RTT_MS.saturating_sub(round_trip_ms) / 2;
        let allowed = left.clamp(LEAST_QUEUE_MS, QUEUE_MS);
        // Of this connection for this text, as it is now.
        let bytes_in = |ms: u64| (self.window as u64 * ms / took_ms) as usize;
        let piece = bytes_in(PIECE_MS);
        let window = if queued < allowed / 2 {
            // Fast at first, and then not far beyond what the connection holds.
            let least = self.window / 4 * if self.growing { 8 } else { 5 };
            let by_rate = bytes_in(round_trip_ms + allowed);
            by_rate.clamp(least, 4 * self.window)
        } else if queued > allowed * 3 / 2 {
            let window = bytes_in(round_trip_ms + allowed).max(LEAST_WINDOW);
            if window < self.window {
                self.changed = Some((self.window, took_ms));
            }
            window
        } else if self.wait == 0 && self.window < MOST_WINDOW {
            self.wait = TRY_AFTER;
            self.changed = Some((self.window, took_ms));
            self.window / 4 * 5
        } else {
            self.wait = self.wait.saturating_sub(1);
            self.window
        };
        self.growing &= queued < allowed / 2 && window < MOST_WINDOW;
        self.settles = self.changed.is_some() && window > self.window;
        self.window = window.clamp(LEAST_WINDOW, MOST_WINDOW);
        self.piece = piece.clamp(LEAST_PIECE, CHUNK_BYTES);
    }
}
#[cfg(test)]
mod tests;

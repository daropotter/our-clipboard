//! How much of a long text may be on its way at once, and in how long pieces.
//!
//! Everything else which the sender has to say waits behind what is on its way. That is only a wait if
//! there is more than the connection holds by itself, which is its rate times the round trip. So the
//! window grows until pieces begin to queue, and follows how long they do. A clock reply behind them still
//! has to arrive within [`wire::CLOCK_MAX_RTT_MS`].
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
}
impl Default for Flow {
    fn default() -> Self {
        Self {
            window: FIRST_WINDOW,
            piece: FIRST_PIECE,
            growing: true,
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
        let queued = took_ms.saturating_sub(round_trip_ms);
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
            bytes_in(round_trip_ms + allowed)
        } else {
            self.window
        };
        self.growing &= queued < allowed / 2 && window < MOST_WINDOW;
        self.window = window.clamp(LEAST_WINDOW, MOST_WINDOW);
        self.piece = piece.clamp(LEAST_PIECE, CHUNK_BYTES);
    }
}
#[cfg(test)]
mod tests;

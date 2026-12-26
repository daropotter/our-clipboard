//! Why something does not work, kept for `client status` from the events of the status records.
//! Content-free: a reason is one of these names and says nothing about any text.

/// In the order in which they are listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Notice {
    ClockRoundTripTooLong,
    TtlTooShortForLink,
    PeerClockBeyondDate,
    OwnClockFarAhead,
    OwnClockLowered,
    ClipboardUnavailable,
}
impl Notice {
    pub const ALL: [Self; 6] = [
        Self::ClockRoundTripTooLong,
        Self::TtlTooShortForLink,
        Self::PeerClockBeyondDate,
        Self::OwnClockFarAhead,
        Self::OwnClockLowered,
        Self::ClipboardUnavailable,
    ];
    /// The name of its event.
    pub fn name(self) -> &'static str {
        match self {
            Self::ClockRoundTripTooLong => "clock_round_trip_too_long",
            Self::TtlTooShortForLink => "ttl_too_short_for_link",
            Self::PeerClockBeyondDate => "peer_clock_beyond_date",
            Self::OwnClockFarAhead => "own_clock_far_ahead",
            Self::OwnClockLowered => "own_clock_lowered",
            Self::ClipboardUnavailable => "clipboard_unavailable",
        }
    }
    /// It was measured on one connection.
    pub(super) fn ends_with_connection(self) -> bool {
        matches!(self, Self::ClockRoundTripTooLong | Self::TtlTooShortForLink)
    }
    /// A link which is too slow for its TTL is ready all the same, and one without a clipboard too.
    pub(super) fn ends_when_ready(self) -> bool {
        !matches!(self, Self::TtlTooShortForLink | Self::ClipboardUnavailable)
    }
    /// For people, with what they can do. A name from a later version is shown as it is.
    pub(super) fn describe(name: &str) -> String {
        let Some(notice) = Self::ALL.into_iter().find(|n| n.name() == name) else {
            return format!("Reason: {name}");
        };
        let text = match notice {
            Self::ClockRoundTripTooLong => {
                "Clock: replies take too long through the relay to judge the age of text; nothing is sent or applied. Still trying. A faster connection or a nearer relay helps."
            }
            Self::TtlTooShortForLink => {
                "TTL: this connection is so slow that a received text can no longer be told from an expired one, so none is applied. Use a longer TTL on both computers."
            }
            Self::PeerClockBeyondDate => {
                "Clock: the logical clock of the other device is beyond what this computer's date and time allow, so its text is not accepted. Check the date and time on both computers."
            }
            Self::OwnClockFarAhead => {
                "Clock: the other computer has closed the connection, maybe because this device's logical clock is too far ahead for it. Check this computer's date and time and those of the other one, and use the same version on both."
            }
            Self::OwnClockLowered => {
                "Clock: this device's logical clock was beyond what this computer's date and time allow, so the date is wrong now or was wrong before; it was lowered. Check this computer's date and time. Unconfirmed text is not resent."
            }
            Self::ClipboardUnavailable => {
                "Clipboard: the Our Clipboard extension of GNOME Shell does not answer, so the client is Idle. GNOME turns extensions off while the screen is locked. Otherwise enable it again; the client then goes on by itself."
            }
        };
        format!("{text} ({name})")
    }
}

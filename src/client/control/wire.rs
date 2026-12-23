//! One JSON line in each direction. Everything is refused which is not exactly a known request of
//! this version.
use crate::transport::pilot::host::State;
use serde::{Deserialize, Serialize};

pub(super) const VERSION: u64 = 1;
/// Longest request including its newline. The longest valid one is far shorter.
pub(super) const MAX_REQUEST: usize = 256;
/// Longest answer including its newline, enough for the links of the largest group.
pub(super) const MAX_ANSWER: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Request {
    Status,
    /// End the session, drop its text and keep the client.
    Pause,
    /// Begin a new session after Pause.
    Resume,
    /// End the client.
    Stop,
}
impl Request {
    const ALL: [Self; 4] = [Self::Status, Self::Pause, Self::Resume, Self::Stop];
    fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Stop => "stop",
        }
    }
    pub fn encode(self) -> Vec<u8> {
        line(&RequestLine {
            version: VERSION,
            request: self.name().into(),
        })
    }
    pub fn decode(line: &[u8]) -> Result<Self, Reason> {
        #[derive(Deserialize)]
        struct Version {
            version: u64,
        }
        // The version first: another one may have other fields.
        let Version { version } =
            serde_json::from_slice(line).map_err(|_| Reason::InvalidRequest)?;
        if version != VERSION {
            return Err(Reason::UnsupportedVersion);
        }
        let line: RequestLine = serde_json::from_slice(line).map_err(|_| Reason::InvalidRequest)?;
        Self::ALL
            .into_iter()
            .find(|request| request.name() == line.request)
            .ok_or(Reason::UnknownRequest)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestLine {
    version: u64,
    request: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Reason {
    InvalidRequest,
    UnsupportedVersion,
    UnknownRequest,
    /// Stop was requested before and cannot be taken back.
    Stopping,
}
/// What was requested last. The state follows as soon as the session notices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Wanted {
    Run,
    Pause,
    Stop,
}
/// Content-free, with the names and values of the status records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Status {
    pub state: State,
    pub requested: Wanted,
    /// The request was accepted, but the session before it has not ended completely or the next
    /// one has not begun.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_in_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkStatus>,
    /// The kind of the latest failure of this run, which may be over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<State>,
    /// Why something does not work, named like the events of the status records. Those of the
    /// client as a whole, which includes the connection of a pair.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LinkStatus {
    pub link: usize,
    pub link_state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_in_ms: Option<u64>,
    /// Those of this link of a group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub(super) enum Answer {
    Ok { status: Status },
    Refused { reason: Reason },
}
#[derive(Serialize, Deserialize)]
struct AnswerLine {
    version: u64,
    #[serde(flatten)]
    answer: Answer,
}
impl Answer {
    pub fn encode(self) -> Vec<u8> {
        line(&AnswerLine {
            version: VERSION,
            answer: self,
        })
    }
    /// None if this program does not understand it.
    pub fn decode(line: &[u8]) -> Option<Self> {
        let line: AnswerLine = serde_json::from_slice(line).ok()?;
        (line.version == VERSION).then_some(line.answer)
    }
}
fn line(value: &impl Serialize) -> Vec<u8> {
    let mut line = serde_json::to_vec(value).expect("plain data always encodes");
    line.push(b'\n');
    line
}

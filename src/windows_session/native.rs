//! Terminal Services queries about the caller's own session. User, domain and
//! station names in the returned structure are never read.
use super::{Observation, Session};
use std::{ffi::c_void, ptr::null_mut};
use windows_sys::Win32::System::{
    RemoteDesktop::{
        ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_INFO_CLASS,
        WTS_PROTOCOL_TYPE_CONSOLE, WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK, WTSActive,
        WTSClientProtocolType, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW,
        WTSSessionInfoEx,
    },
    WindowsProgramming::QueryUnbiasedInterruptTime,
};

// The policy repeats these values so that it compiles without Win32 types.
const _: () = assert!(
    WTSActive == super::CONNECT_ACTIVE
        && WTS_SESSIONSTATE_LOCK == super::LOCKED as u32
        && WTS_SESSIONSTATE_UNLOCK == super::UNLOCKED as u32
        && WTS_PROTOCOL_TYPE_CONSOLE == super::CONSOLE as u32
);

/// Interrupt time which stops while the machine sleeps or hibernates.
pub(crate) fn awake_ms() -> Option<u64> {
    let mut ticks = 0_u64;
    // SAFETY: valid writable u64.
    (unsafe { QueryUnbiasedInterruptTime(&mut ticks) } != 0).then_some(ticks / 10_000)
}

fn process_session() -> Option<u32> {
    let mut session = 0;
    // SAFETY: valid output pointer.
    (unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } != 0).then_some(session)
}

/// A non-null buffer owned by the caller of `WTSQuerySessionInformationW`.
struct Buffer {
    data: *mut u16,
    bytes: usize,
}
impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: allocated by WTSQuerySessionInformationW and freed exactly once.
        unsafe { WTSFreeMemory(self.data.cast::<c_void>()) };
    }
}

fn query(class: WTS_INFO_CLASS) -> Option<Buffer> {
    let mut data = null_mut();
    let mut bytes = 0;
    // SAFETY: valid output pointers; `Buffer` frees a returned allocation.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            class,
            &mut data,
            &mut bytes,
        )
    };
    (ok != 0 && !data.is_null()).then(|| Buffer {
        data,
        bytes: bytes as usize,
    })
}

fn session() -> Option<Session> {
    let buffer = query(WTSSessionInfoEx)?;
    if buffer.bytes < size_of::<WTSINFOEXW>() {
        return None;
    }
    let info = buffer.data.cast::<WTSINFOEXW>().cast_const();
    // SAFETY: the returned length covers the whole structure.
    if unsafe { (&raw const (*info).Level).read_unaligned() } != 1 {
        return None;
    }
    // SAFETY: level 1 selects this union member; only these three fields are copied.
    unsafe {
        let level = &raw const (*info).Data.WTSInfoExLevel1;
        Some(Session {
            id: (&raw const (*level).SessionId).read_unaligned(),
            connect_state: (&raw const (*level).SessionState).read_unaligned(),
            flags: (&raw const (*level).SessionFlags).read_unaligned(),
        })
    }
}

fn protocol() -> Option<u16> {
    let buffer = query(WTSClientProtocolType)?;
    // SAFETY: the returned length covers one u16.
    (buffer.bytes >= size_of::<u16>()).then(|| unsafe { buffer.data.read_unaligned() })
}

pub(super) fn read() -> Option<Observation> {
    let process_before = process_session()?;
    let before = session()?;
    let protocol = protocol()?;
    let after = session()?;
    let process_after = process_session()?;
    Some(Observation {
        process_before,
        before,
        protocol,
        after,
        process_after,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Policy, State, probe};
    use super::*;

    fn class(matches: bool, yes: &'static str, no: &'static str) -> &'static str {
        if matches { yes } else { no }
    }

    #[test]
    #[ignore = "asserts facts of a disposable Windows runner's session"]
    fn runner_session_is_observed_as_the_probe_recorded() {
        let sample = read();
        let Some(seen) = sample else {
            panic!("a session query failed");
        };
        let session = seen.after;
        // Fixed words only, printed before anything is asserted.
        println!(
            "observer.session_id={}",
            class(session.id != 0, "non_zero", "zero")
        );
        println!(
            "observer.session_binding={}",
            class(
                session.id == seen.process_after,
                "matches_process",
                "differs_from_process"
            )
        );
        println!(
            "observer.connect_state={}",
            class(session.connect_state == WTSActive, "active", "not_active")
        );
        println!(
            "observer.session_flags={}",
            match session.flags {
                super::super::LOCKED => "locked",
                super::super::UNLOCKED => "unlocked",
                _ => "unknown",
            }
        );
        println!(
            "observer.client_protocol={}",
            class(seen.protocol == super::super::CONSOLE, "console", "remote")
        );
        println!(
            "observer.two_reads={}",
            class(seen.before == seen.after, "same", "different")
        );
        let state = probe();
        println!("observer.state={state:?}");

        assert_eq!(Policy::default().judge(sample), Ok(State::Active));
        assert_eq!(state, State::Active);
        assert!(awake_ms().is_some());
    }
}

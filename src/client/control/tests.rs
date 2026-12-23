use super::{wire::*, *};

#[test]
fn only_exact_requests_of_this_version_are_understood() {
    assert_eq!(
        Request::Status.encode(),
        b"{\"version\":1,\"request\":\"status\"}\n"
    );
    let decode = |text: &str| Request::decode(text.as_bytes());
    for (name, request) in [
        ("status", Request::Status),
        ("pause", Request::Pause),
        ("resume", Request::Resume),
        ("stop", Request::Stop),
    ] {
        let text = format!(r#"{{"version":1,"request":"{name}"}}"#);
        assert_eq!(decode(&text), Ok(request));
    }
    for text in [
        r#"{"version":2,"request":"status"}"#,
        r#"{"version":2,"other":{}}"#,
    ] {
        assert_eq!(decode(text), Err(Reason::UnsupportedVersion), "{text}");
    }
    for text in ["Status", "", "status ", "erase"] {
        let text = format!(r#"{{"version":1,"request":"{text}"}}"#);
        assert_eq!(decode(&text), Err(Reason::UnknownRequest), "{text}");
    }
    for text in [
        "",
        "status",
        "null",
        "{}",
        r#"{"version":"1","request":"status"}"#,
        r#"{"version":-1,"request":"status"}"#,
        r#"{"request":"status"}"#,
        r#"{"version":1}"#,
        r#"{"version":1,"request":["status"]}"#,
        r#"{"version":1,"request":"status","request":"status"}"#,
        r#"{"version":1,"request":"status","text":"x"}"#,
        r#"{"version":1,"request":"status"}{}"#,
    ] {
        assert_eq!(decode(text), Err(Reason::InvalidRequest), "{text}");
    }
    assert_eq!(Request::decode(&[0xff; 40]), Err(Reason::InvalidRequest));
}
#[test]
fn answers_survive_the_way_and_the_largest_one_fits() {
    let control = Control::default();
    // The most devices of a group, each of which was replaced once.
    for link in 1..=10 {
        control.publish_link(link, State::RelayAccessDenied, Some(u64::MAX));
    }
    control.publish(State::RelayAccessDenied, Some(u64::MAX));
    let answer = Answer::Ok {
        status: control.command(Request::Status).unwrap(),
    };
    let line = answer.clone().encode();
    assert!(line.len() <= MAX_ANSWER / 2, "{}", line.len());
    assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1);
    assert_eq!(Answer::decode(&line), Some(answer));
    let refused = Answer::Refused {
        reason: Reason::UnknownRequest,
    };
    assert_eq!(
        refused.clone().encode(),
        b"{\"version\":1,\"result\":\"refused\",\"reason\":\"unknown_request\"}\n"
    );
    assert_eq!(Answer::decode(&refused.clone().encode()), Some(refused));
    let other = br#"{"version":2,"result":"refused","reason":"unknown_request"}"#;
    assert_eq!(Answer::decode(other), None);
}
#[test]
fn the_status_keeps_the_last_failure_and_forgets_ended_links() {
    let control = Control::default();
    assert_eq!(
        control.command(Request::Status).unwrap().state,
        State::Starting
    );
    control.publish(State::PeerRejected, Some(30_000));
    control.publish(State::Connecting, None);
    control.publish_link(1, State::Ready, None);
    control.publish_link(2, State::Synchronizing, None);
    control.publish_link(2, State::Ended, None);
    let status = control.command(Request::Status).unwrap();
    assert_eq!(
        (status.state, status.retry_in_ms),
        (State::Connecting, None)
    );
    assert_eq!(status.last_error, Some(State::PeerRejected));
    assert_eq!(status.links.len(), 1);
    assert_eq!(status.links[0].link, 1);
}

fn no_marker() -> Result<bool, &'static str> {
    Ok(false)
}
#[test]
fn a_quick_resume_still_ends_the_session_and_drops_its_text() {
    let control = Control::default();
    // Without a pause there is nothing to resume, and the session goes on.
    control.command(Request::Resume).unwrap();
    assert_eq!(control.interruption(), None);
    control.command(Request::Pause).unwrap();
    control.command(Request::Resume).unwrap();
    assert_eq!(control.interruption(), Some(State::Paused));
    // What is still shown is the old session.
    control.publish_link(2, State::Ready, None);
    assert!(control.command(Request::Status).unwrap().pending);
    assert_eq!(control.next_session(no_marker), Ok(true));
    assert_eq!(control.interruption(), None);
    let status = control.command(Request::Status).unwrap();
    assert_eq!((status.state, status.pending), (State::Starting, false));
    assert_eq!(status.links, []);
}
#[test]
fn stop_is_final() {
    let control = Control::default();
    control.command(Request::Pause).unwrap();
    control.command(Request::Stop).unwrap();
    for request in [Request::Pause, Request::Resume] {
        assert_eq!(control.command(request), Err(Reason::Stopping));
    }
    let status = control.command(Request::Stop).unwrap();
    assert_eq!(status.requested, Wanted::Stop);
    assert_eq!(control.interruption(), Some(State::Ended));
    assert_eq!(control.next_session(no_marker), Ok(false));
}
#[test]
fn a_marker_ends_a_paused_client() {
    let control = Control::default();
    // The state alone comes from a session which is about to end.
    control.command(Request::Pause).unwrap();
    control.publish(State::Paused, None);
    assert!(control.command(Request::Status).unwrap().pending);
    let looks = std::cell::Cell::new(0);
    let marker = || {
        looks.set(looks.get() + 1);
        Ok(looks.get() == 3)
    };
    assert_eq!(control.next_session(marker), Ok(false));
    let status = control.command(Request::Status).unwrap();
    assert_eq!((status.state, status.pending), (State::Paused, false));
    assert_eq!(
        control.next_session(|| Err("unavailable")),
        Err("unavailable")
    );
}

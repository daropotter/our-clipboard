use super::{super::hello::Partner, *};
use std::io::Cursor;

fn args(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}
fn typed(lines: &[&str]) -> (Terminal<Vec<u8>, Vec<u8>>, mpsc::Sender<Line>) {
    let (sender, receiver) = mpsc::channel();
    for line in lines {
        let line = Zeroizing::new(line.as_bytes().to_vec());
        sender.send(Some(line)).unwrap();
    }
    (Terminal::new(Vec::new(), Vec::new(), receiver), sender)
}

#[test]
fn options_are_explicit_and_not_repeated() {
    let start =
        options(&args("start --relay wss://r/our-clipboard/v1")).unwrap_or_else(|e| panic!("{e}"));
    assert!(start.number.is_none() && start.profile == "default" && start.relay_ca.is_none());
    let join = options(&args("join ab1d-0z34 --profile p --relay u --relay-ca f"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(join.number.unwrap().text(), "AB1D-0Z34");
    assert!(join.profile == "p" && join.relay == "u" && join.relay_ca.as_deref() == Some("f"));
    for wrong in [
        "",
        "start",
        "join --relay u",
        "join 123456 --relay u",
        "start AB1D-0Z34 --relay u",
        "start --relay",
        "start --relay u --relay v",
        "start --relay u --token t",
        "start --relay u --code 123456",
        "other --relay u",
    ] {
        assert!(options(&args(wrong)).is_err(), "{wrong}");
    }
}
#[test]
fn long_lines_and_the_end_of_input_are_bounded() {
    let mut input = Cursor::new([&b"yes\n"[..], &[b'1'; 200], b"\nno"].concat());
    let mut lines = Vec::new();
    read_lines(&mut input, |line| {
        lines.push(line);
        true
    });
    assert_eq!(lines[0].as_deref().unwrap().as_slice(), b"yes\n");
    assert!(lines.iter().flatten().all(|line| line.len() <= MAX_LINE));
    assert!(lines.last().unwrap().is_none() && is_cancel(lines.last().unwrap()));
}
#[test]
fn answers_count_only_for_the_question_asked() {
    let (mut terminal, sender) = typed(&["yes\n", "123456\n"]);
    assert!(terminal.event().is_none(), "typed ahead");
    let send = |line: &str| {
        let line = Zeroizing::new(line.as_bytes().to_vec());
        sender.send(Some(line)).unwrap();
    };
    terminal.show(&Output::AskApproval(Partner::Confirm));
    send("y\n");
    assert!(terminal.event().is_none());
    send(" YES\r\n");
    assert!(matches!(terminal.event(), Some(Event::Approve)));
    send("no\n");
    assert!(terminal.event().is_none());
    terminal.show(&Output::AskApproval(Partner::Confirm));
    send("no\n");
    assert!(matches!(terminal.event(), Some(Event::Refuse)));
    terminal.show(&Output::AskCode);
    for wrong in ["12345\n", "1234567\n", "12345a\n", "\n"] {
        send(wrong);
        assert!(terminal.event().is_none(), "{wrong}");
    }
    send("012345\n");
    assert!(matches!(terminal.event(), Some(Event::Code(_))));
    send(" Cancel\n");
    assert!(matches!(terminal.event(), Some(Event::Cancel)));
    sender.send(None).unwrap();
    assert!(terminal.cancelled());
    // No typed digits are repeated.
    assert!(terminal.screen.is_empty());
    let notes = String::from_utf8(terminal.notes).unwrap();
    assert!(!notes.contains("2345"), "{notes}");
}
#[test]
fn a_delay_is_reported_in_seconds_only() {
    let note = delay_note(LimitError::LockedOut {
        retry_after_secs: 3600,
    });
    assert_eq!(
        note.as_deref(),
        Some("Pairing is locked after repeated failures. Retry after 3600 s.")
    );
    assert_eq!(delay_note(LimitError::Storage), None);
}

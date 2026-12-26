use super::super::sealed::{Found, find, write};
use super::*;

fn entry(program: &str, launch: &str) -> Entry {
    Entry {
        profile: "work".into(),
        without_clipboard: false,
        program: program.into(),
        launch: launch.into(),
    }
}
#[test]
fn a_unit_starts_with_the_desktop_and_is_restarted_only_after_a_crash() {
    let text = content(&entry("/opt/our-clipboard", "/home/u/client.json")).unwrap();
    let (seal, rest) = text.split_once('\n').unwrap();
    assert!(seal.starts_with("# ") && seal.len() > 64);
    assert_eq!(
        rest,
        "# `client autostart disable --profile work` removes this file. It leaves a changed one alone.
[Unit]
Description=Our Clipboard client, profile work
PartOf=graphical-session.target
After=graphical-session.target
StartLimitIntervalSec=600
StartLimitBurst=4

[Service]
Type=exec
ExecStart=:\"/opt/our-clipboard\" client autostart start --config \"/home/u/client.json\"
Restart=on-abnormal
RestartForceExitStatus=101
RestartSec=60
LimitCORE=0
UMask=0077

[Install]
WantedBy=graphical-session.target
"
    );
}
#[test]
fn a_member_without_a_clipboard_does_not_wait_for_a_desktop() {
    let mut entry = entry("/opt/our-clipboard", "/home/u/client.json");
    entry.without_clipboard = true;
    let text = content(&entry).unwrap();
    assert!(text.ends_with("[Install]\nWantedBy=default.target\n"));
    assert!(!text.contains("graphical-session"));
    assert!(
        text.contains("our-clipboard\" client run --config"),
        "{text}"
    );
    let paths = (entry.program, entry.launch);
    assert_eq!(started(&text), Some(paths));
}
#[test]
fn hostile_paths_stay_one_word_or_are_refused() {
    let odd = r#"/home/u/a "b" 'c' $HOME ${HOME} 100% %h \n \" & <x> ;#/żółć.json"#;
    let program = "/home/u/a b $HOME 100% %h & <x> ;#/our-clipboard";
    let text = content(&entry(program, odd)).unwrap();
    let line = text.lines().find(|l| l.starts_with("ExecStart=")).unwrap();
    assert_eq!(
        line,
        r#"ExecStart=:"/home/u/a b $HOME 100%% %%h & <x> ;#/our-clipboard" client autostart start --config "/home/u/a \"b\" 'c' $HOME ${HOME} 100%% %%h \\n \\\" & <x> ;#/żółć.json""#
    );
    assert_eq!(started(&text), Some((program.into(), odd.into())));
    // Neither can a path end the seal or bring its own.
    let named = format!("/home/u/{}.json", sealed::SEAL);
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("units/unit");
    let text = content(&entry(program, &named)).unwrap();
    write(&file, &text).unwrap();
    assert_eq!(find(&file), Ok(Found::Ours(text)));

    for program in ["/a\"b", "/a'b", "/a\\b", "/a\nb"] {
        assert!(content(&entry(program, "/ok")).is_err(), "{program:?}");
    }
    for launch in ["/a\nExecStart=/bin/sh", "/a\r", "/a\0", "/a\u{85}"] {
        assert!(content(&entry("/ok", launch)).is_err(), "{launch:?}");
    }
}

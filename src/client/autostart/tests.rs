use super::*;

#[test]
fn commands_are_exact() {
    for args in [
        &[][..],
        &["enable"],
        &["enable", "--profile", "p"],
        &["enable", "--config", "f", "--replace-clipboard"],
        &["status", "--config", "f"],
        &["disable", "--profile"],
        &["disable", "--profile", "../p"],
        &["other"],
    ] {
        assert!(run(args).is_err(), "{args:?}");
    }
    assert_eq!(run(&["enable", "--help"]), Ok(HELP.into()));
}
#[test]
fn temporary_and_build_directories_are_noticed() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("our-clipboard");
    std::fs::write(&file, b"").unwrap();
    assert_eq!(permanent(&file), Err(TEMPORARY));
    assert_eq!(permanent(&root.path().join("missing")), Err(PROGRAM));
    assert_eq!(permanent(root.path()), Err(PROGRAM));
    let within = |path: &str| within(Path::new(path), ["/tmp".into()].into_iter());
    assert!(!within("/tmpfs/x") && !within("/home/tmp/x"));

    assert!(!build_directory(&file));
    std::fs::write(root.path().join("CACHEDIR.TAG"), b"").unwrap();
    assert!(build_directory(
        &root.path().join("release/deps/our-clipboard")
    ));
}
#[test]
fn status_says_what_would_not_start() {
    let gone = (
        "/nonexistent/our-clipboard".into(),
        "/nonexistent/client.json".into(),
    );
    let text = describe("work", &State::On(gone));
    assert!(text.contains("Starts at login: yes"));
    assert!(text.contains("our-clipboard (MISSING"));
    assert!(text.contains("could not start: Launch file unavailable."));
    assert!(describe("work", &State::Absent).contains("Starts at login: no\n"));
    assert!(describe("work", &State::Foreign).contains("did not write"));
}

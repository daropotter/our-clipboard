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
fn an_agent_starts_once_in_the_desktop_session() {
    let text = content(&entry("/opt/our-clipboard", "/Users/u/client.json")).unwrap();
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
    );
    let seal = lines.next().unwrap();
    assert!(seal.starts_with("<!-- ") && seal.ends_with(" -->") && seal.len() > 64);
    assert_eq!(
        lines.skip(2).collect::<Vec<_>>().join("\n"),
        "<plist version=\"1.0\">
<dict>
\t<key>Label</key>
\t<string>org.daropotter.our-clipboard.client.work</string>
\t<key>ProgramArguments</key>
\t<array>
\t\t<string>/opt/our-clipboard</string>
\t\t<string>client</string>
\t\t<string>autostart</string>
\t\t<string>run</string>
\t\t<string>--profile</string>
\t\t<string>work</string>
\t\t<string>--config</string>
\t\t<string>/Users/u/client.json</string>
\t</array>
\t<key>RunAtLoad</key>
\t<true/>
\t<key>LimitLoadToSessionType</key>
\t<string>Aqua</string>
\t<key>Umask</key>
\t<integer>63</integer>
</dict>
</plist>"
    );
}
/// What a path can hold.
const ODD: &str =
    "/Users/u/a \"b\" 'c' $HOME 100% %h \\n <!-- --> </string> &amp; &lt; ]]> żółć;#/x";
#[test]
fn hostile_paths_stay_one_word_or_are_refused() {
    let text = content(&entry(ODD, ODD)).unwrap();
    assert_eq!(started(&text), Some((ODD.into(), ODD.into())));
    assert_eq!(text.matches("<string>").count(), 10);
    for odd in ["/a\nb", "/a\0b", "/a\u{1b}b", "/a\u{ffff}b"] {
        assert!(content(&entry(odd, "/ok")).is_err(), "{odd:?}");
        assert!(content(&entry("/ok", odd)).is_err(), "{odd:?}");
    }
}
/// Only reads a file in a temporary directory; launchd is never asked.
#[test]
#[cfg(target_os = "macos")]
fn the_system_reads_the_same_words() {
    // The process which it starts inherits the locks of other tests for a moment.
    let _serial = crate::membership::store::tests::serial();
    let root = tempfile::tempdir().unwrap();
    let agents = Agents {
        directory: root.path().join("agents"),
    };
    agents.enable(&entry(ODD, ODD)).unwrap();
    let file = agents.file("work");
    let plutil = |args: &[&str]| {
        let mut command = std::process::Command::new("/usr/bin/plutil");
        command.args(args).arg(&file).output().unwrap()
    };
    assert!(plutil(&["-lint"]).status.success());
    let words = plutil(&["-extract", "ProgramArguments", "json", "-o", "-"]).stdout;
    let words: Vec<String> = serde_json::from_slice(&words).unwrap();
    assert_eq!(words, background::arguments(&entry(ODD, ODD)));
}
#[test]
fn enable_writes_one_file_and_disable_removes_only_ours() {
    let root = tempfile::tempdir().unwrap();
    let agents = Agents {
        directory: root.path().join("agents"),
    };
    let entry = entry("/opt/our-clipboard", "/Users/u/client.json");
    let count = || std::fs::read_dir(&agents.directory).unwrap().count();
    assert_eq!(agents.state("work"), Ok(State::Absent));
    for _ in 0..2 {
        let said = agents.enable(&entry).unwrap();
        let text = std::fs::read_to_string(agents.file("work")).unwrap();
        assert!(said.contains(&text) && said.contains(agents.file("work").to_str().unwrap()));
        assert_eq!(count(), 1);
    }
    let started = (entry.program.clone(), entry.launch.clone());
    assert_eq!(agents.state("work"), Ok(State::On(started)));
    let text = std::fs::read_to_string(agents.file("work")).unwrap();
    std::fs::write(agents.file("work"), text.replace("Aqua", "Background")).unwrap();
    assert_eq!(agents.state("work"), Ok(State::Foreign));
    assert_eq!(agents.disable("work"), Err(sealed::FOREIGN));
    assert_eq!(agents.enable(&entry), Err(sealed::FOREIGN));
    std::fs::write(agents.file("work"), text).unwrap();
    agents.disable("work").unwrap();
    assert_eq!(count(), 0);
    assert!(agents.disable("work").unwrap().starts_with("Nothing"));
}

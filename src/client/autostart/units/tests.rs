use super::*;
use std::cell::{Cell, RefCell};

/// A manager which takes everything, or fails at one command, and never the real one.
struct Fixture {
    root: tempfile::TempDir,
    asked: RefCell<Vec<String>>,
    fails: Option<&'static str>,
    /// Whether the unit runs.
    active: Cell<bool>,
}
impl Fixture {
    fn new(fails: Option<&'static str>) -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            asked: RefCell::default(),
            fails,
            active: Cell::new(false),
        }
    }
    fn with<T>(&self, work: impl FnOnce(&Units) -> T) -> T {
        let systemctl = |args: &[&str]| {
            self.asked.borrow_mut().push(args.join(" "));
            if args == ["is-active", UNIT] {
                return Some(self.active.get());
            }
            Some(self.fails != Some(args[0]))
        };
        work(&Units {
            directory: self.root.path().join("systemd/user"),
            systemctl: &systemctl,
        })
    }
    /// Every file and link, without the directories.
    fn files(&self) -> Vec<String> {
        fn walk(directory: &Path, root: &Path, found: &mut Vec<String>) {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() && !path.is_symlink() {
                    walk(&path, root, found);
                } else {
                    let name = path.strip_prefix(root).unwrap();
                    found.push(name.to_str().unwrap().into());
                }
            }
        }
        let mut found = Vec::new();
        walk(self.root.path(), self.root.path(), &mut found);
        found.sort();
        found
    }
}
fn entry(without_clipboard: bool) -> Entry {
    Entry {
        profile: "work".into(),
        without_clipboard,
        program: "/opt/our-clipboard".into(),
        launch: "/home/u/client.json".into(),
    }
}
const UNIT: &str = "our-clipboard-client-work.service";
const FILE: &str = "systemd/user/our-clipboard-client-work.service";
const FOR_DESKTOP: &str =
    "systemd/user/graphical-session.target.wants/our-clipboard-client-work.service";
const FOR_MANAGER: &str = "systemd/user/default.target.wants/our-clipboard-client-work.service";

#[test]
fn enable_writes_one_unit_and_one_link_and_disable_removes_both() {
    let fixture = Fixture::new(None);
    let started = ("/opt/our-clipboard".into(), "/home/u/client.json".into());
    fixture.with(|units| {
        assert_eq!(units.state("work"), Ok(State::Absent));
        for _ in 0..2 {
            let said = units.enable(&entry(false)).unwrap();
            let text = fs::read_to_string(fixture.root.path().join(FILE)).unwrap();
            assert!(said.contains(&text) && said.contains(FILE) && said.contains(FOR_DESKTOP));
            assert_eq!(fixture.files(), [FOR_DESKTOP, FILE]);
            assert_eq!(units.state("work"), Ok(State::On(started.clone())));
        }
        assert_eq!(units.state("other"), Ok(State::Absent));
        // Another launch file can need the other target.
        units.enable(&entry(true)).unwrap();
        assert_eq!(fixture.files(), [FOR_MANAGER, FILE]);
        fs::remove_file(fixture.root.path().join(FOR_MANAGER)).unwrap();
        assert_eq!(units.state("work"), Ok(State::Off(started.clone())));
        units.enable(&entry(false)).unwrap();
        units.disable("work").unwrap();
        assert!(fixture.files().is_empty());
        assert!(units.disable("work").unwrap().starts_with("Nothing"));
    });
    // Nothing asks the manager to start or stop anything.
    let allowed = [
        "daemon-reload",
        "is-enabled our-clipboard-client-work.service",
        "is-active our-clipboard-client-work.service",
    ];
    let asked = fixture.asked.borrow();
    assert!(
        asked.iter().all(|a| allowed.contains(&a.as_str())),
        "{asked:?}"
    );
}
#[test]
fn a_running_unit_keeps_its_file_until_it_has_ended() {
    let fixture = Fixture::new(None);
    fixture.with(|units| {
        units.enable(&entry(false)).unwrap();
        fixture.active.set(true);
        for _ in 0..2 {
            let said = units.disable("work").unwrap();
            assert!(
                said.contains("One runs now") && said.contains(FILE),
                "{said}"
            );
            assert_eq!(fixture.files(), [FILE]);
            assert!(matches!(units.state("work"), Ok(State::Off(_))));
        }
        units.enable(&entry(false)).unwrap();
        assert!(matches!(units.state("work"), Ok(State::On(_))));
        units.disable("work").unwrap();
        fixture.active.set(false);
        assert!(!units.disable("work").unwrap().contains("One runs now"));
        assert!(fixture.files().is_empty());

        // A file of somebody else is named also while the unit runs.
        fs::write(fixture.root.path().join(FILE), "[Service]\n").unwrap();
        fixture.active.set(true);
        assert_eq!(units.disable("work"), Err(sealed::FOREIGN));
    });
}
#[test]
fn what_others_wrote_stays() {
    let fixture = Fixture::new(None);
    fixture.with(|units| {
        units.enable(&entry(false)).unwrap();
        let (file, link) = (
            fixture.root.path().join(FILE),
            fixture.root.path().join(FOR_DESKTOP),
        );
        let changed = fs::read_to_string(&file).unwrap().replace("=60", "=1");
        fs::write(&file, &changed).unwrap();
        assert_eq!(units.state("work"), Ok(State::Foreign));
        assert_eq!(units.enable(&entry(false)), Err(sealed::FOREIGN));
        assert_eq!(units.disable("work"), Err(sealed::FOREIGN));
        assert_eq!(fs::read_to_string(&file).unwrap(), changed);
        assert!(link.is_symlink());

        fs::remove_file(&file).unwrap();
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("/elsewhere", &link).unwrap();
        for without_clipboard in [false, true] {
            let refused = units.enable(&entry(without_clipboard));
            assert_eq!(refused, Err(sealed::FOREIGN));
            assert_eq!(fixture.files(), [FOR_DESKTOP]);
        }
        // The same beside a unit of ours, which systemd would start by that link.
        for beside in [false, true] {
            if beside {
                fs::write(&file, content(&entry(false)).unwrap()).unwrap();
            }
            assert_eq!(units.state("work"), Ok(State::Foreign));
            assert_eq!(units.disable("work"), Err(sealed::FOREIGN));
            assert_eq!(file.exists(), beside);
        }
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("/elsewhere"));
    });
}
#[test]
fn a_manager_which_does_not_take_the_unit_leaves_nothing_behind() {
    for command in ["daemon-reload", "is-enabled"] {
        let fixture = Fixture::new(Some(command));
        fixture.with(|units| {
            assert_eq!(units.ready(&entry(false)), Ok(()));
            assert!(units.enable(&entry(false)).is_err());
        });
        assert!(fixture.files().is_empty(), "{command}");
    }
    let fixture = Fixture::new(Some("is-active"));
    fixture.with(|units| {
        assert_eq!(units.ready(&entry(false)), Err(NO_DESKTOP));
        assert_eq!(units.ready(&entry(true)), Err(NO_MANAGER));
    });
    assert_eq!(
        *fixture.asked.borrow(),
        [
            "is-active graphical-session.target",
            "is-active default.target"
        ]
    );
}

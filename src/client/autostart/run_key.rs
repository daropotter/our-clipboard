//! Windows: a value of the `Run` key of this user, which is started at login without more rights.
use super::{Entry, Started, background};
#[cfg(windows)]
mod native;
#[cfg(windows)]
pub(super) use native::{disable, enable, place, ready, state};

/// The documented limit of a command line under this key.
const MAX_UNITS: usize = 260;

fn name(profile: &str) -> String {
    format!("our-clipboard client {profile}")
}
fn command_line(entry: &Entry) -> Result<String, &'static str> {
    let paths = [&entry.program, &entry.launch];
    // Whether variables are replaced there is not documented. The others are in no Windows path, and a
    // backslash at the end would escape the quote after it.
    let refused =
        |p: &&String| p.contains(['%', '"']) || p.contains(char::is_control) || p.ends_with('\\');
    if paths.iter().any(refused) {
        return Err(
            "Paths with % cannot be started at login on Windows. Move or rename them first.",
        );
    }
    // `enable` has none, and a value with one is not ours.
    if !paths.iter().all(|path| super::on_drive(path)) {
        return Err(super::NOT_LOCAL);
    }
    let words = background::arguments(entry).into_iter();
    let quoted = words.map(|word| {
        if paths.contains(&&word) {
            format!("\"{word}\"")
        } else {
            word
        }
    });
    let line = quoted.collect::<Vec<_>>().join(" ");
    if line.encode_utf16().count() > MAX_UNITS {
        return Err(
            "Windows starts only commands of up to 260 characters at login. Move the program or the launch file to a shorter path.",
        );
    }
    Ok(line)
}
/// The two paths in a command line of ours for this profile. Anything which is not exactly what
/// [`command_line`] makes belongs to somebody else. Windows finds the value and the directory of a
/// profile also by a name with other capitals, so that is the same profile.
fn started(line: &str, profile: &str) -> Option<Started> {
    let (program, rest) = line.strip_prefix('"')?.split_once('"')?;
    let (_, launch) = rest.split_once('"')?;
    let written = rest.split_once("--profile ")?.1.split(' ').next()?;
    if !written.eq_ignore_ascii_case(profile) {
        return None;
    }
    let entry = Entry {
        profile: written.into(),
        without_clipboard: false,
        program: program.into(),
        launch: launch.strip_suffix('"')?.into(),
    };
    (command_line(&entry).as_deref() == Ok(line)).then_some((entry.program, entry.launch))
}

#[cfg(test)]
mod tests {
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
    fn a_value_is_one_command_and_ours_only_in_exactly_this_form() {
        let program = r"C:\Program Files\a & b ^ 'c' $x (1) żółć\our-clipboard.exe";
        let launch = r"C:\Users\u v\client.json";
        let line = command_line(&entry(program, launch)).unwrap();
        assert_eq!(
            line,
            format!(r#""{program}" client autostart run --profile work --config "{launch}""#)
        );
        assert_eq!(
            started(&line, "work"),
            Some((program.into(), launch.into()))
        );
        assert_eq!(started(&line, "other"), None);
        assert!(started(&line, "Work").is_some());
        let share = line.replace(r"C:\", r"\\server\share\");
        assert_eq!(started(&share, "work"), None);
        for other in [
            "",
            "\"",
            "notepad.exe",
            &format!("{line} --more"),
            &line.replace("autostart run", "run"),
            &line.replace(" client", "  client"),
        ] {
            assert_eq!(started(other, "work"), None, "{other}");
        }
    }
    #[test]
    fn what_windows_may_change_or_cut_is_refused() {
        for odd in [
            r"C:\100%\x",
            r"C:\%TEMP%\x",
            "C:\\a\"b",
            "C:\\a\nb",
            r"C:\a\",
            r"\\server\share\x",
            r"\\?\C:\x",
            r"C:x",
            "x",
            "",
        ] {
            assert!(command_line(&entry(odd, r"C:\ok")).is_err(), "{odd:?}");
            assert!(command_line(&entry(r"C:\ok", odd)).is_err(), "{odd:?}");
        }
        let line = |rest: &str| command_line(&entry(r"C:\p", &format!(r"C:\{rest}")));
        let fixed = line("a").unwrap().len() - 1;
        // Counted in UTF-16, as Windows does.
        for letter in ["a", "ż"] {
            let fits = letter.repeat(MAX_UNITS - fixed);
            assert!(line(&fits).is_ok());
            assert!(line(&(fits + letter)).is_err());
        }
    }
}

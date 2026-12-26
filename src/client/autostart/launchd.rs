//! macOS: a launch agent of this user, which launchd reads at the next login.
use super::{Entry, Started, State, background, sealed};
use std::path::PathBuf;

fn label(profile: &str) -> String {
    format!("org.daropotter.our-clipboard.client.{profile}")
}
/// The property list. launchd cannot limit how often it restarts a job, nor how much a job writes, so
/// it does neither: it starts [`background`], which does.
fn content(entry: &Entry) -> Result<String, &'static str> {
    let command = background::arguments(entry);
    // No escape makes these valid in XML.
    let refused = |c: char| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}');
    if command.iter().any(|word| word.contains(refused)) {
        return Err("Paths with control characters cannot be written to a launch agent.");
    }
    let words: String = command
        .iter()
        .map(|word| format!("\t\t<string>{}</string>\n", escaped(word)))
        .collect();
    let (seal, label) = (sealed::SEAL, label(&entry.profile));
    Ok(sealed::seal(&format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!-- {seal} -->\n\
         <!-- `client autostart disable` removes this file. It leaves a changed one alone. -->\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>{label}</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n\
         {words}\
         \t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         \t<key>LimitLoadToSessionType</key>\n\
         \t<string>Aqua</string>\n\
         \t<key>Umask</key>\n\
         \t<integer>63</integer>\n\
         </dict>\n\
         </plist>\n"
    )))
}
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
/// The two paths in the content of an agent of ours.
fn started(content: &str) -> Option<Started> {
    let words: Vec<String> = content
        .lines()
        .filter_map(|l| l.strip_prefix("\t\t<string>")?.strip_suffix("</string>"))
        .map(|w| {
            w.replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&")
        })
        .collect();
    match &words[..] {
        [program, .., launch] => Some((program.clone(), launch.clone())),
        _ => None,
    }
}

/// The launch agents of this user.
struct Agents {
    directory: PathBuf,
}
impl Agents {
    fn of_this_user() -> Result<Self, &'static str> {
        let base = directories::BaseDirs::new().ok_or("No home directory was found.")?;
        Ok(Self {
            directory: base.home_dir().join("Library/LaunchAgents"),
        })
    }
    fn file(&self, profile: &str) -> PathBuf {
        self.directory.join(format!("{}.plist", label(profile)))
    }
    fn state(&self, profile: &str) -> Result<State, &'static str> {
        Ok(match sealed::find(&self.file(profile))? {
            sealed::Found::Nothing => State::Absent,
            sealed::Found::Foreign => State::Foreign,
            sealed::Found::Ours(content) => match started(&content) {
                Some(started) => State::On(started),
                None => State::Foreign,
            },
        })
    }
    fn enable(&self, entry: &Entry) -> Result<String, &'static str> {
        let (content, profile) = (content(entry)?, &entry.profile);
        let file = self.file(profile);
        sealed::write(&file, &content)?;
        Ok(format!(
            "The client of profile {profile} starts at the next login; nothing was started now. macOS may tell you that it was added to the login items.\nWritten to {}:\n\n{content}\n{}\nRemove it with: our-clipboard client autostart disable --profile {profile}",
            file.display(),
            place(profile)
        ))
    }
    fn disable(&self, profile: &str) -> Result<String, &'static str> {
        Ok(if sealed::remove(&self.file(profile))? {
            format!(
                "The client of profile {profile} does not start at login any more. One which runs goes on until `our-clipboard client stop --profile {profile}` or the end of the session."
            )
        } else {
            format!("Nothing started a client of profile {profile} at login.")
        })
    }
}
/// launchd is asked nothing: it reads the file at the next login.
pub(super) fn ready(entry: &Entry) -> Result<(), &'static str> {
    content(entry).map(|_| ())
}
pub(super) fn enable(entry: &Entry) -> Result<String, &'static str> {
    Agents::of_this_user()?.enable(entry)
}
pub(super) fn disable(profile: &str) -> Result<String, &'static str> {
    Agents::of_this_user()?.disable(profile)
}
pub(super) fn state(profile: &str) -> Result<State, &'static str> {
    Agents::of_this_user()?.state(profile)
}
pub(super) use background::place;

#[cfg(test)]
mod tests;

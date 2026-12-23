//! Protect a file a test wrote, the way the user documentation says to.
use std::path::Path;

#[cfg(unix)]
pub fn protect(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The `icacls` commands of docs/WINDOWS-PILOT.md.
#[cfg(windows)]
pub fn protect(path: &Path) {
    use std::process::Command;
    let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    let whoami = Command::new(system.join("whoami.exe")).output().unwrap();
    assert!(whoami.status.success());
    let user = String::from_utf8(whoami.stdout).unwrap().trim().to_owned();
    let grant = format!("{user}:F");
    // TEMPORARY CI diagnostic.
    let show = |step: &str| {
        let shown = Command::new(system.join("icacls.exe"))
            .arg(path)
            .output()
            .unwrap();
        eprintln!("DIAG {step} {}", String::from_utf8_lossy(&shown.stdout));
    };
    show("before");
    for arguments in [
        vec!["/setowner", user.as_str()],
        // Drops entries set on the file itself, which the next step would keep.
        vec!["/reset"],
        vec!["/inheritance:r", "/grant:r", grant.as_str()],
    ] {
        let done = Command::new(system.join("icacls.exe"))
            .arg(path)
            .args(&arguments)
            .output()
            .unwrap();
        assert!(
            done.status.success(),
            "icacls {arguments:?}: {}",
            String::from_utf8_lossy(&done.stdout)
        );
        show(arguments[0]);
    }
}

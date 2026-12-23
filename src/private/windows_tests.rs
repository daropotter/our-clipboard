//! Runs only on Windows, in temporary directories.
use super::{windows::set_sddl, *};
use std::{io::Write, os::windows::fs::symlink_file, process::Command};

/// A private directory inside a temporary one, which itself only inherits.
fn private() -> (tempfile::TempDir, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("private");
    create_directory(&directory).unwrap();
    (root, directory)
}
fn accepted(path: &Path) -> bool {
    is_private(path, &fs::symlink_metadata(path).unwrap())
}

#[test]
fn everything_created_here_passes() {
    let (_root, directory) = private();
    assert!(accepted(&directory));
    let file = directory.join("file");
    create_new(&file).unwrap().write_all(b"x").unwrap();
    assert!(accepted(&file));
    assert_eq!(
        create_new(&file).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    open(&file).unwrap();
    let lock = directory.join("lock");
    open_lock(&lock, true).unwrap();
    open_lock(&lock, true).unwrap();
    open_lock(&lock, false).unwrap();
    assert!(accepted(&lock));
    let temporary = temp_in(&directory).unwrap();
    let renamed = directory.join("renamed");
    temporary.persist_noclobber(&renamed).unwrap();
    assert!(accepted(&renamed));
    let nested = directory.join("a").join("b");
    create_directory_all(&nested).unwrap();
    create_directory_all(&nested).unwrap();
    assert!(accepted(&nested));
    assert_eq!(
        create_directory(&nested).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
}

#[test]
fn a_restricted_temporary_directory_passes() {
    let root = tempfile::tempdir().unwrap();
    assert!(!accepted(root.path()), "an inherited DACL was accepted");
    restrict(root.path()).unwrap();
    assert!(accepted(root.path()));
}

#[test]
fn inherited_access_is_refused() {
    let (_root, directory) = private();
    // Ordinary creation inside a private directory: the right user, not protected.
    let file = directory.join("plain");
    fs::write(&file, b"x").unwrap();
    assert!(!accepted(&file));
    assert_eq!(
        open(&file).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(open_lock(&file, false).is_err());
    assert!(open_lock(&file, true).is_err());
    let child = directory.join("child");
    fs::create_dir(&child).unwrap();
    assert!(!accepted(&child));
    // It is what a library's journal looks like, and only that check takes it.
    assert!(is_private_sidecar(&file, &fs::metadata(&file).unwrap()));
    let outside = _root.path().join("outside");
    fs::write(&outside, b"x").unwrap();
    assert!(
        !is_private_sidecar(&outside, &fs::metadata(&outside).unwrap()),
        "a sidecar with other principals was accepted"
    );
}

#[test]
fn any_other_principal_is_refused() {
    let (_root, directory) = private();
    let file = directory.join("file");
    create_new(&file).unwrap();
    // Everyone, Users, Authenticated Users, SYSTEM, Administrators, CREATOR OWNER.
    for other in ["WD", "BU", "AU", "SY", "BA", "CO"] {
        for path in [&file, &directory] {
            set_sddl(path, "O:{user}D:P(A;;FA;;;{user})").unwrap();
            assert!(windows_acl_allows(path, path.is_dir()));
            set_sddl(
                path,
                &format!("O:{{user}}D:P(A;;FA;;;{{user}})(A;;FR;;;{other})"),
            )
            .unwrap();
            assert!(!windows_acl_allows(path, path.is_dir()), "{other} accepted");
        }
        set_sddl(&directory, "O:{user}D:P(A;OICI;FA;;;{user})").unwrap();
    }
    // A denial gives nobody anything.
    set_sddl(&file, "O:{user}D:P(D;;FA;;;BG)(A;;FA;;;{user})").unwrap();
    assert!(accepted(&file));
}

#[test]
fn another_owner_is_refused() {
    let (_root, directory) = private();
    let file = directory.join("file");
    create_new(&file).unwrap();
    // The hosted runner is elevated, so it may name Administrators as owner.
    set_sddl(&file, "O:BAD:P(A;;FA;;;{user})").unwrap();
    assert!(!accepted(&file));
    assert!(open(&file).is_err());
    assert!(is_private_sidecar(&file, &fs::metadata(&file).unwrap()));
}

#[test]
fn links_and_the_wrong_type_are_refused() {
    let (root, directory) = private();
    let file = directory.join("file");
    create_new(&file).unwrap();
    assert!(!windows_acl_allows(&file, true));
    assert!(!windows_acl_allows(&directory, false));
    let link = directory.join("link");
    symlink_file(&file, &link).unwrap();
    assert!(!accepted(&link));
    assert!(open(&link).is_err());
    assert!(open_lock(&link, true).is_err());
    assert!(open_lock(&link, false).is_err());
    let junction = root.path().join("junction");
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&directory)
        .output()
        .unwrap();
    assert!(made.status.success());
    assert!(!windows_acl_allows(&junction, true));
    assert!(!accepted(&junction));
}

#[test]
fn long_paths_work() {
    let (_root, directory) = private();
    let deep = directory.join("d".repeat(120)).join("e".repeat(120));
    create_directory_all(&deep).unwrap();
    assert!(accepted(&deep));
    create_new(&deep.join("file")).unwrap();
}

//! Runs only on Windows, in temporary directories.
use super::{
    windows::{set_null_dacl, set_sddl},
    *,
};
use std::{
    io::{Read, Write},
    os::windows::fs::symlink_file,
    process::Command,
};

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
    // Everyone, Users, Authenticated Users, SYSTEM, Administrators.
    for other in ["WD", "BU", "AU", "SY", "BA"] {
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

fn token_refused(path: &Path) -> bool {
    open_token(path).is_err()
}

/// Entries as a home directory passes them on.
const HOME: &str = "O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})";

#[test]
fn an_ordinary_file_of_the_user_is_a_token_file() {
    let (_root, directory) = private();
    let own = directory.join("own");
    create_new(&own).unwrap().write_all(b"own").unwrap();
    open_token(&own).unwrap();
    // Written by another program: everything about it is inherited, and an elevated
    // process like the hosted runner leaves Administrators as its owner.
    set_sddl(&directory, HOME).unwrap();
    let file = directory.join("token");
    fs::write(&file, b"content").unwrap();
    assert!(!accepted(&file));
    let mut text = String::new();
    open_token(&file)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "content");
    for owner in ["{user}", "BA"] {
        set_sddl(&file, &format!("O:{owner}D:P(A;;FA;;;{{user}})")).unwrap();
        open_token(&file).unwrap();
    }
}

#[test]
fn a_token_file_open_to_others_is_refused() {
    let (_root, directory) = private();
    let file = directory.join("token");
    create_new(&file).unwrap();
    // Everyone, Users, Authenticated Users, Guests, all application packages.
    for other in ["WD", "BU", "AU", "BG", "AC"] {
        // Read, write, execute, change the list, take ownership.
        for right in ["FR", "FW", "FX", "WD", "WO"] {
            set_sddl(&file, "O:{user}D:P(A;;FA;;;{user})").unwrap();
            open_token(&file).unwrap();
            set_sddl(
                &file,
                &format!("O:{{user}}D:P(A;;FA;;;{{user}})(A;;{right};;;{other})"),
            )
            .unwrap();
            assert_eq!(
                open_token(&file).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "{right} for {other} accepted"
            );
        }
    }
    // The same through inheritance alone.
    set_sddl(&directory, &format!("{HOME}(A;OICI;FR;;;BU)")).unwrap();
    let inherited = directory.join("inherited");
    fs::write(&inherited, b"x").unwrap();
    assert!(token_refused(&inherited));
    // A conditional entry, which this program does not evaluate.
    set_sddl(
        &file,
        "O:{user}D:P(A;;FA;;;{user})(XA;;FR;;;WD;(Member_of {SID(BA)}))",
    )
    .unwrap();
    assert!(token_refused(&file));
}

#[test]
fn a_token_file_without_an_access_list_is_refused() {
    let (_root, directory) = private();
    let file = directory.join("token");
    create_new(&file).unwrap();
    open_token(&file).unwrap();
    set_null_dacl(&file).unwrap();
    // It can be opened; the rule refuses it.
    File::open(&file).unwrap();
    assert_eq!(
        open_token(&file).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(!accepted(&file));
}

#[test]
fn only_a_plain_file_is_a_token_file() {
    let (root, directory) = private();
    let file = directory.join("token");
    create_new(&file).unwrap();
    open_token(&file).unwrap();
    assert!(token_refused(&directory));
    let link = directory.join("link");
    symlink_file(&file, &link).unwrap();
    File::open(&link).unwrap();
    assert!(token_refused(&link));
    let junction = root.path().join("junction");
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&directory)
        .output()
        .unwrap();
    assert!(made.status.success());
    assert!(token_refused(&junction));
    assert!(token_refused(Path::new("NUL")));
    assert!(token_refused(&directory.join("missing")));
}

#[test]
fn long_paths_work() {
    let (_root, directory) = private();
    let deep = directory.join("d".repeat(120)).join("e".repeat(120));
    create_directory_all(&deep).unwrap();
    assert!(accepted(&deep));
    create_new(&deep.join("file")).unwrap();
}

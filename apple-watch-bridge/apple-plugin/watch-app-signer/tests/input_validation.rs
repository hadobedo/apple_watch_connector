// SPDX-License-Identifier: LGPL-2.1-or-later
use awc_watch_app_signer::{SignError, sign_watch_bundle};
use plist::Value;
use std::{fs, os::unix::fs::symlink, path::PathBuf};
use tempfile::{TempDir, tempdir};
fn fixture() -> (TempDir, PathBuf) {
    let temp = tempdir().unwrap();
    let app = temp.path().join("Check.app");
    fs::create_dir(&app).unwrap();
    for entry in fs::read_dir("tests/fixtures/Unsigned.app").unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), app.join(entry.file_name())).unwrap();
    }
    (temp, app)
}
#[test]
fn missing_input_does_not_rewrite_bundle() {
    let (_temp, app) = fixture();
    let before = fs::read(app.join("Info.plist")).unwrap();
    assert_eq!(
        sign_watch_bundle(&app, &[], &[1], &[1]),
        Err(SignError::InvalidInput)
    );
    assert_eq!(fs::read(app.join("Info.plist")).unwrap(), before);
}
#[test]
fn malformed_identity_is_rejected_before_any_write() {
    let (_temp, app) = fixture();
    let before = fs::read(app.join("AWCInstallCheck")).unwrap();
    assert_eq!(
        sign_watch_bundle(&app, &[1], &[1], &[1]),
        Err(SignError::InvalidIdentity)
    );
    assert_eq!(fs::read(app.join("AWCInstallCheck")).unwrap(), before);
    assert!(!app.join("_CodeSignature").exists());
}
#[test]
fn executable_cannot_escape_bundle() {
    let (temp, app) = fixture();
    let outside = temp.path().join("outside");
    fs::write(&outside, "unchanged").unwrap();
    let mut info = Value::from_file(app.join("Info.plist")).unwrap();
    info.as_dictionary_mut().unwrap().insert(
        "CFBundleExecutable".into(),
        Value::String("../outside".into()),
    );
    info.to_file_binary(app.join("Info.plist")).unwrap();
    assert_eq!(
        sign_watch_bundle(&app, &[1], &[1], &[1]),
        Err(SignError::InvalidBundle)
    );
    assert_eq!(fs::read_to_string(outside).unwrap(), "unchanged");
}
#[test]
fn symlinks_and_nested_apps_require_a_different_import_path() {
    let (_temp, app) = fixture();
    symlink("AWCInstallCheck", app.join("alias")).unwrap();
    assert_eq!(
        sign_watch_bundle(&app, &[1], &[1], &[1]),
        Err(SignError::InvalidBundle)
    );
    fs::remove_file(app.join("alias")).unwrap();
    fs::create_dir(app.join("Nested.appex")).unwrap();
    assert_eq!(
        sign_watch_bundle(&app, &[1], &[1], &[1]),
        Err(SignError::InvalidBundle)
    );
}

// SPDX-License-Identifier: LGPL-2.1-or-later
//! Test harness only: the smoke script supplies an ephemeral synthetic identity.
use awc_watch_app_signer::sign_watch_bundle;
use std::{env, fs, path::Path};
use zeroize::Zeroizing;
fn main() {
    let args: Vec<String> = env::args().collect();
    assert_eq!(
        args.len(),
        5,
        "Expected synthetic app/key/certificate/profile paths"
    );
    let key = Zeroizing::new(fs::read(&args[2]).expect("Cannot read synthetic key"));
    let cert = fs::read(&args[3]).expect("Cannot read synthetic certificate");
    let profile = fs::read(&args[4]).expect("Cannot read synthetic profile");
    match sign_watch_bundle(Path::new(&args[1]), &key, &cert, &profile) {
        Ok(()) => println!("SIGNATURE_WRITTEN_NOT_APPLE_AUTHORIZED"),
        Err(error) => {
            println!("SIGNING_REJECTED_{}", error as i32);
            std::process::exit(1);
        }
    }
}

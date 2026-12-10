# Local Mac proof provider

Proof-only JNI code from [sacca97/os-findmy-e](https://github.com/sacca97/os-findmy-e),
revision `d4d2a832baf47d1cf43d989879950ac2aec45f47`. The Java adapter retains its
upstream JNI package. GPL-2.0-only; see LICENSE and THIRD_PARTY_LICENSES. The
existing Java SRP client still performs account authentication.

Local changes replace deterministic research entropy with OS `getrandom`, bound
emulated calls to five seconds and reject calls that did not return normally.
Cargo.lock pins dependencies. `build-android.py` uses the project's Android NDK,
Bionic's pthread implementations and 16 KiB ELF page alignment.

Apple's library is **not included** in this source or APK. The worker loads only
the x86_64 CoreADI 4.19 image with SHA-256
`2eafc3c79c7f41a8afbfbeaaf23ee5dab5ad5bda55ec8e54dbc0ddf1d20ce630`,
privately installed in `no_backup/apple-auth/mac-proof/CoreADI`. Development
extracted it from Apple's official iTunes 12.8.3 installer. No third-party binary
host or remote proof service is used.

Anonymous provisioning and machine state are separate from the existing Android
provider. State is encrypted with a distinct Android Keystore key. Only the
temporary encrypted-data authorization uses this provider; preparing it does not
log into an owner account, modify Watch or establish Octagon trust.

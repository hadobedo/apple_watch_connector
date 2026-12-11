AWC offline Watch app signer prototype
=====================================

Scope
-----
This Cargo crate is built by the Apple Services plugin's Gradle build (task
buildWatchAppSigner) into libawc_watch_app_signer.so and loaded by the plugin. The
library itself has no account, network or Watch transport code. It signs one
already-extracted standalone thin arm64_32 Watch .app in a caller-owned private
staging directory.
It never authenticates, registers a device, creates/revokes a certificate, fetches
a profile, reads a key file through its library API, or installs an app.

API
---
Rust: sign_watch_bundle(app: &Path, key_pkcs8_der: &[u8], certificate_der: &[u8],
                       provisioning_profile_cms: &[u8]) -> Result<(), SignError>
JNI: static native int signBundle(String appPath, byte[] privateKeyPkcs8Der,
                                 byte[] certificateDer, byte[] provisioningProfileCms)
Class: dev.applewatchandroid.bridge.signer.WatchAppSigner
Library: libawc_watch_app_signer.so

Result 0 means SIGNATURE WRITTEN ONLY. Other codes: 1 invalid input, 2 invalid
bundle, 3 invalid/mismatched RSA identity, 4 invalid/mismatched/expired development
profile, 5 signing failed, 6 caught Rust panic. JNI emits no error text or key data.
The JNI-owned key/certificate/profile byte copies are zeroized on return; the
caller owns and must wipe the original Java arrays. RSA private components are
zeroized on drop by rsa 0.9.10. Supplied identity is PKCS#8 DER RSA; certificate is
X.509 DER; profile is CMS SignedData containing Apple's XML profile format.

One exact application-identifier profile is required. Wildcards and nested apps
or extensions are rejected; they need separate profile/entitlement mapping.
Frameworks can be signed by the upstream library. The adapter checks key/cert
matching, profile DeveloperCertificates membership, future expiry, get-task-allow,
application identifier and team identifier. It rejects symlinks, hardlinks,
traversing executable names, special files, oversized/deep trees and wrong ABI.

These checks DO NOT establish Apple profile CMS trust, certificate validity or
revocation, Watch UDID eligibility, entitlement authorization, or device developer
mode/trust. The upstream profile parser only decodes its CMS envelope. Production
provisioning must validate those separately. The caller must use an immutable
private staging copy, prevent concurrent edits, discard partial results on error,
and run package compatibility checks before installation. No arbitrary ZIP is
accepted/extracted here. Input Info.plist depth needs a bounded importer before
this signer is exposed to untrusted packages; plist's general parser has no such
limit. This is a restricted prototype, not a complete untrusted-IPA pipeline.

Pinned upstream and license
---------------------------
The iLoader Watch fork isideload f7b9f3da570edd6824c29680545e710846d07df5 pins
Dadoum/apple-crates a505b2a7c4bd5b9ecba75c17c10c3de8bdbc0f24. Its signer crate
was named apple-codesign and had no license field. This adapter instead pins
91fad87099663252dec23e4b5332a8ca979986f4, which adds LGPL-2.1-or-later metadata,
renames the crate to apple-codesign-quick and changes its CLI import. The library
implementation is identical between these revisions. No firmware implementation
was copied. The library includes public Apple WWDR G3/root certificate assets.

Primary sources:
https://github.com/Rzbck/isideload/blob/f7b9f3da570edd6824c29680545e710846d07df5/isideload/src/sideload/sign.rs
https://github.com/Dadoum/apple-crates/commit/91fad87099663252dec23e4b5332a8ca979986f4
https://github.com/Dadoum/apple-crates/blob/91fad87099663252dec23e4b5332a8ca979986f4/apple-codesign-quick/src/rustcrypto_cms.rs
https://github.com/Dadoum/apple-crates/blob/91fad87099663252dec23e4b5332a8ca979986f4/apple-codesign-quick/src/provisioning.rs
https://github.com/Dadoum/apple-crates/blob/91fad87099663252dec23e4b5332a8ca979986f4/apple-codesign-quick/Cargo.toml

This adapter uses LGPL-2.1-or-later. LICENSE-LGPL-2.1 and LICENSE-GPL-2 retain
license texts. DEPENDENCY_LICENSES.json records all locked packages' declared
licenses and repositories; Cargo.lock pins registry hashes and git source.
The included dynamic library is a separate replaceable/rebuildable artifact.
A distribution must retain notices and include/offer the corresponding library
source and rebuild/relink instructions, rather than treating this LGPL code as
MIT. This workspace must accompany a distributed artifact. Generate vendored
source using cargo vendor --locked; retain each vendored crate's notices. No
upstream source has been modified.

Build and offline checks
------------------------
Tested with Rust/cargo 1.99.1, cargo-ndk 4.1.2 and Android NDK 28.2.13676358.
Set ANDROID_NDK_HOME to your NDK installation.

  cargo test --locked
  python3 tools/synthetic_smoke.py
  cargo clippy --locked --all-targets -- -D warnings
  cargo ndk --target arm64-v8a --platform 26 \
    -o build/jniLibs build --release --locked

tools/synthetic_smoke.py uses OpenSSL and a host JDK to generate an ephemeral
self-signed RSA key and synthetic CMS profile, invokes both the Rust and host JVM
JNI entry points, and independently verifies CodeDirectory page/special hashes,
CodeResources hashes and the detached CMS signature with OpenSSL -noverify.
-noverify deliberately checks cryptography without asserting Apple CA trust.
It rejects mismatched/expired profiles and a mismatched key before any write.
The ephemeral test key is deleted with its temporary directory. Only the resulting
synthetic .app and public synthetic cert/profile remain under build/:

  build/SYNTHETIC_NOT_APPLE_AUTHORIZED.app
  build/synthetic-smoke-result.json
  build/jniLibs/arm64-v8a/libawc_watch_app_signer.so
  build/android-build-result.json
  build/android-elf.txt
  build/android-exports.txt

The Android library targets API 26, ELF64 AArch64, with 16 KiB-aligned LOAD
segments. Its only dynamic dependencies are libc.so/libdl.so; no desktop OpenSSL,
JVM, libstdc++ or libc++ library is required. The JNI symbol is exported. The
synthetic app MUST NOT be sent to Watch and is not Apple-authorized. Signing and
launching with a real Apple development identity/profile is outside these checks.

Signing an unsigned FAT Watch app
---------------------------------
tools/synthetic_smoke.py can also sign a copy of an existing unsigned Watch app.
The input is always copied first; with --thin-arm64-32 the copy's FAT main
executable is thinned to its arm64_32 slice by tools/watch_binary.py. When the
slice has no LC_CODE_SIGNATURE but at least 16 zero bytes of header padding, the
pinned upstream signer adds a 16-byte LC_CODE_SIGNATURE, updates the load-command
count/size and __LINKEDIT vmsize/filesize, and appends the seal. Without that
padding or a suitable __LINKEDIT, upstream reports
NeedsCodeSignatureAllocation; arbitrary Mach-O relayout is not supported.

  python3 -m unittest discover -s tools -p test_watch_binary.py
  python3 tools/synthetic_smoke.py \
    --source-app <path-to-unsigned>/App.app \
    --thin-arm64-32 --require-unsigned \
    --output-name App_SYNTHETIC_NOT_APPLE_AUTHORIZED.app

The tool rejects source/output overlap, follows no symlinks, and asserts
original-resource/plist and code/data preservation. The result is signed with an
ephemeral synthetic identity, is NOT_APPLE_AUTHORIZED, and is not a provisioning
or runtime-compatibility result. The JNI/Rust production API accepts only an
already-thinned standalone arm64_32 app; FAT selection is the importer's job.

AWC offline Watch app signer prototype
=====================================

Scope
-----
This standalone Cargo workspace is not wired into Bridge Gradle, an Android loader,
Companion UI, Apple account APIs or Watch transport. It signs one already-extracted
standalone thin arm64_32 Watch .app in a caller-owned private staging directory.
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
Host used: Rust/cargo 1.99.1; cargo-ndk 4.1.2; Android NDK 28.2.13676358.
All build/test child processes must inherit CPUs16-23 on this 12900K host.

  taskset -c 16-23 cargo test --locked
  taskset -c 16-23 python3 tools/synthetic_smoke.py
  taskset -c 16-23 cargo clippy --locked --all-targets -- -D warnings

  ANDROID_NDK_HOME=/opt/android-sdk/ndk/28.2.13676358 \
  ANDROID_NDK_ROOT=/opt/android-sdk/ndk/28.2.13676358 \
  ANDROID_NDK=/opt/android-sdk/ndk/28.2.13676358 \
  taskset -c 16-23 cargo ndk --target arm64-v8a --platform 26 \
    -o build/jniLibs build --release --locked

The synthetic script uses OpenSSL and a host JDK to generate an ephemeral
self-signed RSA key and synthetic CMS profile, invokes both the Rust and host JVM
JNI entry points, and independently verifies CodeDirectory page/special hashes,
CodeResources hashes and the detached CMS signature with OpenSSL -noverify.
-noverify deliberately checks cryptography without asserting Apple CA trust.
It rejects mismatched/expired profiles and a mismatched key before any write.
The private test key is deleted with its temporary directory. Only the resulting
synthetic .app and public synthetic cert/profile remain under build/.

  build/SYNTHETIC_NOT_APPLE_AUTHORIZED.app
  build/synthetic-smoke-result.json
  build/jniLibs/arm64-v8a/libawc_watch_app_signer.so
  build/android-build-result.json
  build/android-elf.txt
  build/android-exports.txt

The Android library cross-linked successfully for API26, ELF64 AArch64, with
16KiB-aligned LOAD segments. Its only dynamic dependencies are libc.so/libdl.so;
no desktop OpenSSL, JVM, libstdc++ or libc++ library is required. The JNI symbol is
exported. The parent integration check subsequently loaded and executed this exact Android
artifact on the owned OnePlus12 through a separate shell dalvikvm64 process. A
fresh ephemeral synthetic identity signed the owned fixture; independent
OpenSSL/CodeDirectory/resource checks passed after pulling the result. The
temporary helper directory/key were removed, with no Bridge restart, owner
credential access or Watch request. Signing/launching with a real Apple
development identity/profile remains unverified. The synthetic app
MUST NOT be sent to Watch and is not Apple-authorized.

Unsigned CI AWCProbe verification (2026-11-10)
---------------------------------------------
The owner-supplied CI AWCProbe.app was copied to this workspace's build directory;
its original files were not changed. The copy's FAT32 main executable was thinned
to arm64_32 using the offline tools/watch_binary.py selector. The original two
architecture records were arm64_32/V8 and arm64; the selected slice started at
16384, length99476, SHA256:
1dab74eae9d94e4c593e8551fe79e95c6725ee5bfa05ddf0290dd7bc8932cfea
The original FAT executable SHA256 was:
33c4cb07a9e242af9b0458aab7cbc151877036e5596bbc5a46266586475ee214

The slice had38 load commands,sizeofcmds3724, command end3752, and no
LC_CODE_SIGNATURE. Its first section starts at16384, leaving12632 zero bytes for
header padding. The pinned upstream signer already supports this case: it adds a
16-byte LC_CODE_SIGNATURE at3752, increments the two command-count/size fields,
updates __LINKEDIT vmsize/filesize and appends a seal at aligned offset99488.
No Rust adapter/dependency patch is needed. Without16 zero padding bytes or a
suitable __LINKEDIT, upstream still reports NeedsCodeSignatureAllocation/error;
this test does not claim arbitrary Mach-O relayout support.

Both the Rust API and host-JVM JNI signed the copied AWCProbe with a new ephemeral
self-signed RSA identity and synthetic exact-bundle CMS profile. Independent
OpenSSL cryptographic verification and two CodeDirectories/50 page-hash checks
passed. The CodeResources sealed one resource (the embedded synthetic profile);
PkgInfo is excluded by the upstream standard sealing rules and was independently
checked byte-for-byte unchanged. All original executable bytes are unchanged
except the two load-command header fields, the new16-byte command in padding,
and __LINKEDIT vmsize/filesize. Info.plist values are unchanged; the signer may
re-encode its binary plist. The original source .app manifest remains identical.
No Watch app executable was run, installed or sent to a device. The signed artifact is
NOT_APPLE_AUTHORIZED, not a provisioning or runtime-compatibility result.

Reproduce without network/account/device operations (dependencies already cached):

  taskset -c 16-23 python3 -m unittest discover -s tools -p test_watch_binary.py
  taskset -c 16-23 cargo test --offline --locked
  taskset -c 16-23 python3 tools/synthetic_smoke.py
  taskset -c 16-23 python3 tools/synthetic_smoke.py \
    --source-app <private-copy-or-original-read-only>/AWCProbe.app \
    --thin-arm64-32 --require-unsigned \
    --output-name AWCProbe_SYNTHETIC_NOT_APPLE_AUTHORIZED.app

Results:
  build/AWCProbe_SYNTHETIC_NOT_APPLE_AUTHORIZED.app
  build/AWCProbe_SYNTHETIC_NOT_APPLE_AUTHORIZED-result.json

The optional input is always copied before thinning/signing. The tool rejects
source/output overlap, follows no symlinks, and asserts original-resource/plist
and code/data preservation. The JNI/Rust production API continues to accept only
an already-thinned standalone arm64_32 app; production FAT selection remains a
separate importer responsibility. No original artifacts, Java, Gradle, UI,
provisioning, pinned dependency or license files were changed by this check.

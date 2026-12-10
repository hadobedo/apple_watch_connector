// SPDX-License-Identifier: LGPL-2.1-or-later
//! Offline signing only. This module never authenticates, provisions or installs an app.
use apple_codesign_quick::{
    BundleSigningSettings, ProvisioningProfile, RustCryptoCmsSigner, sign_bundle,
};
use der::{Decode, Encode};
use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JString},
    sys::jint,
};
use plist::Value;
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    traits::PublicKeyParts,
};
use std::{
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
    time::SystemTime,
};
use x509_cert::Certificate;
use zeroize::Zeroizing;

/// Fixed JNI result codes. Success means a signature was written, never Apple authorization.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    InvalidInput = 1,
    InvalidBundle = 2,
    InvalidIdentity = 3,
    InvalidProfile = 4,
    SigningFailed = 5,
    PanicCaught = 6,
}

/// Re-sign one standalone, thin arm64_32 Watch app in a private staging directory.
/// Identity and CMS profile are supplied in memory; no key file is created or read here.
/// The caller must validate Apple trust/provisioning and prevent concurrent directory changes.
/// Nested apps/extensions and wildcard profiles are deliberately unsupported in this prototype.
/// Signing mutates the staging copy and may leave a partial result on error; discard failed copies.
pub fn sign_watch_bundle(
    app: &Path,
    key_der: &[u8],
    certificate_der: &[u8],
    profile_cms: &[u8],
) -> Result<(), SignError> {
    if key_der.is_empty()
        || key_der.len() > 65536
        || certificate_der.is_empty()
        || certificate_der.len() > 65536
        || profile_cms.is_empty()
        || profile_cms.len() > 2 * 1024 * 1024
    {
        return Err(SignError::InvalidInput);
    }
    let bundle_id = validate_bundle(app)?;
    let private_key =
        RsaPrivateKey::from_pkcs8_der(key_der).map_err(|_| SignError::InvalidIdentity)?;
    let certificate =
        Certificate::from_der(certificate_der).map_err(|_| SignError::InvalidIdentity)?;
    let public_der = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| SignError::InvalidIdentity)?;
    let public_key =
        RsaPublicKey::from_public_key_der(&public_der).map_err(|_| SignError::InvalidIdentity)?;
    if private_key.n() != public_key.n() || private_key.e() != public_key.e() {
        return Err(SignError::InvalidIdentity);
    }
    drop(private_key); // rsa zeroizes private components on drop.
    let profile = ProvisioningProfile::parse(profile_cms).map_err(|_| SignError::InvalidProfile)?;
    let certificates = profile
        .plist()
        .get("DeveloperCertificates")
        .and_then(Value::as_array)
        .ok_or(SignError::InvalidProfile)?;
    if !certificates
        .iter()
        .any(|value| value.as_data() == Some(certificate_der))
    {
        return Err(SignError::InvalidProfile);
    }
    let expires: SystemTime = profile
        .plist()
        .get("ExpirationDate")
        .and_then(Value::as_date)
        .ok_or(SignError::InvalidProfile)?
        .into();
    if expires <= SystemTime::now()
        || profile
            .entitlements()
            .get("get-task-allow")
            .and_then(Value::as_boolean)
            != Some(true)
    {
        return Err(SignError::InvalidProfile);
    }
    let prefix = profile
        .plist()
        .get("ApplicationIdentifierPrefix")
        .and_then(Value::as_array)
        .and_then(|values| values.first())
        .and_then(Value::as_string)
        .ok_or(SignError::InvalidProfile)?;
    let expected = format!("{prefix}.{bundle_id}");
    if profile
        .entitlements()
        .get("application-identifier")
        .and_then(Value::as_string)
        != Some(expected.as_str())
        || profile
            .entitlements()
            .get("com.apple.developer.team-identifier")
            .and_then(Value::as_string)
            != Some(profile.team_id())
    {
        return Err(SignError::InvalidProfile);
    }
    let signer =
        RustCryptoCmsSigner::from_der(key_der, certificate_der, profile.certificate_chain_der())
            .map_err(|_| SignError::InvalidIdentity)?;
    let mut settings = BundleSigningSettings::new(
        profile.team_id(),
        profile.entitlements().clone(),
        Some(&signer),
    );
    settings.embedded_mobileprovision = Some(profile_cms);
    sign_bundle(app, &settings).map_err(|_| SignError::SigningFailed)
}

fn validate_bundle(app: &Path) -> Result<String, SignError> {
    let metadata = fs::symlink_metadata(app).map_err(|_| SignError::InvalidBundle)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || app.extension().and_then(|s| s.to_str()) != Some("app")
    {
        return Err(SignError::InvalidBundle);
    }
    let mut files = 0usize;
    let mut bytes = 0u64;
    validate_tree(app, 0, &mut files, &mut bytes)?;
    let info_path = app.join("Info.plist");
    if fs::metadata(&info_path)
        .map_err(|_| SignError::InvalidBundle)?
        .len()
        > 1024 * 1024
    {
        return Err(SignError::InvalidBundle);
    }
    let info = Value::from_file(info_path).map_err(|_| SignError::InvalidBundle)?;
    let info = info.as_dictionary().ok_or(SignError::InvalidBundle)?;
    let name = info
        .get("CFBundleExecutable")
        .and_then(Value::as_string)
        .ok_or(SignError::InvalidBundle)?;
    let mut components = Path::new(name).components();
    if name.is_empty()
        || name.len() > 255
        || name.contains('\\')
        || !matches!(components.next(), Some(Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(SignError::InvalidBundle);
    }
    if !info
        .get("CFBundleSupportedPlatforms")
        .and_then(Value::as_array)
        .is_some_and(|values| values.len() == 1 && values[0].as_string() == Some("WatchOS"))
    {
        return Err(SignError::InvalidBundle);
    }
    let mut header = [0u8; 12];
    fs::File::open(app.join(name))
        .and_then(|mut file| file.read_exact(&mut header))
        .map_err(|_| SignError::InvalidBundle)?;
    if header[..4] != [0xce, 0xfa, 0xed, 0xfe]
        || u32::from_le_bytes(header[4..8].try_into().unwrap()) != 0x0200000c
    {
        return Err(SignError::InvalidBundle);
    }
    let id = info
        .get("CFBundleIdentifier")
        .and_then(Value::as_string)
        .ok_or(SignError::InvalidBundle)?;
    if id.is_empty()
        || id.len() > 255
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(SignError::InvalidBundle);
    }
    Ok(id.to_owned())
}

fn validate_tree(
    path: &Path,
    depth: usize,
    files: &mut usize,
    bytes: &mut u64,
) -> Result<(), SignError> {
    if depth > 16 {
        return Err(SignError::InvalidBundle);
    }
    for entry in fs::read_dir(path).map_err(|_| SignError::InvalidBundle)? {
        let path = entry.map_err(|_| SignError::InvalidBundle)?.path();
        let meta = fs::symlink_metadata(&path).map_err(|_| SignError::InvalidBundle)?;
        *files += 1;
        if *files > 10000 || meta.file_type().is_symlink() {
            return Err(SignError::InvalidBundle);
        }
        if meta.is_dir() {
            if matches!(
                path.extension().and_then(|s| s.to_str()),
                Some("app" | "appex")
            ) {
                return Err(SignError::InvalidBundle);
            }
            validate_tree(&path, depth + 1, files, bytes)?;
        } else if meta.is_file() && meta.nlink() == 1 {
            *bytes = bytes
                .checked_add(meta.len())
                .ok_or(SignError::InvalidBundle)?;
            if *bytes > 256 * 1024 * 1024 {
                return Err(SignError::InvalidBundle);
            }
        } else {
            return Err(SignError::InvalidBundle);
        }
    }
    Ok(())
}

fn bytes(
    env: &mut JNIEnv<'_>,
    array: &JByteArray<'_>,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, SignError> {
    let length = env
        .get_array_length(array)
        .map_err(|_| SignError::InvalidInput)?;
    if length <= 0 || length as usize > max {
        return Err(SignError::InvalidInput);
    }
    Ok(Zeroizing::new(
        env.convert_byte_array(array)
            .map_err(|_| SignError::InvalidInput)?,
    ))
}

/// JNI contract only; no Java loader is integrated into the Android app yet.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_applewatchandroid_bridge_signer_WatchAppSigner_signBundle(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    app: JString<'_>,
    key: JByteArray<'_>,
    certificate: JByteArray<'_>,
    profile: JByteArray<'_>,
) -> jint {
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), SignError> {
            let path: String = env
                .get_string(&app)
                .map_err(|_| SignError::InvalidInput)?
                .into();
            if path.is_empty() || path.len() > 4096 {
                return Err(SignError::InvalidInput);
            }
            let key = bytes(&mut env, &key, 65536)?;
            let certificate = bytes(&mut env, &certificate, 65536)?;
            let profile = bytes(&mut env, &profile, 2 * 1024 * 1024)?;
            sign_watch_bundle(Path::new(&path), &key, &certificate, &profile)
        }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => error as jint,
        Err(_) => SignError::PanicCaught as jint,
    }
}

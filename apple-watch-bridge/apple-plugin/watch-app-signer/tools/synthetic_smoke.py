#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Generate an ephemeral self-signed identity; never contact Apple or touch a device."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
from verify_synthetic_signature import verify
from watch_binary import commands, compare_unsigned_code, thin_arm64_32

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source-app', type=Path, default=ROOT / 'tests/fixtures/Unsigned.app')
parser.add_argument('--thin-arm64-32', action='store_true')
parser.add_argument('--require-unsigned', action='store_true')
parser.add_argument('--output-name', default='SYNTHETIC_NOT_APPLE_AUTHORIZED.app')
args = parser.parse_args()
if Path(args.output_name).name != args.output_name or not args.output_name.endswith('.app'):
    parser.error('Output name must be a single .app name under build/')
SOURCE = args.source_app.resolve()
OUT = ROOT / 'build' / args.output_name
if SOURCE.is_relative_to(OUT) or OUT.is_relative_to(SOURCE):
    parser.error('Source and output directories must be separate')


def manifest(root):
    result = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('Synthetic fixture copy does not follow symlinks')
        if path.is_file():
            result[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


source_before = manifest(SOURCE)
original_info = plistlib.loads((SOURCE / 'Info.plist').read_bytes())
executable = original_info['CFBundleExecutable']
if Path(executable).name != executable:
    raise ValueError('Invalid source executable name')


def command(*args):
    result = subprocess.run(args, cwd=ROOT, capture_output=True)
    if result.returncode:
        raise RuntimeError(f'Offline command failed: {args[0]} (exit {result.returncode})')
    return result.stdout


command('cargo', 'build', '--locked', '--offline', '--example', 'offline_sign', '--lib')
(ROOT / 'build/jvm').mkdir(parents=True, exist_ok=True)
command('javac', '-d', str(ROOT / 'build/jvm'),
        str(ROOT / 'tests/java/dev/applewatchandroid/bridge/signer/WatchAppSigner.java'))
OUT.parent.mkdir(exist_ok=True)
if OUT.exists():
    shutil.rmtree(OUT)
shutil.copytree(SOURCE, OUT)
binary = OUT / executable
if args.thin_arm64_32:
    binary.write_bytes(thin_arm64_32(binary.read_bytes()))
unsigned = binary.read_bytes()
without_signature = not any(kind == 0x1D for kind, _, _ in commands(unsigned))
if args.require_unsigned and not without_signature:
    raise ValueError('Expected input without LC_CODE_SIGNATURE')
with tempfile.TemporaryDirectory(prefix='awc-SYNTHETIC-not-apple-') as tmp:
    tmp = Path(tmp)
    key_pem, cert_pem, key_der, cert_der = [tmp / name for name in ('key.pem', 'cert.pem', 'key.der', 'cert.der')]
    command('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-days', '1',
            '-subj', '/CN=AWC SYNTHETIC NOT APPLE AUTHORIZED', '-keyout', str(key_pem), '-out', str(cert_pem))
    command('openssl', 'pkcs8', '-topk8', '-nocrypt', '-in', str(key_pem), '-outform', 'DER', '-out', str(key_der))
    command('openssl', 'x509', '-in', str(cert_pem), '-outform', 'DER', '-out', str(cert_der))
    app_id = 'SYNTHETIC1.' + original_info['CFBundleIdentifier']
    profile = {
        'Name': 'AWC SYNTHETIC NOT APPLE AUTHORIZED',
        'UUID': '00000000-0000-4000-8000-000000000001',
        'TeamIdentifier': ['SYNTHETIC1'], 'ApplicationIdentifierPrefix': ['SYNTHETIC1'],
        'Platform': ['iOS'], 'DeveloperCertificates': [cert_der.read_bytes()],
        'ExpirationDate': datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=23),
        'Entitlements': {'application-identifier': app_id, 'com.apple.developer.team-identifier': 'SYNTHETIC1',
                         'get-task-allow': True, 'keychain-access-groups': [app_id]},
    }

    def profile_bytes(value):
        (tmp / 'profile.plist').write_bytes(plistlib.dumps(value))
        command('openssl', 'cms', '-sign', '-binary', '-nodetach', '-in', str(tmp / 'profile.plist'),
                '-signer', str(cert_pem), '-inkey', str(key_pem), '-outform', 'DER', '-out', str(tmp / 'profile.cms'))
        return tmp / 'profile.cms'

    def sign(profile_path, key=key_der):
        return subprocess.run([str(ROOT / 'target/debug/examples/offline_sign'), str(OUT), str(key),
                               str(cert_der), str(profile_path)], cwd=ROOT, capture_output=True)

    result = sign(profile_bytes(profile))
    assert result.returncode == 0, result.stdout.decode()
    command('java', '-cp', str(ROOT / 'build/jvm'), 'dev.applewatchandroid.bridge.signer.WatchAppSigner',
            str(ROOT / 'target/debug/libawc_watch_app_signer.so'), str(OUT), str(key_der), str(cert_der), str(tmp / 'profile.cms'))
    metadata = verify(OUT)
    metadata['hostJniRoundTripVerified'] = True
    if without_signature:
        metadata.update(compare_unsigned_code(unsigned, binary.read_bytes()))
    output_manifest = manifest(OUT)
    for name, digest in source_before.items():
        if name not in {'Info.plist', executable}:
            assert output_manifest[name] == digest, f'App resource changed: {name}'
    assert plistlib.loads((OUT / 'Info.plist').read_bytes()) == original_info
    assert set(output_manifest) - set(source_before) == {'embedded.mobileprovision', '_CodeSignature/CodeResources'}
    metadata.update({'sourceAppUnchanged': manifest(SOURCE) == source_before,
                     'appResourcesUnchanged': True, 'infoPlistValuesUnchanged': True,
                     'originalSignatureCommandAbsent': without_signature,
                     'inputExecutableBytes': len(unsigned),
                     'unsignedSliceSha256': hashlib.sha256(unsigned).hexdigest()})
    assert metadata['sourceAppUnchanged']
    signed_before = binary.read_bytes()
    profile['Entitlements']['application-identifier'] = 'SYNTHETIC1.wrong.bundle'
    rejected = sign(profile_bytes(profile))
    assert rejected.stdout.strip() == b'SIGNING_REJECTED_4' and binary.read_bytes() == signed_before
    profile['Entitlements']['application-identifier'] = app_id
    profile['ExpirationDate'] = datetime(2000, 1, 1)
    rejected = sign(profile_bytes(profile))
    assert rejected.stdout.strip() == b'SIGNING_REJECTED_4' and binary.read_bytes() == signed_before
    profile['ExpirationDate'] = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=23)
    command('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
            '-outform', 'DER', '-out', str(tmp / 'other-key.der'))
    # genpkey's RSA DER is PKCS#1 on some OpenSSL versions; normalize the supplied test key to PKCS#8.
    command('openssl', 'pkcs8', '-topk8', '-nocrypt', '-inform', 'DER', '-in', str(tmp / 'other-key.der'),
            '-outform', 'DER', '-out', str(tmp / 'other-pkcs8.der'))
    rejected = sign(profile_bytes(profile), tmp / 'other-pkcs8.der')
    assert rejected.stdout.strip() == b'SIGNING_REJECTED_3' and binary.read_bytes() == signed_before
    metadata.update({'profileMismatchRejectedBeforeWrite': True, 'expiredProfileRejectedBeforeWrite': True,
                     'keyCertificateMismatchRejectedBeforeWrite': True, 'appPath': str(OUT)})
assert manifest(SOURCE) == source_before
report = ROOT / 'build' / ('synthetic-smoke-result.json' if args.output_name == 'SYNTHETIC_NOT_APPLE_AUTHORIZED.app' else OUT.stem + '-result.json')
report.write_text(json.dumps(metadata, indent=2) + '\n')
print(json.dumps(metadata, sort_keys=True))

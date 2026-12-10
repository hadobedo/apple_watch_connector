#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Independent byte/hash/OpenSSL checks; explicitly not an Apple trust verifier."""
import hashlib
import json
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile


def verify(app: Path) -> dict:
    info = plistlib.loads((app / 'Info.plist').read_bytes())
    binary = (app / info['CFBundleExecutable']).read_bytes()
    assert binary[:4] == b'\xce\xfa\xed\xfe'
    command = 28
    signature = None
    for _ in range(struct.unpack_from('<I', binary, 16)[0]):
        kind, size = struct.unpack_from('<II', binary, command)
        assert size >= 8
        if kind == 0x1D:
            offset, length = struct.unpack_from('<II', binary, command + 8)
            signature = binary[offset:offset + length]
            assert len(signature) == length
        command += size
    assert signature is not None
    magic, length, count = struct.unpack_from('>III', signature)
    assert magic == 0xFADE0CC0 and length <= len(signature)
    blobs = {}
    for i in range(count):
        kind, offset = struct.unpack_from('>II', signature, 12 + i * 8)
        blob_length = struct.unpack_from('>I', signature, offset + 4)[0]
        assert offset + blob_length <= length
        blobs[kind] = signature[offset:offset + blob_length]
    directories = {k: b for k, b in blobs.items() if k == 0 or 0x1000 <= k <= 0x1005}
    assert directories and 0x10000 in blobs and 5 in blobs and 7 in blobs
    checked_pages = 0
    for directory in directories.values():
        assert struct.unpack_from('>I', directory)[0] == 0xFADE0C02
        hash_offset, _, specials, pages, limit = struct.unpack_from('>IIIII', directory, 16)
        hash_size, hash_type, _, page_shift = struct.unpack_from('4B', directory, 36)
        digest = {1: hashlib.sha1, 2: hashlib.sha256}[hash_type]
        assert hash_size == digest().digest_size
        page_size = 1 << page_shift
        assert pages == (limit + page_size - 1) // page_size
        for i in range(pages):
            expected = digest(binary[i * page_size:min((i + 1) * page_size, limit)]).digest()
            assert directory[hash_offset + i * hash_size:hash_offset + (i + 1) * hash_size] == expected
        for slot, content in {
            1: (app / 'Info.plist').read_bytes(),
            2: blobs[2],
            3: (app / '_CodeSignature/CodeResources').read_bytes(),
            5: blobs[5],
            7: blobs[7],
        }.items():
            assert slot <= specials
            assert directory[hash_offset - slot * hash_size:hash_offset - (slot - 1) * hash_size] == digest(content).digest()
        checked_pages += pages
    resources = plistlib.loads((app / '_CodeSignature/CodeResources').read_bytes())
    checked_resources = 0
    for name, entry in resources['files2'].items():
        data = (app / name).read_bytes()
        if 'hash' in entry:
            assert entry['hash'] == hashlib.sha1(data).digest()
        if 'hash2' in entry:
            assert entry['hash2'] == hashlib.sha256(data).digest()
        checked_resources += 1
    with tempfile.TemporaryDirectory(prefix='awc-synthetic-verify-') as tmp:
        tmp = Path(tmp)
        (tmp / 'directory').write_bytes(blobs[0])
        (tmp / 'cms').write_bytes(blobs[0x10000][8:])
        result = subprocess.run(['openssl', 'cms', '-verify', '-inform', 'DER', '-binary',
                                 '-in', str(tmp / 'cms'), '-content', str(tmp / 'directory'),
                                 '-noverify', '-out', str(tmp / 'verified')], capture_output=True)
        assert result.returncode == 0, 'Synthetic CMS cryptographic verification failed'
    return {'appleAuthorized': False, 'cmsSignatureVerifiedWithoutTrust': True,
            'codeDirectories': len(directories), 'pageHashesChecked': checked_pages,
            'resourceFilesChecked': checked_resources, 'arm64_32': True}


if __name__ == '__main__':
    import sys
    print(json.dumps(verify(Path(sys.argv[1])), sort_keys=True))

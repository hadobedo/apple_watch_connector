# SPDX-License-Identifier: LGPL-2.1-or-later
"""Offline test helpers for selecting and comparing a Watch arm64_32 executable."""
import struct

ARM64_32 = 0x0200000C


def thin_arm64_32(binary):
    if binary[:4] == b'\xce\xfa\xed\xfe':
        if len(binary) < 28 or struct.unpack_from('<I', binary, 4)[0] != ARM64_32:
            raise ValueError('Not a thin arm64_32 executable')
        return binary
    if len(binary) < 8 or binary[:4] != b'\xca\xfe\xba\xbe':
        raise ValueError('This offline tool accepts thin arm64_32 or big-endian FAT32 only')
    count = struct.unpack_from('>I', binary, 4)[0]
    table_end = 8 + count * 20
    if not 1 <= count <= 32 or table_end > len(binary):
        raise ValueError('Invalid FAT architecture table')
    ranges, selected = [], []
    for index in range(count):
        cpu, _, offset, size, alignment = struct.unpack_from('>5I', binary, 8 + index * 20)
        if not size or offset < table_end or offset + size > len(binary) or alignment > 31:
            raise ValueError('Invalid FAT slice extent')
        if offset % (1 << alignment):
            raise ValueError('Unaligned FAT slice')
        if any(offset < end and start < offset + size for start, end in ranges):
            raise ValueError('Overlapping FAT slices')
        ranges.append((offset, offset + size))
        if cpu == ARM64_32:
            selected.append(binary[offset:offset + size])
    if len(selected) != 1:
        raise ValueError('Exactly one arm64_32 slice is required')
    # Validate the selected slice agrees with the outer architecture record.
    return thin_arm64_32(selected[0])


def commands(binary):
    if len(binary) < 28 or binary[:4] != b'\xce\xfa\xed\xfe':
        raise ValueError('Expected a thin 32-bit Mach-O header')
    count, size = struct.unpack_from('<II', binary, 16)
    end = 28 + size
    if end > len(binary):
        raise ValueError('Load commands exceed executable')
    offset, result = 28, []
    for _ in range(count):
        if offset + 8 > end:
            raise ValueError('Truncated load command')
        kind, length = struct.unpack_from('<II', binary, offset)
        if length < 8 or offset + length > end:
            raise ValueError('Invalid load command')
        result.append((kind, offset, length))
        offset += length
    if offset != end:
        raise ValueError('Load-command size mismatch')
    return result


def compare_unsigned_code(before, after):
    """Allow only new signature command/header counts, LINKEDIT sizes and appended seal."""
    original = commands(before)
    if any(kind == 0x1D for kind, _, _ in original):
        raise ValueError('Input already has LC_CODE_SIGNATURE')
    updated = commands(after)
    assert len(updated) == len(original) + 1
    insertion = 28 + struct.unpack_from('<I', before, 20)[0]
    assert updated[-1] == (0x1D, insertion, 16)
    assert before[insertion:insertion + 16] == bytes(16)
    allowed = set(range(16, 24)) | set(range(insertion, insertion + 16))
    for kind, offset, _ in original:
        if kind == 1 and before[offset + 8:offset + 24].rstrip(b'\0') == b'__LINKEDIT':
            allowed.update(range(offset + 28, offset + 32))  # vmsize
            allowed.update(range(offset + 36, offset + 40))  # filesize
    assert len(after) > len(before)
    unexpected = [i for i, (left, right) in enumerate(zip(before, after)) if left != right and i not in allowed]
    assert not unexpected, f'Original executable bytes changed outside signature metadata at {unexpected[:4]}'
    signature_offset, signature_size = struct.unpack_from('<II', after, insertion + 8)
    assert signature_offset >= len(before) and signature_offset + signature_size == len(after)
    return {'originalCodeAndDataUnchanged': True, 'signatureCommandAdded': True,
            'loadCommandInsertionOffset': insertion, 'signatureOffset': signature_offset,
            'signatureReservationBytes': signature_size}

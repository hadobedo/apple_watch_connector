# SPDX-License-Identifier: LGPL-2.1-or-later
import struct
import unittest
from watch_binary import ARM64_32, commands, compare_unsigned_code, thin_arm64_32


def thin(cpu=ARM64_32):
    return struct.pack('<7I', 0xFEEDFACE, cpu, 1, 2, 0, 0, 0) + b'original-data'


def fat(slices):
    offset = 256
    result = bytearray(offset)
    struct.pack_into('>II', result, 0, 0xCAFEBABE, len(slices))
    for index, (cpu, data) in enumerate(slices):
        struct.pack_into('>5I', result, 8 + index * 20, cpu, 1, offset, len(data), 0)
        result.extend(data)
        offset += len(data)
    return result


class WatchBinaryTests(unittest.TestCase):
    def test_selects_exact_arm64_32_bytes_without_mutating_source(self):
        selected = thin()
        source = fat([(ARM64_32, selected), (0x0100000C, b'arm64-data')])
        before = bytes(source)
        self.assertEqual(thin_arm64_32(source), selected)
        self.assertEqual(bytes(source), before)
        self.assertEqual(thin_arm64_32(selected), selected)

    def test_missing_or_duplicate_target_is_rejected(self):
        for source in (fat([(0x0100000C, b'arm64-data')]), fat([(ARM64_32, thin()), (ARM64_32, thin())])):
            with self.assertRaises(ValueError):
                thin_arm64_32(source)

    def test_truncated_or_overlapping_slices_are_rejected(self):
        source = fat([(ARM64_32, thin()), (0x0100000C, b'arm64-data')])
        with self.assertRaises(ValueError):
            thin_arm64_32(source[:-1])
        struct.pack_into('>I', source, 8 + 20 + 8, 256)
        with self.assertRaises(ValueError):
            thin_arm64_32(source)

    def test_outer_cpu_must_match_selected_macho(self):
        with self.assertRaises(ValueError):
            thin_arm64_32(fat([(ARM64_32, thin(0x0100000C))]))

    def test_commands_reject_truncation_and_inconsistent_length(self):
        source = bytearray(thin())
        struct.pack_into('<II', source, 16, 1, 4)
        with self.assertRaises(ValueError):
            commands(source)
        source = bytearray(thin())
        struct.pack_into('<I', source, 20, 400)
        with self.assertRaises(ValueError):
            commands(source)

    def test_unsigned_comparison_allows_signature_metadata_only(self):
        before = bytearray(512)
        struct.pack_into('<7I', before, 0, 0xFEEDFACE, ARM64_32, 1, 2, 1, 56, 0)
        struct.pack_into('<II16s8I', before, 28, 1, 56, b'__LINKEDIT', 0, 512, 128, 384, 1, 1, 0, 0)
        before[128:] = bytes([42]) * 384
        after = bytearray(before) + bytes(64)
        struct.pack_into('<II', after, 16, 2, 72)
        struct.pack_into('<4I', after, 84, 0x1D, 16, 512, 64)
        struct.pack_into('<I', after, 28 + 28, 576)
        struct.pack_into('<I', after, 28 + 36, 448)
        self.assertTrue(compare_unsigned_code(before, after)['originalCodeAndDataUnchanged'])
        after[200] ^= 1
        with self.assertRaises(AssertionError):
            compare_unsigned_code(before, after)


if __name__ == '__main__':
    unittest.main()

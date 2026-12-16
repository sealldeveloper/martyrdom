import importlib.util
from pathlib import Path
import struct
import unittest

SPEC = importlib.util.spec_from_file_location("recover_wifight_masterkey", Path(__file__).parents[1] / "recover_wifight_masterkey.py")
recovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recovery)


def fixture():
    data = bytearray(1024)
    data[:4] = b"FILE"
    struct.pack_into("<HH", data, 4, 48, 3)
    struct.pack_into("<HH", data, 20, 56, 1)
    struct.pack_into("<II", data, 24, 944, 1024)
    struct.pack_into("<II", data, 56, 0x80, 880)
    struct.pack_into("<I", data, 72, 856)
    struct.pack_into("<H", data, 76, 24)
    data[80:936] = b"a" * 856
    struct.pack_into("<I", data, 936, 0xffffffff)
    # Update-sequence replacement lies INSIDE the resident payload. Raw slicing
    # would silently recover the wrong two bytes without FILE fixup restoration.
    data[48:50] = b"ZZ"
    data[50:52] = data[510:512]
    data[52:54] = data[1022:1024]
    data[510:512] = data[1022:1024] = b"ZZ"
    return data


class RecoveryTests(unittest.TestCase):
    def test_restores_fixups_inside_resident_data(self):
        item = recovery.parse_record(fixture())
        self.assertEqual(item["attributes"][0]["value"], b"a" * 856)
        self.assertEqual(item["fixupOffsets"], [510, 1022])

    def test_torn_record_rejected(self):
        data = fixture()
        data[510:512] = b"NO"
        with self.assertRaises(ValueError):
            recovery.parse_record(data)

    def test_resident_bounds_rejected(self):
        data = fixture()
        struct.pack_into("<I", data, 72, 1024)
        with self.assertRaises(ValueError):
            recovery.parse_record(data)

    def test_bad_header_and_attribute_sizes_rejected(self):
        with self.assertRaises(ValueError):
            recovery.parse_record(b"FILE")
        data = fixture()
        struct.pack_into("<I", data, 60, 0)
        with self.assertRaises(ValueError):
            recovery.parse_record(data)


if __name__ == "__main__":
    unittest.main()

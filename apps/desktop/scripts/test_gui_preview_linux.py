"""Static sanity checks for the disposable native Preview GUI evidence corpus.

These are not a replacement for running gui_preview_linux.py in a real window.
"""

import hashlib
import pathlib
import struct
import tempfile
import unittest
import zlib

import gui_preview_linux as fixture


class PreviewFixtureTests(unittest.TestCase):
    def test_native_image_dimensions_tolerate_ocr_multiplication_mark(self):
        def row(*words, x=350, y=240):
            return [(word, x + index * 20, y, 18, 15)
                    for index, word in enumerate(words)]

        for words in (("96", "×", "64", "px"), ("96x64", "px"), ("96", "64", "px")):
            self.assertTrue(fixture.image_dimensions_visible([row(*words)]))
        self.assertFalse(fixture.image_dimensions_visible([row("96", "×", "64", "px", x=100)]))
        self.assertFalse(fixture.image_dimensions_visible([row("96", "×", "64", "px", y=30)]))
        self.assertFalse(fixture.image_dimensions_visible([row("96", "×", "63", "px")]))

    def test_large_html_is_a_real_prefix_read_not_complete_preview(self):
        self.assertLess(len(fixture.HTML), fixture.MAX_HTML_BYTES)
        self.assertEqual(len(fixture.LARGE_HTML), fixture.MAX_HTML_BYTES + 123)
        self.assertTrue(fixture.LARGE_HTML.startswith(fixture.HTML))
        self.assertIn(b"<script>PREVIEW CANARY 7391</script>",
                      fixture.LARGE_HTML[:fixture.MAX_HTML_BYTES])
        self.assertNotEqual(fixture.LARGE_HTML[:fixture.MAX_HTML_BYTES], fixture.LARGE_HTML)

    def test_png_payload_has_exact_rendered_quadrants(self):
        payload = fixture.png_fixture()
        self.assertLess(len(payload), fixture.MAX_IMAGE_BYTES)
        self.assertTrue(payload.startswith(b"\x89PNG\r\n\x1a\n"))
        pos = 8
        chunks = {}
        while pos < len(payload):
            size = struct.unpack_from(">I", payload, pos)[0]
            name = payload[pos + 4:pos + 8]
            data = payload[pos + 8:pos + 8 + size]
            crc = struct.unpack_from(">I", payload, pos + 8 + size)[0]
            self.assertEqual(crc, zlib.crc32(name + data))
            self.assertNotIn(name, chunks)
            chunks[name] = data
            pos += size + 12
        self.assertEqual(pos, len(payload))
        self.assertEqual(struct.unpack_from(">II", chunks[b"IHDR"]),
                         (fixture.WIDTH, fixture.HEIGHT))
        raw = zlib.decompress(chunks[b"IDAT"])
        stride = 1 + fixture.WIDTH * 3
        self.assertEqual(len(raw), fixture.HEIGHT * stride)
        for y in range(fixture.HEIGHT):
            self.assertEqual(raw[y * stride], 0)
        for y, x, color in ((16, 24, fixture.COLORS[0]),
                            (16, 72, fixture.COLORS[1]),
                            (48, 24, fixture.COLORS[2]),
                            (48, 72, fixture.COLORS[3])):
            offset = y * stride + 1 + x * 3
            self.assertEqual(tuple(raw[offset:offset + 3]), color)

    def test_original_evidence_tampering_is_detected(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = pathlib.Path(temporary)
            original = fixture.LARGE_HTML
            (source / fixture.LARGE_HTML_NAME).write_bytes(original)
            expected = {fixture.LARGE_HTML_NAME:
                        (original, hashlib.sha256(original).hexdigest())}
            fixture.check_original(source, expected)
            (source / fixture.LARGE_HTML_NAME).write_bytes(original[:-1] + b"y")
            with self.assertRaises(AssertionError):
                fixture.check_original(source, expected)


if __name__ == "__main__":
    unittest.main()

import struct
import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

import main


class StegoTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.cover = self.dir / "cover.png"
        Image.fromarray(np.random.default_rng(1).integers(0, 256, (20, 20, 3), dtype=np.uint8)).save(self.cover)
        self.out = self.dir / "out.png"

    def test_text_and_binary_round_trip(self):
        for text in ["hello", "سلام 🌙", ""]:
            main.encode_text(self.cover, text, self.out)
            self.assertEqual(main.decode_text(self.out), text)
        secret = self.dir / "a.bin"
        secret.write_bytes(bytes(range(40)))
        main.encode_file(self.cover, secret, self.out)
        self.assertEqual(main.decode_payload(self.out), ("file", "a.bin", bytes(range(40))))

    def test_capacity_is_exact(self):
        cap = main.capacity_bytes(self.cover)
        main.encode_payload(self.cover, b"x" * cap, self.out)  # fits exactly
        self.assertEqual(main.decode_text(self.out), "x" * cap)
        with self.assertRaises(main.StegoError):
            main.encode_payload(self.cover, b"x" * (cap + 1), self.out)
        name_cap = main.capacity_bytes(self.cover, "a.bin")
        self.assertEqual(name_cap, cap - 5)
        main.encode_payload(self.cover, b"y" * name_cap, self.out, main.TYPE_FILE, "a.bin")
        with self.assertRaises(main.StegoError):
            main.encode_payload(self.cover, b"y" * (name_cap + 1), self.out, main.TYPE_FILE, "a.bin")

    def test_flipped_payload_bit_is_detected(self):
        main.encode_payload(self.cover, b"\x00\x01\x02\x03", self.out, main.TYPE_FILE, "f")
        pixels = np.asarray(Image.open(self.out)).copy()
        flat = pixels.reshape(-1)
        first_payload_bit = (main._HEADER_FIXED + 1 + 4) * 8  # header + name "f" + size
        flat[first_payload_bit] ^= 1
        Image.fromarray(pixels).save(self.out)
        with self.assertRaisesRegex(main.StegoError, "Checksum"):
            main.decode_payload(self.out)

    def test_legacy_steg2_still_decodes(self):
        packet = main.LEGACY_MAGIC + struct.pack(">BHI", main.TYPE_TEXT, 0, 2) + b"hi"
        pixels = np.asarray(Image.open(self.cover)).copy()
        flat = pixels.reshape(-1)
        bits = np.unpackbits(np.frombuffer(packet, dtype=np.uint8))
        flat[: bits.size] = (flat[: bits.size] & 0xFE) | bits
        Image.fromarray(pixels).save(self.out)
        self.assertEqual(main.decode_text(self.out), "hi")

    def test_plain_image_is_rejected(self):
        with self.assertRaises(main.StegoError):
            main.decode_payload(self.cover)


if __name__ == "__main__":
    unittest.main()

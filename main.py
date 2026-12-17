"""PNG LSB steganography for text messages and arbitrary files.

Supports:
  - Text messages (UTF-8)
  - Arbitrary files (scripts, archives, documents, etc.)

Safety rule: decoding NEVER executes anything. Recovered files are only
saved to disk at a location the user explicitly chooses.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import zlib
from pathlib import Path

import numpy as np
from PIL import Image

MAGIC = b"STEG3"          # format v3: v2 + CRC32 of the payload
LEGACY_MAGIC = b"STEG2"   # still decoded, but carries no checksum
TYPE_TEXT = 0
TYPE_FILE = 1
_HEADER_FIXED = len(MAGIC) + 1 + 2  # magic + type + namelen (size follows the name)
_OVERHEAD = _HEADER_FIXED + 4 + 4  # + payload size + CRC32
MAX_NAME_LEN = 0xFFFF
_MAX_FILE = 64 * 1024 * 1024  # refuse to embed files larger than 64 MiB


class StegoError(ValueError):
    """Raised for any encode/decode failure with a user-friendly message."""


def _bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _capacity(channel_values: int, name: str = "") -> int:
    return max(0, channel_values // 8 - _OVERHEAD - len(name.encode("utf-8")[:MAX_NAME_LEN]))


def capacity_bytes(image_path: str | Path, name: str = "") -> int:
    """Return exact payload capacity (bytes) of an RGB carrier; pass the file name for file payloads."""
    with Image.open(image_path) as image:
        width, height = image.size
    return _capacity(width * height * 3, name)


def _build_packet(payload: bytes, kind: int, name: str = "") -> bytes:
    name_bytes = name.encode("utf-8")[:MAX_NAME_LEN]
    if len(payload) > 0xFFFFFFFF:
        raise StegoError("Payload is too large to embed.")
    return (MAGIC + struct.pack(">BH", kind, len(name_bytes))
            + name_bytes + struct.pack(">I", len(payload)) + payload
            + struct.pack(">I", zlib.crc32(payload)))


def encode_payload(
    image_path: str | Path,
    payload: bytes,
    output_path: str | Path,
    kind: int = TYPE_TEXT,
    name: str = "",
) -> Path:
    """Embed raw bytes into RGB channel LSBs and save a lossless PNG."""
    pixels = _embed(image_path, payload, kind, name)
    output = Path(output_path).with_suffix(".png")
    Image.fromarray(pixels, "RGB").save(output, format="PNG")
    return output


def encode_to_png_bytes(image_source, payload: bytes, kind: int = TYPE_TEXT,
                        name: str = "") -> bytes:
    """Same as encode_payload but works on a path/file-like and returns PNG bytes."""
    import io
    buffer = io.BytesIO()
    Image.fromarray(_embed(image_source, payload, kind, name), "RGB").save(buffer, format="PNG")
    return buffer.getvalue()


def _embed(image_path, payload: bytes, kind: int, name: str) -> np.ndarray:
    packet = _build_packet(payload, kind, name)
    required_bits = len(packet) * 8
    with Image.open(image_path) as source:
        image = source.convert("RGB")
    pixels = np.asarray(image, dtype=np.uint8).copy()
    flat = pixels.reshape(-1)
    if required_bits > flat.size:
        raise StegoError(
            f"Payload needs {len(payload):,} bytes, but this image holds "
            f"only {_capacity(flat.size, name):,} bytes."
        )
    packet_bits = _bits(packet)
    flat[:required_bits] = (flat[:required_bits] & 0xFE) | packet_bits
    return pixels


def encode_text(image_path: str | Path, message: str, output_path: str | Path) -> Path:
    """Embed a UTF-8 text message."""
    return encode_payload(image_path, message.encode("utf-8"), output_path,
                          kind=TYPE_TEXT)


def encode_file(image_path: str | Path, file_path: str | Path, output_path: str | Path) -> Path:
    """Embed an arbitrary file (script, archive, document, ...)."""
    source = Path(file_path)
    if not source.is_file():
        raise StegoError(f"Not a file: {source}")
    data = source.read_bytes()
    if len(data) > _MAX_FILE:
        raise StegoError(f"File is too large to embed ({len(data):,} bytes, max {_MAX_FILE:,}).")
    return encode_payload(image_path, data, output_path,
                          kind=TYPE_FILE, name=source.name)


def _read_packet(image_path: str | Path) -> tuple[int, str, bytes]:
    """Parse and validate a hidden packet from an encoded PNG."""
    with Image.open(image_path) as source:
        pixels = np.asarray(source.convert("RGB"), dtype=np.uint8)
    flat = pixels.reshape(-1)
    if flat.size < _HEADER_FIXED * 8:
        raise StegoError("Image is too small to contain a steganography header.")
    header = np.packbits(flat[:_HEADER_FIXED * 8] & 1).tobytes()
    magic = header[: len(MAGIC)]
    if magic not in (MAGIC, LEGACY_MAGIC):
        raise StegoError(
            "No supported hidden message was found, or the image was altered."
        )
    kind, name_len = struct.unpack(">BH", header[len(MAGIC):_HEADER_FIXED])
    if kind not in (TYPE_TEXT, TYPE_FILE):
        raise StegoError("Unknown payload type; the image may be corrupted.")
    name_end = _HEADER_FIXED + name_len
    size_end = name_end + 4
    total_bits = size_end * 8
    if total_bits > flat.size:
        raise StegoError("The hidden payload is incomplete or the image was altered.")
    raw = np.packbits(flat[_HEADER_FIXED * 8:name_end * 8] & 1).tobytes()
    name = raw.decode("utf-8", errors="replace")
    size = struct.unpack(">I", np.packbits(flat[name_end * 8:size_end * 8] & 1).tobytes())[0]
    payload_end = size_end + size
    end = payload_end + (4 if magic == MAGIC else 0)
    if end * 8 > flat.size:
        raise StegoError("The hidden payload is incomplete or the image was altered.")
    payload = np.packbits(flat[size_end * 8:payload_end * 8] & 1).tobytes()
    if magic == MAGIC:
        crc = struct.unpack(">I", np.packbits(flat[payload_end * 8:end * 8] & 1).tobytes())[0]
        if crc != zlib.crc32(payload):
            raise StegoError("Checksum mismatch; the hidden data was altered or corrupted.")
    return kind, name, payload


def decode_payload(image_path: str | Path) -> tuple[str, str, bytes]:
    """Decode an image. Returns (kind, name, data) where kind is 'text' or 'file'.

    Integrity checks: header/length validation, a CRC32 over the payload
    (detects accidental corruption, not deliberate tampering: it is not a
    signature), and UTF-8 validation for text. Legacy STEG2 images carry no
    CRC, so only the length checks apply to them.
    """
    kind, name, payload = _read_packet(image_path)
    if kind == TYPE_TEXT:
        try:
            payload.decode("utf-8")
        except UnicodeDecodeError as error:
            raise StegoError("The hidden text is corrupted or not valid UTF-8.") from error
        return "text", "", payload
    return "file", name, payload


def decode_text(image_path: str | Path) -> str:
    """Extract a text message; reject file payloads and altered images."""
    kind, _, payload = decode_payload(image_path)
    if kind != "text":
        raise StegoError("This image hides a file, not a text message.")
    return payload.decode("utf-8")


# Backwards-compatible names for simple callers.
def encode(img_path: str, message: str, delimiter: str = "", output_file: str = "output") -> None:
    del delimiter
    encode_text(img_path, message, output_file)


def decode(encoded_image_path: str, delimiter: str = "") -> str:
    del delimiter
    return decode_text(encoded_image_path)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hide or recover text/files in a lossless PNG."
    )
    parser.add_argument("method", choices=("encode", "decode"))
    parser.add_argument("image", help="Carrier image (encode) or encoded PNG (decode)")
    parser.add_argument("--message", help="Text to embed (required for text encode)")
    parser.add_argument("--file", help="File to embed instead of a message")
    parser.add_argument("--output", help="Encode: output PNG (default encoded.png). "
                        "Decode: file or folder to save the result in")
    args = parser.parse_args()
    if args.method == "encode":
        output = args.output or "encoded.png"
        if args.file:
            print(encode_file(args.image, args.file, output))
        else:
            if args.message is None:
                parser.error("--message or --file is required for encode")
            print(encode_text(args.image, args.message, output))
    else:
        kind, name, data = decode_payload(args.image)
        if kind == "text" and not args.output:
            print(data.decode("utf-8"))
            return
        destination = Path(args.output) if args.output else Path.cwd()
        if destination.is_dir() or (args.output or "").endswith(("/", "\\")):
            default = "message.txt" if kind == "text" else "recovered.bin"
            destination /= Path(name).name or default
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()[:16]
        print(f"Saved {len(data):,} bytes to {destination} (sha256:{sha})")


if __name__ == "__main__":
    main()

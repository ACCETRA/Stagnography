# Steganography Studio

Hide a text message or any file inside an image, then get it back later.
The payload is written into the least significant bit (LSB) of each RGB
channel, and the result is saved as a lossless PNG that looks the same as the
original.

It comes with a **Streamlit web app** and a **command-line tool**. Both use
the same encoder in [main.py](main.py).

> Semester 7 Information Security project.

## Features

- Hide UTF-8 text or any file (PDF, ZIP, script, media, …) up to 64 MiB.
- The carrier can be PNG, JPG, BMP, GIF, WEBP or TIFF. The output is always PNG.
- Shows how much the image can hold, and how much of that the payload uses, before encoding.
- Hidden files keep their original filename, and the app shows a SHA-256 hash for checking them.
- Decoding checks the data and tells you if the image was altered or holds no payload.
- **Decoding never runs anything.** Text is displayed, and files are only saved or offered for download.

## Quick start

Requires Python 3.10 or newer.

```powershell
git clone https://github.com/ACCETRA/steganography-studio.git
cd steganography-studio
py -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m streamlit run app.py
```

On macOS or Linux, use `python3 -m venv .venv` and `.venv/bin/python` instead.

The app opens in your browser:

- **Hide data**: upload a carrier image, type a message or pick a file, click
  **Encode**, then download `encoded.png`.
- **Reveal data**: upload an encoded PNG and click **Decode** to read the text
  or download the hidden file.

## Command line

```powershell
# Hide text
python main.py encode carrier.png --message "Semester project demo" --output encoded.png

# Hide a file
python main.py encode carrier.png --file document.pdf --output encoded.png

# Reveal: text is printed, a file is saved under its original name in the current folder
python main.py decode encoded.png

# Reveal into a file path you choose
python main.py decode encoded.png --output D:\results\message.txt

# Reveal into a folder (created if missing), keeping the original filename
python main.py decode encoded.png --output D:\results\
```

| Option      | encode                                   | decode                                   |
|-------------|------------------------------------------|------------------------------------------|
| `--message` | Text to hide                             | —                                        |
| `--file`    | File to hide (used instead of `--message`) | —                                      |
| `--output`  | Output PNG (default `encoded.png`)       | File or folder to save the result in     |

## How it works

The payload is wrapped in a small packet, and the packet's bits replace the
lowest bit of each R, G and B value, starting at the top-left pixel:

```
"STEG3" | type (1 B) | name length (2 B) | filename | payload size (4 B) | payload | CRC32 (4 B)
```

- `type` is `0` for text and `1` for a file.
- Changing only the lowest bit moves each colour value by at most 1, which the
  eye cannot see.
- Capacity is exactly `width × height × 3 ÷ 8 − 16` bytes, minus the
  filename length for file payloads. For example, a 1920×1080 image holds
  about 760 KB.

When decoding, the header is read first. The magic bytes, payload type and
lengths are checked against the image size, and the payload's CRC32 must
match, before any data is returned. The CRC catches accidental corruption; it
is not a signature and does not stop deliberate tampering. Images made by the
older `STEG2` format still decode, but without the CRC check.

Run the tests with `python -m unittest tests/test_main.py`.

## Limitations

- **Share the PNG unchanged.** Saving as JPEG, taking a screenshot, cropping,
  resizing or compressing the image destroys the hidden bits.
- Messaging apps and social media usually recompress images. Send the PNG as a
  file or document attachment instead.
- This is plain LSB steganography with no encryption. Anyone who runs this tool
  on the image can read the payload, and statistical steganalysis can detect
  it. Encrypt sensitive data before hiding it.

## Project structure

| File               | Purpose                                         |
|--------------------|-------------------------------------------------|
| `main.py`          | Encoder, decoder and CLI                        |
| `app.py`           | Streamlit web interface                         |
| `requirements.txt` | Dependencies: NumPy, Pillow, Streamlit          |

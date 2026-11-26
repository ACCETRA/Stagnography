"""Streamlit UI for PNG LSB steganography. Run: streamlit run app.py

Hide text or ANY file inside ANY common image (PNG, JPG, BMP, GIF, WEBP, TIFF...).
The output is always a lossless PNG. Decoding never executes anything.
"""

from __future__ import annotations

import hashlib
import io
from pathlib import PurePath

import streamlit as st
from PIL import Image

from main import (TYPE_FILE, TYPE_TEXT, StegoError, decode_payload,
                  encode_to_png_bytes, _HEADER_FIXED)

IMAGE_TYPES = ["png", "jpg", "jpeg", "bmp", "gif", "webp", "tif", "tiff"]
MAX_FILE = 64 * 1024 * 1024

st.set_page_config(page_title="Steganography Studio", page_icon=":material/visibility_off:", layout="wide")
st.markdown(
    '<h1 style="display:flex;align-items:center;gap:.6rem">'
    '<svg xmlns="http://www.w3.org/2000/svg" width="38" height="38" viewBox="0 0 24 24" '
    'fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
    'stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/>'
    '<circle cx="9" cy="10" r="1.7"/><path d="m21 16-5-5-8 9"/></svg>'
    'Steganography Studio</h1>',
    unsafe_allow_html=True)
st.caption("Hide text or any file inside an image using LSB encoding, then recover it later.")


def human(n: int) -> str:
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:,.1f} GB"


def load_preview(data: bytes):
    image = Image.open(io.BytesIO(data))
    capacity = max(0, image.size[0] * image.size[1] * 3 // 8 - _HEADER_FIXED - 16)
    return image, capacity


tab_hide, tab_reveal = st.tabs([":material/lock: Hide data", ":material/lock_open: Reveal data"])

with tab_hide:
    left, right = st.columns(2, gap="large")
    with left:
        st.subheader("1. Carrier image")
        cover = st.file_uploader("Upload an image", type=IMAGE_TYPES, key="cover")
        capacity = 0
        cover_bytes = None
        if cover:
            cover_bytes = cover.getvalue()
            try:
                image, capacity = load_preview(cover_bytes)
                st.image(image, caption=f"{image.size[0]}×{image.size[1]} px", use_container_width=True)
                st.info(f"Capacity: **{human(capacity)}**")
            except Exception:
                st.error("Could not read this image.")
                cover_bytes = None

    with right:
        st.subheader("2. Secret payload")
        mode = st.radio("Payload type", ["Text message", "Any file"], horizontal=True)
        payload, kind, name = b"", TYPE_TEXT, ""
        if mode == "Text message":
            text = st.text_area("Message", height=200, placeholder="Type your secret message...")
            payload = text.encode("utf-8")
        else:
            secret = st.file_uploader("Upload any file (documents, archives, scripts, media...)",
                                      key="secret")
            if secret:
                payload, kind = secret.getvalue(), TYPE_FILE
                name = PurePath(secret.name).name
        if payload:
            st.write(f"Payload size: **{human(len(payload))}**")
            if capacity:
                st.progress(min(1.0, len(payload) / capacity),
                            text=f"{len(payload) / capacity:.0%} of capacity used")

        ready = bool(cover_bytes and payload)
        if st.button("Encode", type="primary", icon=":material/enhanced_encryption:", disabled=not ready, use_container_width=True):
            try:
                if len(payload) > MAX_FILE:
                    raise StegoError("File is too large to embed (max 64 MiB).")
                with st.spinner("Embedding..."):
                    st.session_state["encoded"] = encode_to_png_bytes(
                        io.BytesIO(cover_bytes), payload, kind, name)
                st.success("Payload hidden successfully.")
            except StegoError as error:
                st.session_state.pop("encoded", None)
                st.error(str(error))
        if "encoded" in st.session_state and ready:
            st.image(st.session_state["encoded"], caption="Encoded image", use_container_width=True)
            st.download_button("Download encoded PNG", st.session_state["encoded"], icon=":material/download:",
                               file_name="encoded.png", mime="image/png",
                               use_container_width=True)
            st.caption("Share the PNG as-is (e.g. as a file/document). Re-compression "
                       "by messengers or social media destroys the hidden data.")

with tab_reveal:
    st.subheader("Upload an encoded PNG")
    stego = st.file_uploader("Encoded image", type=["png", "bmp", "tif", "tiff"], key="stego")
    if stego:
        st.image(stego, width=320)
        if st.button("Decode", type="primary", icon=":material/key:"):
            try:
                st.session_state["decoded"] = decode_payload(io.BytesIO(stego.getvalue()))
            except StegoError as error:
                st.session_state.pop("decoded", None)
                st.error(str(error))
            except Exception:
                st.session_state.pop("decoded", None)
                st.error("Could not read this image.")
        if "decoded" in st.session_state:
            kind_name, fname, data = st.session_state["decoded"]
            if kind_name == "text":
                st.success("Hidden text message found:")
                st.text_area("Message", data.decode("utf-8"), height=200)
            else:
                safe = PurePath(fname).name or "recovered.bin"
                st.success(f"Hidden file found: **{safe}** ({human(len(data))})")
                st.code(f"SHA-256: {hashlib.sha256(data).hexdigest()}")
                st.download_button("Download recovered file", data, icon=":material/download:", file_name=safe,
                                   use_container_width=True)
                st.warning("The file was NOT executed. Verify it before opening.")

"""Shared helpers and builders for the PureSweep test-suite.

Everything here is deterministic and offline.  Audio/video fixtures live in
``tests/fixtures``; image and synthetic containers are built in memory so the
tests can cover metadata formats that Pillow does not write itself.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIXTURES = Path(__file__).resolve().parent / "fixtures"

import pytest  # noqa: E402
from PIL import Image, ImageCms  # noqa: E402

from puresweep.engine import clean_bytes, inspect_bytes  # noqa: E402
from puresweep.formats import detect_format  # noqa: E402

# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def fixture_path(name: str) -> Path:
    return FIXTURES / name


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_file(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def clean_and_verify(data: bytes, **options) -> tuple[bytes, object, object]:
    """Clean *data* through the engine and assert the post-verification basics."""
    result = clean_bytes(data, **options)
    assert result.post.supported, result.post.error
    assert result.post.metadata_count == 0, [f.to_dict() for f in result.post.removed]
    return result.data, result.inspection, result.post


def has_ffmpeg() -> bool:
    return shutil.which("ffmpeg") is not None and shutil.which("ffprobe") is not None


requires_ffmpeg = pytest.mark.skipif(not has_ffmpeg(), reason="FFmpeg/ffprobe are not installed")


def ffmpeg_decode_hash(path: Path | str, stream: str = "0:a:0") -> str:
    """Decode one stream with FFmpeg and return its MD5 hash."""
    exe = shutil.which("ffmpeg")
    assert exe, "ffmpeg missing"
    proc = subprocess.run(
        [exe, "-hide_banner", "-loglevel", "error", "-i", str(path),
         "-map", stream, "-f", "hash", "-hash", "md5", "-"],
        capture_output=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    out = proc.stdout.decode("ascii", "replace").strip()
    assert out.startswith("MD5="), out
    return out


def ffmpeg_make(args: list[str], out: Path) -> bool:
    exe = shutil.which("ffmpeg")
    if not exe:
        return False
    cmd = [exe, "-hide_banner", "-loglevel", "error", "-y", *args, str(out)]
    proc = subprocess.run(cmd, capture_output=True, timeout=120)
    return proc.returncode == 0 and out.exists()


def ffprobe_tag_text(path: Path | str) -> str:
    exe = shutil.which("ffprobe")
    assert exe, "ffprobe missing"
    proc = subprocess.run(
        [exe, "-v", "error", "-show_entries", "format_tags:stream_tags", "-of", "json", str(path)],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


# ---------------------------------------------------------------------------
# ICC profile and EXIF / XMP payloads
# ---------------------------------------------------------------------------

def get_icc_profile() -> bytes:
    return ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()


def exif_blob(
    *,
    orientation: int | None = 6,
    make: str = "PureCamera",
    model: str = "SweepCam 9000",
    software: str = "TestSoftware 1.2",
    artist: str = "Secret Photographer",
    description: str = "Private photo description",
    gps: bool = True,
) -> bytes:
    """A realistic EXIF blob (with ``Exif\\0\\0`` prefix) built by Pillow."""
    ex = Image.Exif()
    if orientation is not None:
        ex[0x0112] = orientation
    ex[0x010F] = make
    ex[0x0110] = model
    ex[0x0131] = software
    ex[0x013B] = artist
    ex[0x010E] = description
    ex[0x0132] = "2024:05:06 07:08:09"
    ex[0x8298] = "Copyright Secret Photographer"
    if gps:
        g = ex.get_ifd(0x8825)
        g[1] = "N"
        g[2] = (40.0, 30.0, 0.0)
        g[3] = "W"
        g[4] = (74.0, 0.0, 0.0)
        g[5] = 0
        g[6] = 12.5
    return ex.tobytes()


def xmp_packet() -> bytes:
    text = """<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/"
    xmlns:Iptc4xmpExt="http://iptc.org/std/Iptc4xmpExt/2008-02-29/"
    xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"
    xmp:CreatorTool="Midjourney v6"
    photoshop:City="Paris"
    photoshop:Country="France"
    Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
    xmpMM:DocumentID="uuid:11111111-2222-3333-4444-555555555555">
   <dc:creator><rdf:Seq><rdf:li>Secret Author</rdf:li></rdf:Seq></dc:creator>
   <dc:description><rdf:Alt><rdf:li xml:lang="x-default">Secret prompt: cyberpunk city at dusk, Stable Diffusion</rdf:li></rdf:Alt></dc:description>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"""
    return text.encode("utf-8")


def flac_picture_block(
    *, pic_type: int = 3, mime: str = "image/png", desc: str = "Front cover secret",
    data: bytes = b"\x89PNG\r\n\x1a\nFAKECOVERDATA", width: int = 32, height: int = 32,
) -> bytes:
    mime_b = mime.encode("ascii")
    desc_b = desc.encode("utf-8")
    return (
        struct.pack(">I", pic_type)
        + struct.pack(">I", len(mime_b)) + mime_b
        + struct.pack(">I", len(desc_b)) + desc_b
        + struct.pack(">IIII", width, height, 24, 0)  # width, height, depth, colours
        + struct.pack(">I", len(data)) + data
    )


# ---------------------------------------------------------------------------
# Image builders
# ---------------------------------------------------------------------------

def gradient_image(size: tuple[int, int] = (64, 48), mode: str = "RGB") -> Image.Image:
    w, h = size
    im = Image.new("RGB", size)
    px = im.load()
    for y in range(h):
        for x in range(w):
            px[x, y] = ((x * 7 + y * 3) % 256, (x * 5 + 40) % 256, (y * 9 + 90) % 256)
    if mode == "RGBA":
        im = im.convert("RGBA")
        alpha = im.getchannel("A")
        for y in range(h):
            for x in range(w):
                alpha.putpixel((x, y), 80 + ((x * 3 + y * 5) % 176))
        im.putalpha(alpha)
    return im


# --- JPEG ------------------------------------------------------------------

def _jpeg_seg(marker: int, payload: bytes) -> bytes:
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload


def _jpeg_emit(seg, payload: bytes | None = None) -> bytes:
    p = seg.payload if payload is None else payload
    out = _jpeg_seg(seg.marker, p)
    if seg.marker == 0xDA and seg.entropy is not None:
        out += seg.entropy
    return out


def make_jpeg(*, metadata: bool = True, icc: bool = True, orientation: int | None = 6,
              trailing: bool = True) -> bytes:
    """A JPEG with EXIF, GPS, XMP, C2PA, IPTC, comments, vendor data and an ICC profile."""
    from puresweep.formats.jpeg import clean_jpeg, parse_jpeg

    img = gradient_image()
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=88, subsampling=2)
    base = clean_jpeg(buf.getvalue())  # baseline with neutral JFIF and original scan data
    segments, _ = parse_jpeg(base)
    out = bytearray(b"\xff\xd8")
    inject = b""
    if metadata:
        tiff = exif_blob(orientation=orientation)
        xmp = xmp_packet()
        ext_guid = bytes.fromhex("00112233445566778899aabbccddeeff")
        ext_body = ext_guid + struct.pack(">II", 300, 0) + b"<x:xmpmeta>Extended prompt: Midjourney</x:xmpmeta>"
        c2pa = b"JP\x00\x00\x00\x00\x00\x00\x00\x0cjumbc2pa" + b"c2pa manifest trainedAlgorithmicMedia prompt: secret workflow"
        inject += _jpeg_seg(0xE0, b"JFXX\x00\x10" + b"\xff\xd8THUMBNAIL\xff\xd9")
        if orientation is not None:
            inject += _jpeg_seg(0xE1, b"Exif\x00\x00" + tiff[6:])
        inject += _jpeg_seg(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + xmp)
        inject += _jpeg_seg(0xE1, b"http://ns.adobe.com/xmp/extension/\x00" + ext_body)
        if icc:
            inject += _jpeg_seg(0xE2, b"ICC_PROFILE\x00\x01\x01" + get_icc_profile())
        inject += _jpeg_seg(0xE2, b"MPF\x00\x00secret vendor mpf data")
        inject += _jpeg_seg(0xEB, c2pa)
        inject += _jpeg_seg(0xEC, b"Ducky\x00secret app12 payload")
        inject += _jpeg_seg(0xED, b"Photoshop 3.0\x008BIM\x04\x04\x00\x00\x00\x00\x00\x0cSecret IPTC")
        inject += _jpeg_seg(0xEF, b"Vendor APP15 payload: Secret Author")
        inject += _jpeg_seg(0xFE, b"Secret JPEG comment from camera")
    custom_jfif = b"JFIF\x00\x01\x02\x01" + struct.pack(">HH", 300, 300) + bytes([2, 2]) + bytes(range(12))
    for i, seg in enumerate(segments):
        if i == 0 and metadata:
            out.extend(_jpeg_emit(seg, custom_jfif))
            out.extend(inject)
        elif i == 0:
            out.extend(_jpeg_emit(seg))
            out.extend(inject)
        else:
            out.extend(_jpeg_emit(seg))
    out.extend(b"\xff\xd9")
    if trailing:
        out.extend(b"TRAILING-JPEG-JUNK\x00\x01\x02")
    return bytes(out)


# --- PNG -------------------------------------------------------------------

def _png_chunk(typ: bytes, payload: bytes) -> bytes:
    return (
        len(payload).to_bytes(4, "big") + typ + payload
        + (zlib.crc32(typ + payload) & 0xFFFFFFFF).to_bytes(4, "big")
    )


def _pillow_png(*, apng: bool = False, icc: bytes | None = None) -> bytes:
    img = gradient_image(mode="RGBA" if apng else "RGB")
    buf = io.BytesIO()
    if apng:
        frame2 = gradient_image(mode="RGBA").transpose(Image.Transpose.FLIP_LEFT_RIGHT)
        img.save(buf, "PNG", save_all=True, append_images=[frame2], duration=80, loop=0)
    else:
        img.save(buf, "PNG")
    return buf.getvalue()


def make_png(*, metadata: bool = True, icc: bool = True, orientation: int | None = 6,
             apng: bool = False, critical: bool = False, trailing: bool = False) -> bytes:
    from puresweep.formats.png import PNG_SIG, parse_png

    base = _pillow_png(apng=apng)
    chunks, _ = parse_png(base)
    inject = b""
    if metadata:
        if icc:
            inject += _png_chunk(b"iCCP", b"sRGB IEC61966-2.1\x00\x00" + zlib.compress(get_icc_profile()))
        if orientation is not None:
            inject += _png_chunk(b"eXIf", exif_blob(orientation=orientation)[6:])
        inject += _png_chunk(b"tEXt", b"Comment\x00Secret PNG comment from camera")
        inject += _png_chunk(b"tEXt", b"parameters\x00masterpiece, prompt: futuristic city, Negative prompt: blurry, Steps: 20, Sampler: Euler, CFG scale: 7, Model: stable-diffusion-xl")
        inject += _png_chunk(b"tEXt", b"Software\x00Midjourney v6")
        inject += _png_chunk(b"zTXt", b"Description\x00\x00" + zlib.compress(b"Secret compressed description: ComfyUI workflow prompt"))
        inject += _png_chunk(b"iTXt", b"Comment\x00\x00\x00\x00\x00Secret UTF-8 comment \xe2\x98\x95 with Stable Diffusion prompt")
        inject += _png_chunk(b"tIME", struct.pack(">HBBBBB", 2024, 5, 6, 7, 8, 9))
        inject += _png_chunk(b"pHYs", struct.pack(">IIB", 2835, 2835, 1))
        inject += _png_chunk(b"caBX", b"jumbc2pa" + b"c2pa trainedAlgorithmicMedia prompt: secret workflow" + b"\x00" * 16)
        inject += _png_chunk(b"prVt", b"VENDORsecret private ancillary chunk")
    if critical:
        inject += _png_chunk(b"CrIT", b"unknown critical chunk payload")
    out = bytearray(PNG_SIG)
    injected = False
    for c in chunks:
        if c.type == b"IDAT" and not injected:
            out.extend(inject)
            injected = True
        out.extend(base[c.start:c.end])
    if trailing:
        out.extend(b"TRAILING-PNG-JUNK")
    return bytes(out)


# --- WebP ------------------------------------------------------------------

def _riff_chunk(fourcc: bytes, payload: bytes) -> bytes:
    assert len(fourcc) == 4
    out = fourcc + struct.pack("<I", len(payload)) + payload
    if len(payload) & 1:
        out += b"\x00"
    return out


def _riff_webp(chunks: list[tuple[bytes, bytes]]) -> bytes:
    body = b"WEBP" + b"".join(_riff_chunk(f, p) for f, p in chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _pillow_webp_chunks(*, lossless: bool = False, mode: str = "RGB") -> list[tuple[bytes, bytes]]:
    from puresweep.formats.webp import _parse

    img = gradient_image(mode=mode)
    buf = io.BytesIO()
    img.save(buf, "WEBP", quality=82, lossless=lossless)
    chunks, _, _ = _parse(buf.getvalue())
    return [(c.fourcc, c.payload) for c in chunks]


def make_rich_webp(*, icc: bool = True, orientation: int | None = 6, metadata: bool = True) -> bytes:
    """Lossy VP8 WebP with VP8X, ICC, EXIF, XMP, C2PA and an unknown chunk."""
    chunks = _pillow_webp_chunks(lossless=False, mode="RGB")
    image = next(p for f, p in chunks if f in (b"VP8 ", b"VP8L"))
    w, h = 64, 48
    flags = 0x20 | 0x08 | 0x04
    vp8x = bytes([flags, 0, 0, 0]) + (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little")
    out: list[tuple[bytes, bytes]] = [(b"VP8X", vp8x)]
    if icc:
        out.append((b"ICCP", get_icc_profile()))
    out.append((b"VP8 ", image))
    if metadata:
        if orientation is not None:
            out.append((b"EXIF", exif_blob(orientation=orientation)[6:]))
        out.append((b"XMP ", xmp_packet()))
        out.append((b"C2PA", b"jumbc2pa" + b"c2pa trainedAlgorithmicMedia prompt: secret workflow" + b"\x00" * 12))
        out.append((b"ZZZZ", b"vendor secret chunk"))
    return _riff_webp(out)


def make_plain_webp(
    *, lossless: bool = False, mode: str = "RGB", orientation: int | None = 6,
    xmp: bool = False, c2pa: bool = False, icc: bool = False, unknown: bool = False,
) -> bytes:
    """WebP with no VP8X chunk, plus optional raw metadata chunks appended."""
    chunks = _pillow_webp_chunks(lossless=lossless, mode=mode)
    out = list(chunks)
    if icc:
        out.append((b"ICCP", get_icc_profile()))
    if orientation is not None:
        out.append((b"EXIF", exif_blob(orientation=orientation)))
    if xmp:
        out.append((b"XMP ", xmp_packet()))
    if c2pa:
        out.append((b"C2PA", b"jumbc2pa" + b"c2pa trainedAlgorithmicMedia prompt: secret workflow"))
    if unknown:
        out.append((b"ZZZZ", b"vendor secret chunk"))
    return _riff_webp(out)


def make_animated_webp(*, metadata: bool = True) -> bytes:
    from puresweep.formats.webp import _parse

    frames = [gradient_image(mode="RGB"), gradient_image(mode="RGB").transpose(Image.Transpose.FLIP_LEFT_RIGHT)]
    buf = io.BytesIO()
    frames[0].save(buf, "WEBP", save_all=True, append_images=frames[1:], duration=100, loop=0, lossless=True)
    chunks, _, _ = _parse(buf.getvalue())
    out = [(c.fourcc, c.payload) for c in chunks]
    if metadata:
        out.append((b"XMP ", xmp_packet()))
        out.append((b"C2PA", b"jumbc2pa c2pa trainedAlgorithmicMedia"))
        out.append((b"ZZZZ", b"vendor secret chunk"))
    return _riff_webp(out)


# --- GIF -------------------------------------------------------------------

def _gif_subblocks(payload: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(payload), 255):
        part = payload[i:i + 255]
        out.append(len(part))
        out.extend(part)
    out.append(0)
    return bytes(out)


def _gif_app(ident: bytes, payload: bytes) -> bytes:
    assert len(ident) == 11
    return b"\x21\xff\x0b" + ident + _gif_subblocks(payload)


def gif_comment(text: bytes) -> bytes:
    return b"\x21\xfe" + _gif_subblocks(text)


def gif_xmp_app() -> bytes:
    payload = xmp_packet() + b"\x01" + bytes(range(255, 0, -1)) + b"\x00"
    return _gif_app(b"XMP DataXMP", payload)


def gif_loop_app() -> bytes:
    return _gif_app(b"NETSCAPE2.0", b"\x01\x00\x00")


def gif_plaintext_app(text: bytes = b"Secret plain text overlay") -> bytes:
    desc = struct.pack(">HHHHBBBB", 0, 0, 64, 48, 8, 8, 1, 0)
    return b"\x21\x01\x0c" + desc + _gif_subblocks(text)


def make_gif(*, metadata: bool = True, icc: bool = True, animated: bool = False,
             trailing: bool = False) -> bytes:
    from puresweep.formats.gif import parse_gif

    if animated:
        f1 = gradient_image().convert("P", palette=Image.Palette.ADAPTIVE, colors=64)
        f2 = gradient_image().transpose(Image.Transpose.FLIP_LEFT_RIGHT).convert("P", palette=Image.Palette.ADAPTIVE, colors=64)
        buf = io.BytesIO()
        f1.save(buf, "GIF", save_all=True, append_images=[f2], duration=100, loop=0)
    else:
        img = gradient_image().convert("P", palette=Image.Palette.ADAPTIVE, colors=64)
        buf = io.BytesIO()
        img.save(buf, "GIF")
    base = buf.getvalue()
    blocks, trailer_end, _ = parse_gif(base)
    has_loop = any(b.kind == "app" and b.app_id in ("NETSCAPE2.0", "ANIMEXTS1.0") for b in blocks)
    inject = b""
    if metadata:
        if not has_loop:
            inject += gif_loop_app()
        if icc:
            inject += _gif_app(b"ICCRGBG1012", get_icc_profile())
        inject += gif_comment(b"Secret GIF comment")
        inject += gif_xmp_app()
        inject += gif_plaintext_app()
        inject += _gif_app(b"MYVENDORAPP", b"vendor secret application data")
    out = base[:trailer_end - 1] + inject + b";"
    if trailing or metadata:
        out += b"TRAILING-GIF-JUNK"
    return out


# ---------------------------------------------------------------------------
# Tag builders for audio containers
# ---------------------------------------------------------------------------

def syncsafe(n: int) -> bytes:
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def id3v2_text_frame(fid: str, text: str) -> bytes:
    payload = b"\x03" + text.encode("utf-8")
    return fid.encode("ascii") + syncsafe(len(payload)) + b"\x00\x00" + payload


def make_id3v2_tag(*, title: str = "Trailing Title", artist: str | None = "Trailing Artist",
                   footer: bool = False, extra_text: str | None = None) -> bytes:
    """An ID3v2.4 tag; a footer is mandatory for tags appended at the end."""
    body = id3v2_text_frame("TIT2", title)
    if artist:
        body += id3v2_text_frame("TPE1", artist)
    if extra_text:
        payload = b"\x03" + b"COMMENT\x00" + b"\x00" + extra_text.encode("utf-8")
        body += b"TXXX" + syncsafe(len(payload)) + b"\x00\x00" + payload
    flags = 0x10 if footer else 0x00
    header = b"ID3\x04\x00" + bytes([flags]) + syncsafe(len(body))
    foot = (b"3DI\x04\x00" + bytes([flags]) + syncsafe(len(body))) if footer else b""
    return header + body + foot


def make_id3v1_tag(*, title: str = "ID3v1 Title", artist: str = "ID3v1 Artist",
                   album: str = "ID3v1 Album", year: str = "2024",
                   comment: str = "ID3v1 secret comment", track: int = 7) -> bytes:
    def field(text: str, n: int) -> bytes:
        return text.encode("latin-1", "replace")[:n].ljust(n, b"\x00")

    c = field(comment, 28) + b"\x00" + bytes([track])
    tag = b"TAG" + field(title, 30) + field(artist, 30) + field(album, 30) + field(year, 4) + c + bytes([255])
    assert len(tag) == 128
    return tag


def make_tagplus_block(*, title: str = "Enhanced Title", artist: str = "Enhanced Artist") -> bytes:
    block = (
        b"TAG+"
        + title.encode("latin-1")[:60].ljust(60, b"\x00")
        + artist.encode("latin-1")[:60].ljust(60, b"\x00")
        + b"Enhanced Album".ljust(60, b"\x00")
        + b"\x00\x00"
        + b"Synthpop".ljust(30, b"\x00")
        + b"\x00" * 11
    )
    assert len(block) == 227
    return block


def make_apev2_tag(header: bool = True) -> bytes:
    items: list[tuple[str, bytes, int]] = [
        ("Title", b"APEv2 Title", 0),
        ("Artist", b"APEv2 Artist", 0),
        ("Prompt", b"Stable Diffusion prompt: APE hidden workflow", 0),
        ("Cover Art (Front)", b"fake-cover-art-bytes.jpg", 1),
    ]
    body = b""
    for key, value, flags in items:
        body += struct.pack("<II", len(value), flags) + key.encode("ascii") + b"\x00" + value
    # APEv2 size (in both header and footer) = items + 32-byte footer; the
    # 32-byte header, when present, sits in front and is not counted.
    total = len(body) + 32
    count = len(items)
    footer = b"APETAGEX" + struct.pack("<IIII", 2000, total, count, 0x80000000) + b"\x00" * 8
    if not header:
        return body + footer
    head = b"APETAGEX" + struct.pack("<IIII", 2000, total, count, 0xA0000000) + b"\x00" * 8
    return head + body + footer


def make_lyrics3v2(*, lyrics: str = "Lyrics3 v2 secret chorus", info: str = "Lyrics info") -> bytes:
    fields = (
        b"LYR" + f"{len(lyrics):05d}".encode("ascii") + lyrics.encode("latin-1", "replace")
        + b"INF" + f"{len(info):05d}".encode("ascii") + info.encode("latin-1", "replace")
    )
    # The size field covers LYRICSBEGIN plus all fields, not the size/trailer.
    return b"LYRICSBEGIN" + fields + f"{len(fields) + 11:06d}".encode("ascii") + b"LYRICS200"


def make_lyrics3v1(text: str = "Lyrics3 v1 secret verse") -> bytes:
    return b"LYRICSBEGIN" + text.encode("latin-1", "replace") + b"LYRICSEND"


def make_tag_gauntlet() -> bytes:
    """Trailing tags in the order silent about the chain: v2.4, Lyrics3, APE, ID3v1+ and ID3v1."""
    return (
        make_id3v2_tag(title="Trailing Title", artist="Trailing Artist", footer=True,
                       extra_text="Prompt: Stable Diffusion trailing workflow")
        + make_lyrics3v1()
        + make_lyrics3v2()
        + make_apev2_tag(header=True)
        + make_tagplus_block()
        + make_id3v1_tag()
    )


def make_mp3_with_every_tag(prefix_junk: bytes = b"\x00\x00GAPJUNK") -> tuple[bytes, bytes]:
    """Return (mutated MP3, clean original fixture bytes)."""
    raw = fixture_bytes("base.mp3")
    mutated = raw + prefix_junk + make_tag_gauntlet()
    return mutated, clean_bytes(raw).data


# ---------------------------------------------------------------------------
# WAV / AIFF / FLAC builders
# ---------------------------------------------------------------------------

def _riff_chunk_le(cid: bytes, payload: bytes) -> bytes:
    out = cid + struct.pack("<I", len(payload)) + payload
    if len(payload) & 1:
        out += b"\x00"
    return out


def make_wav_rich() -> bytes:
    """WAV with broadcast, iXML, axml, XMP, ID3, cue, sampler, vendor chunks and a trailer."""
    from puresweep.formats.wav import parse_wav

    raw = fixture_bytes("base.wav")
    chunks, limit, _ = parse_wav(raw)
    body = bytearray()
    for c in chunks:
        body.extend(raw[c.start:c.end])
    inject = bytearray()
    bext = bytearray(602)
    bext[0:len(b"Secret broadcast description")] = b"Secret broadcast description"
    bext[256:256 + len(b"Secret Originator")] = b"Secret Originator"
    bext[348:364] = bytes.fromhex("00112233445566778899aabbccddeeff")
    inject.extend(_riff_chunk_le(b"bext", bytes(bext) + b"Coding history: Secret Engineer\r\n"))
    inject.extend(_riff_chunk_le(b"iXML", b"<BWFXML><PROJECT>Secret Project</PROJECT><NOTE>prompt: Stable Diffusion scene</NOTE></BWFXML>"))
    inject.extend(_riff_chunk_le(b"axml", b"<?xpacket begin=''?><x:xmpmeta xmlns:x='adobe:ns:meta/'><rdf:RDF><rdf:Description>Midjourney location Paris</rdf:Description></rdf:RDF></x:xmpmeta>"))
    inject.extend(_riff_chunk_le(b"_PMX", xmp_packet()))
    inject.extend(_riff_chunk_le(b"id3 ", make_id3v2_tag(title="WAV ID3 Title", artist="WAV ID3 Artist", footer=False)))
    inject.extend(_riff_chunk_le(b"C2PA", b"jumbc2pa c2pa trainedAlgorithmicMedia prompt: secret"))
    inject.extend(_riff_chunk_le(b"JUNK", b"\x00" * 33))
    inject.extend(_riff_chunk_le(b"cue ", struct.pack("<I", 2) + b"\x00" * 24))
    inject.extend(_riff_chunk_le(b"smpl", b"\x00" * 36))
    adtl = b"adtl" + _riff_chunk_le(b"labl", struct.pack("<I", 1) + b"Secret cue label\x00")
    inject.extend(_riff_chunk_le(b"LIST", adtl))
    inject.extend(_riff_chunk_le(b"VEND", b"secret vendor chunk"))
    body.extend(inject)
    out = b"RIFF" + struct.pack("<I", len(body) + 4) + b"WAVE" + bytes(body)
    out += b"TRAILING-WAV-JUNK"
    return out


def _aiff_chunk(cid: bytes, payload: bytes) -> bytes:
    out = cid + struct.pack(">I", len(payload)) + payload
    if len(payload) & 1:
        out += b"\x00"
    return out


def make_aiff_rich() -> bytes:
    from puresweep.formats.aiff import parse_aiff

    raw = fixture_bytes("base.aiff")
    form_type, chunks, limit, _ = parse_aiff(raw)
    body = bytearray()
    for c in chunks:
        body.extend(raw[c.start:c.end])
    inject = bytearray()
    inject.extend(_aiff_chunk(b"NAME", b"Secret AIFF Name"))
    inject.extend(_aiff_chunk(b"ANNO", b"Stable Diffusion prompt: secret annotation"))
    comt_count = 1
    text = b"Secret COMT comment"
    entry = struct.pack(">IHH", 0x12345678, 1, len(text)) + text
    if len(text) & 1:
        entry += b"\x00"
    inject.extend(_aiff_chunk(b"COMT", struct.pack(">H", comt_count) + entry))
    inject.extend(_aiff_chunk(b"ID3 ", make_id3v2_tag(title="AIFF ID3 Title", artist="AIFF ID3 Artist")))
    inject.extend(_aiff_chunk(b"XMP ", xmp_packet()))
    inject.extend(_aiff_chunk(b"iXML", b"<BWFXML><NOTE>Midjourney iXML</NOTE></BWFXML>"))
    inject.extend(_aiff_chunk(b"APPL", b"TESTsecret application chunk"))
    inject.extend(_aiff_chunk(b"MARK", b"Secret marker name"))
    inject.extend(_aiff_chunk(b"INST", b"\x00" * 20))
    inject.extend(_aiff_chunk(b"FLLR", b"\x00" * 15))
    inject.extend(_aiff_chunk(b"VEND", b"secret vendor chunk"))
    body.extend(inject)
    out = b"FORM" + struct.pack(">I", len(body) + 4) + form_type.encode("latin-1") + bytes(body)
    out += b"TRAILING-AIFF-JUNK"
    return out


def _flac_block_header(btype: int, length: int, *, last: bool) -> bytes:
    return bytes([(0x80 if last else 0) | btype]) + length.to_bytes(3, "big")


def make_vorbis_comment(vendor: str, comments: list[str]) -> bytes:
    def pack(s: str) -> bytes:
        b = s.encode("utf-8")
        return struct.pack("<I", len(b)) + b

    out = pack(vendor) + struct.pack("<I", len(comments))
    for c in comments:
        out += pack(c)
    return out


def make_flac_rich() -> bytes:
    """FLAC with SEEKTABLE, APPLICATION, PICTURE, AI-laden comments, CUESHEET, unknown block and padding."""
    from puresweep.formats.flac import parse_flac

    raw = fixture_bytes("base.flac")
    layout = parse_flac(raw)
    blocks: list[tuple[int, bytes]] = []
    blocks.append((0, layout.streaminfo))
    blocks.append((3, struct.pack(">QQH", 1000, 2000, 1)))  # one 18-byte seek point
    blocks.append((2, b"AIWS" + b"secret application payload with Midjourney reference"))
    blocks.append((6, flac_picture_block()))
    blocks.append((4, make_vorbis_comment("PureSweepTest Vendor", [
        "TITLE=FLAC Title Secret",
        "ARTIST=FLAC Artist Secret",
        "DESCRIPTION=Generated with Stable Diffusion, prompt: secret flac landscape",
        "XMP=" + xmp_packet().decode("utf-8"),
        "METADATA_BLOCK_PICTURE=" + base64.b64encode(flac_picture_block()).decode("ascii"),
    ])))
    cue = bytearray(396 + 36)
    cue[0:len(b"Secret Catalogue 123")] = b"Secret Catalogue 123"
    cue[396:408] = b"USABC2400001"
    cue[108:130] = b"Secret Cue Performer\x00\x00"
    blocks.append((5, bytes(cue)))
    blocks.append((12, b"unknown vendor block secret data"))
    blocks.append((1, b"\x00" * 64))
    out = bytearray(b"fLaC")
    for i, (btype, payload) in enumerate(blocks):
        out.extend(_flac_block_header(btype, len(payload), last=(i == len(blocks) - 1)))
        out.extend(payload)
    out.extend(raw[layout.audio_start:])
    return bytes(out)


# ---------------------------------------------------------------------------
# MP4 helpers
# ---------------------------------------------------------------------------

def mp4_box(typ: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 8) + typ + payload


def mp4_data_item(item_type: bytes, value: bytes, type_ind: int = 1) -> bytes:
    data = struct.pack(">II", type_ind, 0) + value
    return mp4_box(item_type, mp4_box(b"data", data))


def make_mdta_meta_box() -> bytes:
    """A moov/meta box using QuickTime mdta keys + numeric ilst item types."""
    keys = [b"com.apple.quicktime.prompt", b"com.apple.quicktime.location.ISO6709", b"com.apple.quicktime.software"]
    key_entries = b"".join(
        mp4_box(b"mdta", k) for k in keys
    )
    keys_payload = b"\x00\x00\x00\x00" + struct.pack(">I", len(keys)) + key_entries
    keys_box = mp4_box(b"keys", keys_payload)
    ilst_items = b"".join([
        mp4_data_item(b"\x00\x00\x00\x01", b"prompt: futuristic city, Stable Diffusion", type_ind=1),
        mp4_data_item(b"\x00\x00\x00\x02", b"+40.7128-074.0060/", type_ind=1),
        mp4_data_item(b"\x00\x00\x00\x03", b"Midjourney v6", type_ind=1),
        mp4_data_item(b"\x00\x00\x00\x09", b"unknown numeric key", type_ind=1),
    ])
    ilst_box = mp4_box(b"ilst", ilst_items)
    hdlr = mp4_box(b"hdlr", b"\x00\x00\x00\x00" + b"\x00" * 4 + b"mdta" + b"\x00" * 12 + b"\x00")
    meta_payload = b"\x00\x00\x00\x00" + hdlr + keys_box + ilst_box
    return mp4_box(b"meta", meta_payload)


def make_qt_udta_box() -> bytes:
    """QuickTime classic udta with international text atoms and a 3GPP loci box."""
    def rec(text: bytes, lang: int = 0) -> bytes:
        return struct.pack(">HH", 4 + len(text), lang) + text

    children = b"".join([
        mp4_box(b"\xa9nam", rec(b"QuickTime Title Secret")),
        mp4_box(b"\xa9ART", rec(b"QuickTime Artist Secret")),
        mp4_box(b"\xa9cmt", rec(b"Stable Diffusion prompt: secret qt comment")),
        mp4_box(b"\xa9xyz", rec(b"+40.7128-074.0060/")),
        mp4_box(b"loci", b"\x00" * 4 + b"\x00\x00\x00\x00" + b"earth location secret"),
    ])
    return mp4_box(b"udta", children)


def make_synthetic_mp4_with_mdta() -> bytes:
    ftyp = mp4_box(b"ftyp", b"isom" + struct.pack(">I", 0x200) + b"isomiso2mp41")
    moov = mp4_box(b"moov", make_mdta_meta_box() + make_qt_udta_box())
    mdat = mp4_box(b"mdat", bytes(range(64)))
    return ftyp + moov + mdat


def make_free_box(size: int = 40, fill: bytes = b"PADDING") -> bytes:
    payload_len = max(0, size - 8)
    payload = (fill * (payload_len // len(fill) + 1))[:payload_len]
    return mp4_box(b"free", payload)


def make_uuid_box(usertype: bytes, payload: bytes) -> bytes:
    return mp4_box(b"uuid", usertype + payload)


UUID_XMP = bytes.fromhex("BE7ACFCB97A942E89C71999491E3AFAC")
UUID_C2PA = bytes.fromhex("D8FEC3D61B0E483C92975828877EC481")


def make_m4a_rich() -> bytes:
    """faststart M4A with metadata boxes injected after the media and a trailer."""
    from puresweep.formats.mp4 import parse_boxes

    raw = fixture_bytes("base_fast.m4a")
    boxes, _ = parse_boxes(raw, 0, len(raw), allow_trailing=True)
    out = bytearray()
    for b in boxes:
        out.extend(raw[b.start:b.end])
        if b.type == b"mdat":
            out.extend(make_free_box(64))
            out.extend(mp4_box(b"XMP_", xmp_packet()))
            out.extend(mp4_box(b"skip", b"SKIPPADDING"))
            out.extend(mp4_box(b"meco", b"secret meco metadata container"))
            out.extend(mp4_box(b"vend", b"unknown vendor top level box"))
            out.extend(make_uuid_box(UUID_C2PA, b"jumbc2pa c2pa trainedAlgorithmicMedia prompt: secret midjourney workflow"))
            out.extend(make_uuid_box(UUID_XMP, xmp_packet()))
            out.extend(make_uuid_box(bytes.fromhex("00112233445566778899aabbccddeeff"), b"vendor uuid payload secret"))
    out.extend(b"TRAILING-M4A-JUNK")
    return bytes(out)


# ---------------------------------------------------------------------------
# More audio builders (AAC, Ogg)
# ---------------------------------------------------------------------------

def make_id3v2_leading(*, title: str = "Leading Title", artist: str = "Leading Artist",
                       extra_text: str | None = None, footer: bool = False) -> bytes:
    """Convenience wrapper: a plain leading ID3v2 tag (no footer by default)."""
    tag = make_id3v2_tag(title=title, artist=artist, footer=footer, extra_text=extra_text)
    return tag


def make_aac_rich() -> tuple[bytes, bytes]:
    """Return (mutated ADTS AAC, clean original fixture bytes)."""
    raw = fixture_bytes("base.aac")
    mutated = (
        make_id3v2_tag(title="AAC Leading Title", artist="AAC Leading Artist",
                       extra_text="Suno AI prompt: secret aac song")        # leading tag
        + make_id3v2_tag(title="AAC Second Tag", artist=None)               # stacked tag
        + b"\x00\x00GAP-JUNK-BEFORE-FRAMES"
        + raw
        + b"\x00\x00\x00gap-after-frames"
        + make_tag_gauntlet()
    )
    return mutated, raw


def make_ogg_rich(fixture_name: str = "base.ogg") -> tuple[bytes, bytes]:
    """Return (Ogg file with AI-laden comments/artwork, clean base fixture bytes)."""
    raw = fixture_bytes(fixture_name)
    if fixture_name.endswith(".opus"):
        from mutagen.oggopus import OggOpus as OggCls
        artist_key, date_key = "ARTIST", "DATE"
    else:
        from mutagen.oggvorbis import OggVorbis as OggCls
        artist_key, date_key = "ARTIST", "DATE"
    audio = OggCls(io.BytesIO(raw))
    audio["TITLE"] = ["Ogg Secret Title"]
    audio[artist_key] = ["Ogg Secret Artist"]
    audio["DESCRIPTION"] = ["Generated with Stable Diffusion, prompt: secret ogg landscape, Steps: 30"]
    audio["LOCATION"] = ["+48.8566+002.3522/ Paris, France"]
    audio[date_key] = ["2024"]
    audio["LYRICS"] = ["Secret Ogg lyrics line one"]
    audio["XMP"] = [xmp_packet().decode("utf-8")]
    audio["METADATA_BLOCK_PICTURE"] = [
        base64.b64encode(flac_picture_block(desc="Ogg secret cover")).decode("ascii")
    ]
    buf = io.BytesIO(raw)
    audio.save(buf)
    return buf.getvalue(), raw


__all__ = [name for name in globals() if not name.startswith("_")]

"""Image container tests: JPEG, PNG/APNG, WebP/GIF.

Every cleaner is checked for the same invariants:
* the inspection reports the planted metadata (including AI/provenance signals),
* the cleaned output re-inspects with zero removable items and ``verified``,
* compressed image payloads are byte-identical (no recompression),
* decoded pixels are identical,
* the strict modes really remove ICC profiles and orientation.
"""

from __future__ import annotations

import io
import struct
import zlib

import pytest
from PIL import Image

from conftest import (
    clean_and_verify,
    get_icc_profile,
    gradient_image,
    make_animated_webp,
    make_gif,
    make_jpeg,
    make_plain_webp,
    make_png,
    make_rich_webp,
)
from puresweep.engine import clean_bytes, inspect_bytes
from puresweep.errors import InvalidMedia, UnsupportedVariant
from puresweep.exif import minimal_orientation_tiff
from puresweep.formats import detect_format
from puresweep.formats.jpeg import _MIN_JFIF, parse_jpeg
from puresweep.formats.png import parse_png
from puresweep.formats.webp import _parse as parse_webp

# ---------------------------------------------------------------------------
# JPEG
# ---------------------------------------------------------------------------


def _jpeg_segments(data: bytes):
    segs, _ = parse_jpeg(data)
    return segs


def _jpeg_structural(data: bytes) -> list[tuple[int, bytes, bytes | None]]:
    """The segments that must survive bit-exact: frame, tables, scans, Adobe."""
    keep = {0xC0, 0xC1, 0xC2, 0xC4, 0xDB, 0xDA, 0xDD, 0xEE}
    return [(s.marker, s.payload, s.entropy) for s in parse_jpeg(data)[0] if s.marker in keep]


def test_jpeg_inspect_reports_metadata_and_ai_signals():
    raw = make_jpeg()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "jpeg" and insp.kind == "image"
    assert not insp.already_clean
    assert insp.metadata_count >= 10
    assert insp.ai_count >= 1
    names = {f.name for f in insp.findings}
    assert "ICC colour profile" in names
    assert any("EXIF" in f.group or "EXIF" in f.name for f in insp.findings)
    # The kept colour profile and orientation are marked KEPT, not removable.
    kept = {f.name for f in insp.kept}
    assert "ICC colour profile" in kept
    assert "EXIF orientation" in kept
    # GPS and XMP/C2PA data were found.
    groups = {f.group for f in insp.findings}
    assert "C2PA" in groups
    assert "XMP" in groups


def test_jpeg_clean_removes_metadata_and_keeps_structure_bit_exact():
    raw = make_jpeg()
    cleaned, pre, post = clean_and_verify(raw)
    assert post.supported and post.metadata_count == 0
    assert post.kept_count >= 2  # ICC + minimal orientation

    # No planted secrets survive anywhere in the output.
    for needle in (b"Secret", b"secret", b"Midjourney", b"trailing", b"TRAILING",
                   b"Ducky", b"Photoshop", b"IPTC", b"XMP", b"xmp", b"JFXX", b"THUMBNAIL"):
        assert needle not in cleaned, needle

    # Compressed image data, quantisation/huffman tables and headers are
    # byte-identical to the source.
    assert _jpeg_structural(cleaned) == _jpeg_structural(raw)

    segs = _jpeg_segments(cleaned)
    markers = [s.marker for s in segs]
    assert 0xFE not in markers  # COM
    assert markers.count(0xE1) == 1  # only minimal EXIF orientation
    assert markers.count(0xE2) == 1  # only ICC
    # JFIF normalised to the neutral 14-byte payload, no density, no thumbnail.
    jfif = [s for s in segs if s.marker == 0xE0]
    assert len(jfif) == 1 and jfif[0].payload == _MIN_JFIF and len(jfif[0].payload) == 14
    # Minimal EXIF block: "Exif\0\0" + 26-byte TIFF holding only Orientation=6.
    exif = [s for s in segs if s.marker == 0xE1][0]
    assert exif.payload == b"Exif\x00\x00" + minimal_orientation_tiff(6)
    assert len(exif.payload) == 6 + 26
    assert b"PureCamera" not in exif.payload and b"Secret" not in exif.payload
    # ICC payload copied byte-exact.
    icc = [s for s in segs if s.marker == 0xE2][0]
    assert icc.payload.endswith(get_icc_profile())
    # Output ends exactly at EOI — no trailing junk.
    _, eoi_end = parse_jpeg(cleaned)
    assert eoi_end == len(cleaned)
    assert cleaned.endswith(b"\xff\xd9")


def test_jpeg_decodes_to_identical_pixels():
    raw = make_jpeg()
    cleaned, _, _ = clean_and_verify(raw)
    a = Image.open(io.BytesIO(raw)).convert("RGB")
    b = Image.open(io.BytesIO(cleaned)).convert("RGB")
    assert a.size == b.size
    assert a.tobytes() == b.tobytes()
    # Pillow can parse the kept EXIF orientation (6) from the cleaned file.
    exif = Image.open(io.BytesIO(cleaned)).getexif()
    assert exif.get(0x0112) == 6


def test_jpeg_strict_modes_strip_icc_and_orientation():
    raw = make_jpeg()
    cleaned = clean_bytes(raw, keep_color_profile=False, keep_orientation=False).data
    post = inspect_bytes(cleaned, keep_color_profile=False, keep_orientation=False)
    assert post.supported and post.metadata_count == 0
    segs = _jpeg_segments(cleaned)
    markers = [s.marker for s in segs]
    assert 0xE1 not in markers  # no EXIF at all
    assert 0xE2 not in markers  # no ICC
    assert 0xE0 in markers  # neutral JFIF still present
    assert _jpeg_structural(cleaned) == _jpeg_structural(raw)
    # Pixels unchanged even without the colour profile.
    a = Image.open(io.BytesIO(raw)).convert("RGB")
    b = Image.open(io.BytesIO(cleaned)).convert("RGB")
    assert a.tobytes() == b.tobytes()


def test_jpeg_strict_color_only_keeps_orientation():
    raw = make_jpeg()
    cleaned = clean_bytes(raw, keep_color_profile=False, keep_orientation=True).data
    post = inspect_bytes(cleaned, keep_color_profile=False, keep_orientation=True)
    assert post.metadata_count == 0
    markers = [s.marker for s in parse_jpeg(cleaned)[0]]
    assert 0xE2 not in markers and markers.count(0xE1) == 1


def test_jpeg_without_orientation_or_with_identity_orientation():
    # Metadata still there but Orientation=1: the EXIF block must be dropped entirely.
    for orient in (1, None):
        raw = make_jpeg(orientation=orient)
        cleaned = clean_bytes(raw).data
        post = inspect_bytes(cleaned)
        assert post.supported and post.metadata_count == 0
        segs = parse_jpeg(cleaned)[0]
        assert all(s.marker != 0xE1 for s in segs)
        assert all(s.marker != 0xE2 or s.payload.startswith(b"ICC_PROFILE\x00") for s in segs)
        assert b"PureCamera" not in cleaned and b"Secret" not in cleaned


def test_jpeg_orientation_values_survive_minimally():
    for value in (2, 3, 4, 5, 6, 7, 8):
        raw = make_jpeg(orientation=value)
        cleaned = clean_bytes(raw).data
        segs = parse_jpeg(cleaned)[0]
        exif = [s for s in segs if s.marker == 0xE1][0].payload
        assert exif == b"Exif\x00\x00" + minimal_orientation_tiff(value)
        assert len(exif) == 32
        assert Image.open(io.BytesIO(cleaned)).getexif().get(0x0112) == value


def test_jpeg_already_clean_and_idempotent():
    raw = make_jpeg(metadata=False, trailing=False)
    insp = inspect_bytes(raw)
    assert insp.supported and insp.metadata_count == 0
    assert insp.already_clean
    once = clean_bytes(raw).data
    assert inspect_bytes(once).metadata_count == 0
    twice = clean_bytes(once).data
    assert once == twice


def test_jpeg_trailing_bytes_only():
    raw = make_jpeg(metadata=False, trailing=False) + b"SECRET-TRAILER-BYTES"
    insp = inspect_bytes(raw)
    assert insp.supported and insp.ai_count == 0 and insp.metadata_count == 1
    assert insp.findings[0].group == "Trailer"
    cleaned, _, post = clean_and_verify(raw)
    assert not cleaned.endswith(b"SECRET-TRAILER-BYTES")
    assert cleaned[: len(raw) - len(b"SECRET-TRAILER-BYTES")] == once_base(raw)


def once_base(raw_with_trailer: bytes) -> bytes:
    return raw_with_trailer[: -len(b"SECRET-TRAILER-BYTES")]


def test_jpeg_truncated_and_garbage_are_invalid():
    raw = make_jpeg()
    with pytest.raises(InvalidMedia):
        clean_bytes(raw[:40])  # truncated inside headers
    garbage = raw[:200] + b"\x00" * 10
    with pytest.raises(InvalidMedia):
        clean_bytes(garbage)


# ---------------------------------------------------------------------------
# PNG / APNG
# ---------------------------------------------------------------------------


def _chunk_types(data: bytes) -> list[bytes]:
    return [c.type for c in parse_png(data)[0]]


def _chunk_payloads(data: bytes, typ: bytes) -> list[bytes]:
    return [c.data for c in parse_png(data)[0] if c.type == typ]


def _png_pixels(data: bytes) -> bytes:
    im = Image.open(io.BytesIO(data))
    im.load()
    return im.convert("RGBA").tobytes()


def _apng_frames(data: bytes) -> list[bytes]:
    im = Image.open(io.BytesIO(data))
    frames = []
    for i in range(getattr(im, "n_frames", 1)):
        im.seek(i)
        im.load()
        frames.append(im.convert("RGBA").tobytes())
    return frames


def test_png_inspect_reports_metadata_and_ai():
    raw = make_png()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "png" and insp.kind == "image"
    assert insp.metadata_count >= 9
    assert insp.ai_count >= 2
    groups = {f.group for f in insp.findings}
    assert {"PNG text", "C2PA", "Timestamp"}.issubset(groups)
    assert "EXIF" in groups or any(f.name.startswith("EXIF") for f in insp.findings)
    kept = {f.name for f in insp.kept}
    assert "PNG colour profile / rendering chunks" in kept
    assert "EXIF orientation" in kept
    # Planted AI-laden chunks are flagged.
    ai_texts = " ".join(f.detail + " " + f.name for f in insp.findings if f.ai_signal)
    assert "parameters" in ai_texts or "Stable Diffusion" in ai_texts or "ComfyUI" in ai_texts


def test_png_clean_strips_metadata_keeps_icc_and_minimal_exif():
    raw = make_png()
    cleaned, _, post = clean_and_verify(raw)
    assert post.supported and post.metadata_count == 0
    types = _chunk_types(cleaned)
    assert types[0] == b"IHDR"
    assert types[-1] == b"IEND"
    assert b"iCCP" in types and b"IDAT" in types
    for banned in (b"tEXt", b"zTXt", b"iTXt", b"tIME", b"pHYs", b"caBX", b"prVt"):
        assert banned not in types, banned
    # IDAT stream is copied byte-for-byte.
    assert _chunk_payloads(cleaned, b"IDAT") == _chunk_payloads(raw, b"IDAT")
    # ICC profile payload preserved.
    assert _chunk_payloads(cleaned, b"iCCP") == _chunk_payloads(raw, b"iCCP")
    # eXIf replaced by the 26-byte orientation-only TIFF, placed before IDAT.
    exif_chunks = _chunk_payloads(cleaned, b"eXIf")
    assert exif_chunks == [minimal_orientation_tiff(6)]
    assert len(exif_chunks[0]) == 26
    assert types.index(b"eXIf") < types.index(b"IDAT")
    # CRCs are valid (parse_png verifies them) and nothing trails IEND.
    _, end = parse_png(cleaned)
    assert end == len(cleaned)
    # No metadata strings survive.
    for needle in (b"Secret", b"secret", b"Midjourney", b"Stable Diffusion", b"ComfyUI",
                   b"parameters", b"caBX", b"prVt", b"TRAILING"):
        assert needle not in cleaned, needle
    # Pixels identical.
    assert _png_pixels(cleaned) == _png_pixels(raw)
    # Pillow sees the orientation tag.
    assert Image.open(io.BytesIO(cleaned)).getexif().get(0x0112) == 6


def test_png_strict_modes_remove_icc_and_orientation():
    raw = make_png()
    cleaned = clean_bytes(raw, keep_color_profile=False, keep_orientation=False).data
    types = _chunk_types(cleaned)
    assert b"iCCP" not in types and b"eXIf" not in types
    assert _chunk_payloads(cleaned, b"IDAT") == _chunk_payloads(raw, b"IDAT")
    post = inspect_bytes(cleaned, keep_color_profile=False, keep_orientation=False)
    assert post.supported and post.metadata_count == 0
    assert _png_pixels(cleaned) == _png_pixels(raw)


def test_png_orientation_only_when_needed():
    raw = make_png(orientation=None, trailing=False)
    cleaned = clean_bytes(raw).data
    types = _chunk_types(cleaned)
    assert b"eXIf" not in types
    assert inspect_bytes(cleaned).metadata_count == 0
    raw1 = make_png(orientation=1, trailing=False)
    cleaned1 = clean_bytes(raw1).data
    assert b"eXIf" not in _chunk_types(cleaned1)


def test_png_trailing_bytes_only_are_removed():
    base = make_png(metadata=False)
    raw = base + b"TRAILING-PNG-JUNK"
    insp = inspect_bytes(raw)
    assert insp.supported and insp.metadata_count == 1 and insp.ai_count == 0
    assert insp.findings[0].group == "Trailer"
    cleaned = clean_bytes(raw).data
    assert cleaned == base
    assert parse_png(cleaned)[1] == len(cleaned)


def test_png_clean_file_is_already_clean_and_idempotent():
    cleaned, _, _ = clean_and_verify(make_png())
    insp = inspect_bytes(cleaned)
    assert insp.supported and insp.metadata_count == 0 and insp.already_clean
    assert insp.kept_count >= 2  # iCCP + eXIf
    assert clean_bytes(cleaned).data == cleaned


def test_apng_animation_chunks_and_frames_survive():
    raw = make_png(apng=True)
    assert b"acTL" in _chunk_types(raw) and b"fdAT" in _chunk_types(raw)
    cleaned, pre, post = clean_and_verify(raw)
    assert post.supported and post.metadata_count == 0
    types = _chunk_types(cleaned)
    assert b"acTL" in types and b"fdAT" in types and b"fcTL" in types
    assert _chunk_payloads(cleaned, b"IDAT") == _chunk_payloads(raw, b"IDAT")
    assert _chunk_payloads(cleaned, b"fdAT") == _chunk_payloads(raw, b"fdAT")
    assert _chunk_payloads(cleaned, b"acTL") == _chunk_payloads(raw, b"acTL")
    frames_raw = _apng_frames(raw)
    frames_clean = _apng_frames(cleaned)
    assert len(frames_raw) == 2 and frames_clean == frames_raw
    # metadata strings gone from the animation too
    assert b"Secret" not in cleaned and b"caBX" not in cleaned


def test_png_unknown_critical_chunk_is_refused():
    raw = make_png(critical=True)
    insp = inspect_bytes(raw)
    assert not insp.supported and insp.format_key == "png"
    assert "CrIT" in (insp.error or "")
    with pytest.raises(UnsupportedVariant):
        clean_bytes(raw)


def test_png_bad_crc_is_invalid_media():
    raw = bytearray(make_png(metadata=False))
    raw[30] ^= 0xFF  # corrupt inside IHDR payload → CRC mismatch
    insp = inspect_bytes(bytes(raw))
    assert not insp.supported and "Malformed" in (insp.error or "")
    with pytest.raises(InvalidMedia):
        clean_bytes(bytes(raw))


def test_png_truncated_is_invalid_media():
    raw = make_png()
    with pytest.raises(InvalidMedia):
        clean_bytes(raw[: len(raw) // 2])


# ---------------------------------------------------------------------------
# WebP
# ---------------------------------------------------------------------------


def _webp_chunks(data: bytes):
    return parse_webp(data)[0]


def _webp_names(data: bytes) -> list[bytes]:
    return [c.fourcc for c in _webp_chunks(data)]


def _webp_payload(data: bytes, fourcc: bytes) -> bytes:
    return next(c.payload for c in _webp_chunks(data) if c.fourcc == fourcc)


def _webp_pixels(data: bytes) -> bytes:
    im = Image.open(io.BytesIO(data))
    im.load()
    return im.convert("RGBA").tobytes()


def test_rich_webp_inspect_and_clean():
    raw = make_rich_webp()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "webp"
    assert insp.metadata_count >= 5 and insp.ai_count >= 2
    groups = {f.group for f in insp.findings}
    assert "C2PA" in groups and "EXIF" in groups and "XMP" in groups
    assert "ICC colour profile" in {f.name for f in insp.kept}

    cleaned, _, post = clean_and_verify(raw)
    names = _webp_names(cleaned)
    assert names[0] == b"VP8X"
    assert names.count(b"ICCP") == 1 and names.count(b"VP8 ") == 1
    assert b"XMP " not in names and b"C2PA" not in names and b"ZZZZ" not in names
    # The EXIF chunk must be the minimal orientation TIFF (not the full metadata).
    exif = _webp_payload(cleaned, b"EXIF")
    assert exif == minimal_orientation_tiff(6) and len(exif) == 26
    # VP8 bitstream and ICC profile are bit-exact.
    assert _webp_payload(cleaned, b"VP8 ") == _webp_payload(raw, b"VP8 ")
    assert _webp_payload(cleaned, b"ICCP") == _webp_payload(raw, b"ICCP")
    # VP8X flags: ICC + EXIF set, XMP/alpha/anim clear; canvas size preserved.
    vp8x = _webp_payload(cleaned, b"VP8X")
    assert len(vp8x) == 10
    assert vp8x[0] == 0x20 | 0x08
    assert int.from_bytes(vp8x[4:7], "little") + 1 == 64
    assert int.from_bytes(vp8x[7:10], "little") + 1 == 48
    # RIFF size matches file layout exactly, nothing trails.
    assert int.from_bytes(cleaned[4:8], "little") + 8 == len(cleaned)
    for needle in (b"Secret", b"Midjourney", b"c2pa", b"xmpmeta", b"ZZZZ", b"ZZZZ".lower()):
        assert needle not in cleaned, needle
    assert _webp_pixels(cleaned) == _webp_pixels(raw)
    # Pillow can read the orientation from the kept minimal EXIF chunk.
    assert Image.open(io.BytesIO(cleaned)).getexif().get(0x0112) == 6


def test_rich_webp_strict_modes():
    raw = make_rich_webp()
    cleaned = clean_bytes(raw, keep_color_profile=False, keep_orientation=False).data
    names = _webp_names(cleaned)
    assert b"ICCP" not in names and b"EXIF" not in names
    assert _webp_payload(cleaned, b"VP8 ") == _webp_payload(raw, b"VP8 ")
    flags = _webp_payload(cleaned, b"VP8X")[0]
    assert flags == 0
    post = inspect_bytes(cleaned, keep_color_profile=False, keep_orientation=False)
    assert post.supported and post.metadata_count == 0
    assert _webp_pixels(cleaned) == _webp_pixels(raw)


def test_plain_webp_is_wrapped_in_vp8x_for_orientation_and_icc():
    raw = make_plain_webp(lossless=False, icc=True, xmp=True, c2pa=True, unknown=True)
    assert b"VP8X" not in _webp_names(raw)
    insp = inspect_bytes(raw)
    assert insp.supported and insp.ai_count >= 2
    cleaned, _, post = clean_and_verify(raw)
    names = _webp_names(cleaned)
    assert names == [b"VP8X", b"ICCP", b"VP8 ", b"EXIF"]
    assert _webp_payload(cleaned, b"VP8 ") == _webp_payload(raw, b"VP8 ")
    assert _webp_payload(cleaned, b"EXIF") == minimal_orientation_tiff(6)
    assert _webp_payload(cleaned, b"VP8X")[0] == 0x20 | 0x08
    assert _webp_pixels(cleaned) == _webp_pixels(raw)
    assert Image.open(io.BytesIO(cleaned)).getexif().get(0x0112) == 6


def test_plain_webp_metadata_without_orientation_or_icc_stays_plain():
    raw = make_plain_webp(lossless=False, orientation=None, xmp=True, c2pa=True)
    cleaned, _, post = clean_and_verify(raw)
    names = _webp_names(cleaned)
    assert names == [b"VP8 "]
    assert cleaned == make_plain_webp(lossless=False, orientation=None)
    assert _webp_pixels(cleaned) == _webp_pixels(raw)


def test_lossless_webp_with_alpha():
    raw = make_plain_webp(lossless=True, mode="RGBA", icc=True, xmp=True, c2pa=True, unknown=True)
    cleaned, _, post = clean_and_verify(raw)
    names = _webp_names(cleaned)
    assert b"VP8L" in names and b"VP8X" in names and b"EXIF" in names
    assert _webp_payload(cleaned, b"VP8L") == _webp_payload(raw, b"VP8L")
    flags = _webp_payload(cleaned, b"VP8X")[0]
    assert flags & 0x10  # alpha flag preserved (or set from the VP8L header)
    assert flags & 0x20 and flags & 0x08
    assert _webp_pixels(cleaned) == _webp_pixels(raw)


def test_animated_webp_keeps_frames():
    raw = make_animated_webp()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.ai_count >= 2
    cleaned, _, post = clean_and_verify(raw)
    names = _webp_names(cleaned)
    assert names[0] == b"VP8X"
    assert names.count(b"ANMF") == 2 and b"ANIM" in names
    assert b"XMP " not in names and b"C2PA" not in names and b"ZZZZ" not in names
    assert _webp_payload(cleaned, b"ANIM") == _webp_payload(raw, b"ANIM")
    anim_raw = [c.payload for c in _webp_chunks(raw) if c.fourcc == b"ANMF"]
    anim_clean = [c.payload for c in _webp_chunks(cleaned) if c.fourcc == b"ANMF"]
    assert anim_raw == anim_clean
    flags = _webp_payload(cleaned, b"VP8X")[0]
    assert flags & 0x02  # animation flag
    assert not (flags & 0x04) and not (flags & 0x08)
    a = Image.open(io.BytesIO(raw))
    b = Image.open(io.BytesIO(cleaned))
    assert getattr(a, "n_frames", 1) == 2 == getattr(b, "n_frames", 1)
    for i in range(2):
        a.seek(i)
        b.seek(i)
        assert a.convert("RGBA").tobytes() == b.convert("RGBA").tobytes()


def test_webp_trailing_bytes_are_removed():
    base = make_plain_webp(lossless=False, orientation=None)
    raw = base + b"TRAILING-WEBP-JUNK"
    insp = inspect_bytes(raw)
    assert insp.supported and insp.metadata_count == 1 and insp.ai_count == 0
    assert insp.findings[0].group == "Trailer"
    cleaned = clean_bytes(raw).data
    assert cleaned == base


def test_webp_malformed_is_invalid():
    raw = make_plain_webp(lossless=False, orientation=None)
    with pytest.raises(InvalidMedia):
        clean_bytes(raw[:20])
    # No image bitstream chunk at all.
    bad = b"RIFF" + struct.pack("<I", 12) + b"WEBPVP8X" + struct.pack("<I", 10) + b"\x00" * 10
    with pytest.raises(InvalidMedia):
        clean_bytes(bad)


# ---------------------------------------------------------------------------
# GIF
# ---------------------------------------------------------------------------


def _gif_blocks(data: bytes):
    from puresweep.formats.gif import parse_gif

    return parse_gif(data)[0]


def _gif_frames(data: bytes) -> list[bytes]:
    im = Image.open(io.BytesIO(data))
    frames = []
    for i in range(getattr(im, "n_frames", 1)):
        im.seek(i)
        im.load()
        frames.append(im.convert("RGBA").tobytes())
    return frames


def test_gif_inspect_reports_comments_xmp_and_vendor_blocks():
    raw = make_gif()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "gif" and insp.kind == "image"
    assert insp.metadata_count >= 5
    assert insp.ai_count >= 1
    groups = {f.group for f in insp.findings}
    assert "Comment" in groups and "XMP" in groups and "GIF application" in groups
    assert "GIF text" in groups and "Trailer" in groups


def test_gif_clean_strips_metadata_and_keeps_lzw_blocks_exact():
    raw = make_gif()
    cleaned, _, post = clean_and_verify(raw)
    assert post.supported and post.metadata_count == 0
    names = [b.kind + ":" + b.app_id for b in _gif_blocks(cleaned)]
    assert any(n.startswith("image:") for n in names)
    assert "app:NETSCAPE2.0" in names
    assert "app:ICCRGBG1012" in names
    assert not any(n.startswith(("comment:", "plaintext:", "other:")) for n in names)
    assert not any("XMP" in n or "MYVENDORAPP" in n for n in names)
    for needle in (b"Secret", b"secret", b"XMP DataXMP", b"MYVENDORAPP", b"TRAILING-GIF-JUNK"):
        assert needle not in cleaned, needle
    assert cleaned.endswith(b"\x3b")
    # The image data blocks are byte-identical to the source blocks.
    from puresweep.formats.gif import parse_gif

    raw_images = [raw[b.start:b.end] for b in parse_gif(raw)[0] if b.kind in ("image", "gce")]
    clean_images = [cleaned[b.start:b.end] for b in parse_gif(cleaned)[0] if b.kind in ("image", "gce")]
    assert raw_images == clean_images
    assert _gif_frames(cleaned) == _gif_frames(raw)


def test_gif_strict_color_removes_icc():
    raw = make_gif()
    cleaned = clean_bytes(raw, keep_color_profile=False, keep_orientation=False).data
    names = [b.kind + ":" + b.app_id for b in _gif_blocks(cleaned)]
    assert "app:ICCRGBG1012" not in names
    assert "app:NETSCAPE2.0" in names
    post = inspect_bytes(cleaned, keep_color_profile=False, keep_orientation=False)
    assert post.supported and post.metadata_count == 0
    assert _gif_frames(cleaned) == _gif_frames(raw)


def test_animated_gif_keeps_all_frames():
    raw = make_gif(animated=True)
    before = inspect_bytes(raw)
    assert before.ai_count >= 1
    cleaned, _, post = clean_and_verify(raw)
    frames_raw = _gif_frames(raw)
    frames_clean = _gif_frames(cleaned)
    assert len(frames_raw) == 2 and frames_clean == frames_raw
    gces_raw = [raw[b.start:b.end] for b in _gif_blocks(raw) if b.kind == "gce"]
    gces_clean = [cleaned[b.start:b.end] for b in _gif_blocks(cleaned) if b.kind == "gce"]
    assert gces_raw == gces_clean and len(gces_clean) >= 1


def test_gif_clean_file_is_idempotent():
    cleaned, _, _ = clean_and_verify(make_gif())
    insp = inspect_bytes(cleaned)
    assert insp.supported and insp.metadata_count == 0 and insp.already_clean
    assert clean_bytes(cleaned).data == cleaned


def test_gif_malformed_is_invalid():
    raw = make_gif()
    with pytest.raises(InvalidMedia):
        clean_bytes(raw[:20])
    with pytest.raises(InvalidMedia):
        clean_bytes(b"GIF89a" + b"\x00" * 20)


# ---------------------------------------------------------------------------
# Detection sanity for images
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("builder,key", [
    (lambda: make_jpeg(), "jpeg"),
    (lambda: make_png(), "png"),
    (lambda: make_rich_webp(), "webp"),
    (lambda: make_gif(), "gif"),
])
def test_detect_format_images(builder, key):
    assert detect_format(builder()) == key

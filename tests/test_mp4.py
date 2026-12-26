"""MP4 / M4A container tests.

Covers box-level whitelisting (ftyp/moov/mdat/moof/mfra/sidx...), removal of
iTunes/QuickTime metadata inside ``moov`` (ilst, mdta keys, freeform ``----``,
``udta`` text atoms, ``loci``, cover art), top-level metadata boxes (``meta``,
``udta``, ``meco``, ``XMP_``, C2PA/vendor ``uuid``), padding and trailers,
byte-exact ``mdat`` payloads and recalculation of ``stco`` / ``tfra`` /
``sidx`` / ``tfhd`` offsets (verified by decoding with FFmpeg).
"""

from __future__ import annotations

import io
import struct
from pathlib import Path

import pytest

from conftest import (
    UUID_C2PA,
    UUID_XMP,
    ffmpeg_decode_hash,
    ffmpeg_make,
    ffprobe_tag_text,
    fixture_bytes,
    make_free_box,
    make_m4a_rich,
    make_mdta_meta_box,
    make_qt_udta_box,
    make_synthetic_mp4_with_mdta,
    make_uuid_box,
    mp4_box,
    requires_ffmpeg,
    xmp_packet,
)
from puresweep.engine import clean_bytes, inspect_bytes
from puresweep.errors import InvalidMedia, UnsupportedFormat
from puresweep.formats import detect_format
from puresweep.formats.mp4 import _walk_moov_boxes, parse_boxes

FTYP = mp4_box(b"ftyp", b"isom" + struct.pack(">I", 0x200) + b"isomiso2mp41")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _boxes(data: bytes, start: int = 0, end: int | None = None, *, allow_trailing: bool = False):
    boxes, _ = parse_boxes(data, start, len(data) if end is None else end, allow_trailing=allow_trailing)
    return boxes


def _top_payload(data: bytes, typ: bytes) -> bytes:
    b = next(x for x in _boxes(data, allow_trailing=True) if x.type == typ)
    return data[b.payload_start:b.end]


def _all_stco_offsets(data: bytes) -> list[int]:
    out: list[int] = []
    for box in _walk_moov_boxes(data):
        p = box.payload_start
        count = struct.unpack_from(">I", data, p + 4)[0]
        width = 4 if box.type == b"stco" else 8
        fmt = ">I" if width == 4 else ">Q"
        for i in range(count):
            out.append(struct.unpack_from(fmt, data, p + 8 + i * width)[0])
    return out


def _tfra_moof_offsets(data: bytes) -> list[int]:
    offsets: list[int] = []
    for top in _boxes(data):
        if top.type != b"mfra":
            continue
        for t in _boxes(data, top.payload_start, top.end):
            if t.type != b"tfra":
                continue
            p = data[t.payload_start:t.end]
            version = p[0]
            lengths = int.from_bytes(p[8:12], "big")
            count = int.from_bytes(p[12:16], "big")
            off_size = 4 if version == 0 else 8
            time_size = off_size
            len_traf = ((lengths >> 4) & 3) + 1
            len_trun = ((lengths >> 2) & 3) + 1
            len_sample = (lengths & 3) + 1
            entry_size = time_size + off_size + len_traf + len_trun + len_sample
            for i in range(count):
                e = 16 + i * entry_size
                offsets.append(int.from_bytes(p[e + time_size:e + time_size + off_size], "big"))
    return offsets


def _shift_tfra_offsets(buf: bytearray, insert_at: int, delta: int) -> None:
    """Shift tfra moof_offset entries pointing at or after *insert_at* by *delta*."""
    data = bytes(buf)
    for top in _boxes(data, 0, len(data), allow_trailing=True):
        if top.type != b"mfra":
            continue
        for t in _boxes(data, top.payload_start, top.end):
            if t.type != b"tfra":
                continue
            p = t.payload_start
            version = buf[p]
            lengths = struct.unpack_from(">I", buf, p + 8)[0]
            count = struct.unpack_from(">I", buf, p + 12)[0]
            off_size = 4 if version == 0 else 8
            time_size = off_size
            len_traf = ((lengths >> 4) & 3) + 1
            len_trun = ((lengths >> 2) & 3) + 1
            len_sample = (lengths & 3) + 1
            entry_size = time_size + off_size + len_traf + len_trun + len_sample
            for i in range(count):
                opos = p + 16 + i * entry_size + time_size
                old = struct.unpack_from(">I" if off_size == 4 else ">Q", buf, opos)[0]
                if old >= insert_at:
                    struct.pack_into(">I" if off_size == 4 else ">Q", buf, opos, old + delta)


def _sidx_first_offset(data: bytes, box) -> int:
    """Read first_offset from a version 0 (u32) or version 1 (u64) sidx box."""
    p = box.payload_start
    if data[p] == 0:
        return struct.unpack_from(">I", data, p + 16)[0]
    if data[p] == 1:
        return struct.unpack_from(">Q", data, p + 20)[0]
    raise AssertionError(f"unexpected sidx version {data[p]}")


def _set_sidx_first_offset(buf: bytearray, box, value: int) -> None:
    p = box.payload_start
    if buf[p] == 0:
        struct.pack_into(">I", buf, p + 16, value)
    elif buf[p] == 1:
        struct.pack_into(">Q", buf, p + 20, value)
    else:
        raise AssertionError(f"unexpected sidx version {buf[p]}")


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def _assert_idempotent(cleaned: bytes) -> None:
    again = clean_bytes(cleaned)
    assert again.data == cleaned
    assert again.inspection.metadata_count == 0 and again.inspection.already_clean


# ---------------------------------------------------------------------------
# Synthetic structures
# ---------------------------------------------------------------------------


def test_synthetic_mdta_keys_and_qt_udta_removed_completely():
    raw = make_synthetic_mp4_with_mdta()
    assert detect_format(raw) == "mp4"
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "mp4" and insp.kind == "video"
    assert insp.metadata_count == 9 and insp.ai_count == 3
    groups = {f.group for f in insp.findings}
    assert {"AI metadata", "QuickTime metadata", "Location"}.issubset(groups)
    by_name = {f.name: f for f in insp.findings}
    # mdta keys are resolved through the keys box, numeric items by index.
    assert by_name["AI signal · com.apple.quicktime.prompt"].ai_labels == ["AI prompt / workflow"]
    assert by_name["com.apple.quicktime.location.ISO6709"].detail == "+40.7128-074.0060/"
    assert by_name["AI signal · com.apple.quicktime.software"].ai_labels == ["generative-AI tool reference"]
    assert by_name["mdta #9"].detail == "unknown numeric key"
    assert by_name["Title"].detail == "QuickTime Title Secret"
    assert by_name["Artist"].detail == "QuickTime Artist Secret"
    assert by_name["AI signal · Comment"].ai_labels == ["AI prompt / workflow"]
    assert by_name["Location (ISO 6709)"].detail == "+40.7128-074.0060/"
    assert "earth location secret" in by_name["3GPP location (loci)"].detail

    result = clean_bytes(raw)
    cleaned = result.data
    ftyp = _boxes(raw)[0]
    mdat = next(b for b in _boxes(raw) if b.type == b"mdat")
    assert cleaned == raw[ftyp.start:ftyp.end] + mp4_box(b"moov", b"") + raw[mdat.start:mdat.end]
    assert len(cleaned) == 108
    assert result.post.metadata_count == 0 and result.post.kept_count == 0
    for needle in (b"prompt", b"Midjourney", b"location", b"QuickTime Title", b"Stable Diffusion", b"loci"):
        assert needle not in cleaned, needle
    _assert_idempotent(cleaned)


def test_synthetic_top_level_metadata_padding_and_unknown_boxes_dropped():
    raw = fixture_bytes("base_fast.m4a")
    base_boxes = _boxes(raw)
    mdat = next(b for b in base_boxes if b.type == b"mdat")
    mdat_raw = raw[mdat.start:mdat.end]
    head = make_free_box(16, b"HDRPAD")
    tail = b"".join([
        make_qt_udta_box(),
        make_mdta_meta_box(),                     # top-level ISO meta with mdta keys
        mp4_box(b"XMP_", xmp_packet()),
        mp4_box(b"meco", b"top level secret meco container"),
        make_uuid_box(UUID_C2PA, b"top level secret c2pa manifest"),
        make_uuid_box(UUID_XMP, xmp_packet()),
        make_uuid_box(bytes.fromhex("00112233445566778899aabbccddeeff"), b"vendor secret blob"),
        make_free_box(32),
        mp4_box(b"skip", b"SKIP" * 8),
        mp4_box(b"wide", b"WIDE" * 8),
        mp4_box(b"pnot", b"\x00" * 12),
        mp4_box(b"vend", b"unknown vendor box secret"),
        b"TRAILING-JUNK-AFTER-BOXES",
    ])
    ftyp = next(b for b in base_boxes if b.type == b"ftyp")
    mutated_buf = bytearray(raw[:ftyp.end] + head + raw[ftyp.end:] + tail)
    # Keep input stco offsets valid after inserting head before mdat.
    moov_pos = mutated_buf.find(b"stco", ftyp.end + len(head))
    if moov_pos >= 0:
        count = struct.unpack_from(">I", mutated_buf, moov_pos + 8)[0]
        for i in range(count):
            pos = moov_pos + 12 + i * 4
            struct.pack_into(">I", mutated_buf, pos, struct.unpack_from(">I", mutated_buf, pos)[0] + len(head))
    mutated = bytes(mutated_buf)
    insp = inspect_bytes(mutated)
    assert insp.supported and insp.format_key == "m4a" and insp.kind == "audio"
    groups = {f.group for f in insp.findings}
    assert {"MP4 padding", "Trailer", "QuickTime metadata", "iTunes metadata", "AI metadata",
            "XMP", "MP4 metadata", "C2PA", "MP4 uuid", "MP4 box"}.issubset(groups)
    names = {f.name for f in insp.findings}
    assert {"Top-level 'free' box", "Top-level 'skip' box", "Top-level 'wide' box", "Data after last MP4 box",
            "Additional metadata container (meco)", "Unknown top-level box 'vend'",
            "C2PA / JUMBF provenance manifest (uuid)"}.issubset(names)
    assert any("XMP packet (uuid)" in n for n in names)
    assert any(n.startswith("Vendor uuid box 00112233445566778899aabbccddeeff") for n in names)
    # The top-level mdta meta box is reported.
    assert sum(1 for f in insp.findings if f.name == "AI signal · com.apple.quicktime.prompt") == 1

    result = clean_bytes(mutated)
    cleaned = result.data
    assert result.post.metadata_count == 0 and result.post.kept_count == 0
    # Identical to cleaning the untouched base fixture.
    assert cleaned == clean_bytes(raw).data
    base_m4a_clean = clean_bytes(fixture_bytes("base.m4a")).data
    assert len(cleaned) == len(base_m4a_clean)
    assert _top_payload(cleaned, b"mdat") == _top_payload(base_m4a_clean, b"mdat")
    assert _top_payload(cleaned, b"mdat") == _top_payload(raw, b"mdat") == mdat_raw.split(b"mdat", 1)[1]
    for needle in (b"HDRPAD", b"SKIPPADDING", b"WIDE", b"pnot", b"meco", b"vend", b"TRAILING-JUNK",
                   b"QuickTime", b"Midjourney", b"Stable Diffusion", b"xmpmeta", b"c2pa", b"vendor secret",
                   b"top level secret", b"Prompt", b"prompt"):
        assert needle not in cleaned, needle
    _assert_idempotent(cleaned)


def test_nested_metadata_inside_trak_mdia_removed_but_technical_boxes_kept():
    hdlr = mp4_box(b"hdlr", b"\x00" * 8 + b"soun" + b"\x00" * 12)
    smhd = mp4_box(b"smhd", b"\x00" * 8)
    nested = b"".join([
        make_qt_udta_box(),
        make_mdta_meta_box(),
        make_uuid_box(UUID_C2PA, b"nested secret C2PA manifest"),
        make_uuid_box(UUID_XMP, xmp_packet()),
        mp4_box(b"meco", b"nested secret meco"),
        mp4_box(b"XMP_", xmp_packet()),
    ])
    mdia = mp4_box(b"mdia", hdlr + smhd + nested)
    trak = mp4_box(b"trak", mdia + make_qt_udta_box())
    moov = mp4_box(b"moov", trak + make_qt_udta_box())
    mdat = mp4_box(b"mdat", bytes(range(256)))
    raw = FTYP + moov + mdat

    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "m4a" and insp.kind == "audio"
    assert insp.metadata_count >= 20 and insp.ai_count >= 6
    labels = {lab for f in insp.findings if f.ai_signal for lab in f.ai_labels}
    assert {"AI prompt / workflow", "generative-AI tool reference", "IPTC AI source type",
            "C2PA provenance manifest"}.issubset(labels)

    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0
    expected = FTYP + mp4_box(b"moov", mp4_box(b"trak", mp4_box(b"mdia", hdlr + smhd))) + mdat
    assert cleaned == expected
    assert cleaned.endswith(mdat)
    for needle in (b"QuickTime", b"prompt", b"Midjourney", b"Stable Diffusion", b"nested secret",
                   b"xmpmeta", b"c2pa", b"meco", b"loci"):
        assert needle not in cleaned, needle
    _assert_idempotent(cleaned)


def test_mp4_audio_brand_and_soun_track_detection():
    mdat = mp4_box(b"mdat", b"\x00" * 32)
    brand_only = mp4_box(b"ftyp", b"M4A " + struct.pack(">I", 0) + b"M4A isommp42") + mp4_box(b"moov", b"") + mdat
    insp = inspect_bytes(brand_only)
    assert insp.supported and insp.format_key == "m4a" and insp.kind == "audio" and insp.mime == "audio/mp4"
    assert inspect_bytes(brand_only).format == "M4A"
    clean_bytes(brand_only)

    # A 'soun' handler alone (isom brand) also marks the file as M4A.
    hdlr = mp4_box(b"hdlr", b"\x00" * 8 + b"soun" + b"\x00" * 12)
    moov = mp4_box(b"moov", mp4_box(b"trak", mp4_box(b"mdia", hdlr)))
    soun_only = FTYP + moov + mdat
    insp2 = inspect_bytes(soun_only)
    assert insp2.supported and insp2.format_key == "m4a" and insp2.kind == "audio"
    # With a video handler present it is a normal MP4 video.
    vhdlr = mp4_box(b"hdlr", b"\x00" * 8 + b"vide" + b"\x00" * 12)
    both = FTYP + mp4_box(b"moov", mp4_box(b"trak", mp4_box(b"mdia", hdlr + vhdlr))) + mdat
    insp3 = inspect_bytes(both)
    assert insp3.supported and insp3.format_key == "mp4" and insp3.kind == "video" and insp3.mime == "video/mp4"
    assert "Tracks: soun (1), vide (1)." in insp3.notes


def test_mp4_serialized_notes_mention_lossless_strategy():
    insp = inspect_bytes(make_synthetic_mp4_with_mdta())
    joined = " ".join(insp.notes)
    assert "isom" in joined
    assert "mdat/moof media payloads are copied byte for byte" in joined
    assert "Chunk offsets" in joined


# ---------------------------------------------------------------------------
# Invalid inputs
# ---------------------------------------------------------------------------


def test_mp4_missing_moov_or_media_is_invalid():
    mdat = mp4_box(b"mdat", b"\x00" * 32)
    no_moov = FTYP + mdat
    assert detect_format(no_moov) == "mp4"
    with pytest.raises(InvalidMedia):
        clean_bytes(no_moov)
    insp = inspect_bytes(no_moov)
    assert not insp.supported and insp.format_key == "mp4" and "moov" in (insp.error or "")

    no_media = FTYP + mp4_box(b"moov", b"")
    assert detect_format(no_media) == "mp4"
    with pytest.raises(InvalidMedia):
        clean_bytes(no_media)
    insp = inspect_bytes(no_media)
    assert not insp.supported and "mdat" in (insp.error or "")

    with pytest.raises(InvalidMedia):
        clean_bytes(FTYP)


def test_mp4_malformed_boxes_are_invalid():
    mdat = mp4_box(b"mdat", b"\x00" * 32)
    # moov declares children that overrun its payload.
    bad_child = mp4_box(b"moov", struct.pack(">I", 64) + b"free" + b"\x00" * 8)
    broken = FTYP + bad_child + mdat
    with pytest.raises(InvalidMedia):
        clean_bytes(broken)
    insp = inspect_bytes(broken)
    assert not insp.supported and insp.format_key == "mp4"

    # A box header claiming more bytes than exist after valid boxes becomes a trailer.
    truncated_tail = FTYP + mp4_box(b"moov", b"") + mdat + struct.pack(">I", 10_000) + b"moov" + b"\x00" * 4
    insp2 = inspect_bytes(truncated_tail)
    assert insp2.supported
    assert any(f.group == "Trailer" for f in insp2.findings)
    assert clean_bytes(truncated_tail).data == FTYP + mp4_box(b"moov", b"") + mdat

    # parse_boxes in strict mode refuses container overruns / stray bytes.
    with pytest.raises(InvalidMedia):
        parse_boxes(struct.pack(">I", 100) + b"free" + b"\x00" * 4, 0, 12)
    with pytest.raises(InvalidMedia):
        parse_boxes(b"\x00\x00\x00\x08free" + b"\x01\x02\x03", 0, 11)
    # 64-bit box size (size==1) is understood.
    big = struct.pack(">I", 1) + b"mdat" + struct.pack(">Q", 24) + b"\x00" * 8
    boxes, consumed = parse_boxes(big, 0, len(big))
    assert consumed == 24 and boxes[0].type == b"mdat" and boxes[0].payload_start == 16
    with pytest.raises(InvalidMedia):
        parse_boxes(struct.pack(">I", 1) + b"mdat" + b"\x00" * 4, 0, 12)
    # uuid boxes need their 16-byte user type.
    with pytest.raises(InvalidMedia):
        parse_boxes(struct.pack(">I", 20) + b"uuid" + b"\x00" * 8, 0, 20)


def test_mp4_unknown_bytes_are_not_mp4():
    with pytest.raises(UnsupportedFormat):
        clean_bytes(b"not an mp4 file at all")
    assert detect_format(b"not an mp4 file at all") is None


# ---------------------------------------------------------------------------
# Real fixtures
# ---------------------------------------------------------------------------


def test_rich_m4a_removes_every_metadata_box_and_preserves_media():
    raw = make_m4a_rich()
    base = fixture_bytes("base_fast.m4a")
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "m4a" and insp.kind == "audio"
    assert insp.metadata_count >= 20 and insp.ai_count >= 5
    groups = {f.group for f in insp.findings}
    assert {"Trailer", "iTunes metadata", "MP4 padding", "AI metadata", "XMP", "MP4 metadata", "MP4 box",
            "C2PA", "MP4 uuid"}.issubset(groups)
    names = {f.name for f in insp.findings}
    assert {"Title", "Artist", "Encoder / software", "Comment", "Top-level 'free' box",
            "Top-level 'skip' box", "Additional metadata container (meco)",
            "Unknown top-level box 'vend'", "Data after last MP4 box"}.issubset(names)
    c2pa = next(f for f in insp.findings if f.group == "C2PA")
    assert "d8fec3d61b0e483c92975828877ec481" in c2pa.name + c2pa.detail
    assert "C2PA provenance manifest" in c2pa.ai_labels

    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0 and result.post.kept_count == 0
    # Byte-identical to cleaning the untouched faststart fixture.
    base_clean = clean_bytes(base).data
    assert cleaned == base_clean
    # base.m4a keeps non-faststart [ftyp, mdat, moov] order while base_fast.m4a is [ftyp, moov, mdat].
    base_m4a_clean = clean_bytes(fixture_bytes("base.m4a")).data
    assert len(cleaned) == len(base_m4a_clean)
    assert _top_payload(cleaned, b"mdat") == _top_payload(base_m4a_clean, b"mdat")
    assert len(cleaned) == 7186

    # mdat payload (the AAC access units) is untouched; moov is the metadata-free moov.
    assert _top_payload(cleaned, b"mdat") == _top_payload(raw, b"mdat") == _top_payload(base, b"mdat")
    assert _top_payload(cleaned, b"moov") == _top_payload(base_clean, b"moov")
    # Every chunk offset points into the (single) mdat payload.
    mdat_box = next(b for b in _boxes(cleaned) if b.type == b"mdat")
    offsets = _all_stco_offsets(cleaned)
    assert offsets and all(mdat_box.payload_start <= o < mdat_box.end for o in offsets)

    for needle in (b"TRAILING-M4A-JUNK", b"SKIPPADDING", b"secret meco", b"unknown vendor", b"M4A-JUNK",
                   b"xmpmeta", b"Midjourney", b"Stable Diffusion", b"Probe Song", b"Probe Artist",
                   b"Lavf63", b"c2pa", b"meco", b"vend", b"XMP_"):
        assert needle not in cleaned, needle
    _assert_idempotent(cleaned)


def test_rich_m4a_ffprobe_and_ffmpeg_verify(tmp_path):
    if not (ffmpeg_decode_hash and __import__("shutil").which("ffmpeg") and __import__("shutil").which("ffprobe")):
        pytest.skip("FFmpeg/ffprobe not installed")
    raw = make_m4a_rich()
    cleaned = clean_bytes(raw).data
    before = _write(tmp_path, "before.m4a", raw)
    after = _write(tmp_path, "after.m4a", cleaned)
    # Decoded PCM is identical before and after cleaning.
    assert ffmpeg_decode_hash(before, "0:a:0") == ffmpeg_decode_hash(after, "0:a:0")
    tags = ffprobe_tag_text(after)
    for secret in ("Probe Song", "Probe Artist", "secret comment", "Lavf63", "Midjourney", "Stable Diffusion"):
        assert secret not in tags, secret


def test_mutagen_written_itunes_tags_freeform_cover_and_location_removed():
    from mutagen.mp4 import MP4, MP4Cover

    base = fixture_bytes("base_fast.m4a")
    audio = MP4(io.BytesIO(base))
    audio["\xa9nam"] = ["Mutagen Title Secret"]
    audio["\xa9ART"] = ["Mutagen Artist Secret"]
    audio["\xa9alb"] = ["Secret Album"]
    audio["\xa9gen"] = ["Synthwave"]
    audio["\xa9day"] = ["2024"]
    audio["\xa9cmt"] = ["Generated with Stable Diffusion prompt: secret mutagen comment"]
    audio["\xa9too"] = ["Midjourney v6"]
    audio["\xa9xyz"] = ["+40.7128-074.0060/"]
    audio["cprt"] = ["Secret Copyright"]
    audio["desc"] = ["Secret Description"]
    audio["\xa9lyr"] = ["Secret lyrics line"]
    audio["covr"] = [MP4Cover(b"\x89PNG\r\n\x1a\n" + b"fakecovrdata" * 4, imageformat=MP4Cover.FORMAT_PNG)]
    audio["----:com.apple.iTunes:prompt"] = [b"prompt: secret freeform workflow"]
    audio["----:com.apple.iTunes:ISRC"] = [b"USABC2400001"]
    buf = io.BytesIO(base)
    audio.save(buf)
    raw = buf.getvalue()
    assert len(raw) > len(base) and detect_format(raw) == "mp4"

    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "m4a" and insp.kind == "audio"
    assert insp.ai_count == 3
    names = {f.name: f for f in insp.findings}
    for expected in ("Title", "Artist", "Album", "Genre", "Date", "AI signal · Encoder / software",
                     "AI signal · Comment", "Lyrics", "Copyright", "Location (ISO 6709)", "Description",
                     "Cover art (PNG)", "Freeform com.apple.iTunes:ISRC",
                     "AI signal · Freeform com.apple.iTunes:prompt"):
        assert expected in names, expected
    assert names["Title"].detail == "Mutagen Title Secret"
    assert names["Cover art (PNG)"].group == "Artwork"
    assert names["AI signal · Comment"].ai_labels == ["AI prompt / workflow"]
    assert names["AI signal · Freeform com.apple.iTunes:prompt"].ai_labels == ["AI prompt / workflow"]
    assert names["AI signal · Encoder / software"].ai_labels == ["generative-AI tool reference"]

    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0
    assert cleaned == clean_bytes(base).data
    for needle in (b"Mutagen", b"Secret", b"Midjourney", b"Stable Diffusion", b"freeform", b"Synthwave",
                   b"fakecovrdata", b"USABC2400001"):
        assert needle not in cleaned, needle
    _assert_idempotent(cleaned)


def test_base_audio_fixtures_clean_and_are_reported():
    fast_clean = clean_bytes(fixture_bytes("base_fast.m4a")).data
    for name in ("base.m4a", "base_fast.m4a"):
        raw = fixture_bytes(name)
        insp = inspect_bytes(raw)
        assert insp.supported and insp.format_key == "m4a" and insp.kind == "audio"
        assert insp.metadata_count == (5 if name == "base_fast.m4a" else 6)
        names = {f.name for f in insp.findings}
        assert {"Title", "Artist", "Encoder / software", "Comment", "Top-level 'free' box"}.issubset(names)
        if name == "base.m4a":
            assert "3GPP location (loci)" in names
        result = clean_bytes(raw)
        assert result.post.metadata_count == 0
        if name == "base_fast.m4a":
            assert result.data == fast_clean
        else:
            assert len(result.data) == len(fast_clean)
            assert _top_payload(result.data, b"mdat") == _top_payload(fast_clean, b"mdat")
        for needle in (b"Probe Song", b"Probe Artist", b"secret comment", b"Lavf63", b"loci", b"free"):
            assert needle not in result.data, (name, needle)


def test_base_mp4_video_cleans_audio_metadata_and_patches_chunk_offsets():
    raw = fixture_bytes("base.mp4")
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "mp4" and insp.kind == "video" and insp.format == "MP4"
    assert insp.metadata_count == 6 and insp.ai_count == 0
    names = {f.name for f in insp.findings}
    assert {"Title", "Artist", "Encoder / software", "Comment", "3GPP location (loci)",
            "Top-level 'free' box"}.issubset(names)
    assert "vide (1)" in " ".join(insp.notes) and "soun (1)" in " ".join(insp.notes)

    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0
    assert len(cleaned) < len(raw)
    assert "Tracks: vide (1), soun (1)." in result.post.notes
    for needle in (b"Probe Song", b"Probe Artist", b"secret comment", b"Lavf63", b"loci", b"free", b"ilst",
                   b"udta", b"meta"):
        assert needle not in cleaned, needle
    assert _top_payload(cleaned, b"mdat") == _top_payload(raw, b"mdat")

    # Chunk offsets moved with the mdat and point inside its payload.
    old_offsets = _all_stco_offsets(raw)
    new_offsets = _all_stco_offsets(cleaned)
    assert len(old_offsets) == len(new_offsets) and old_offsets != new_offsets
    mdat_box = next(b for b in _boxes(cleaned) if b.type == b"mdat")
    assert all(mdat_box.payload_start <= o < mdat_box.end for o in new_offsets)
    mdat_old = next(b for b in _boxes(raw) if b.type == b"mdat")
    delta = mdat_box.payload_start - mdat_old.payload_start
    assert len(old_offsets) >= 2 and delta < 0
    assert new_offsets == [o + delta for o in old_offsets]
    _assert_idempotent(cleaned)


@requires_ffmpeg
def test_base_mp4_ffmpeg_decodes_identically_after_cleaning(tmp_path):
    raw = fixture_bytes("base.mp4")
    cleaned = clean_bytes(raw).data
    before = _write(tmp_path, "before.mp4", raw)
    after = _write(tmp_path, "after.mp4", cleaned)
    for stream in ("0:v:0", "0:a:0"):
        assert ffmpeg_decode_hash(before, stream) == ffmpeg_decode_hash(after, stream)
    tags = ffprobe_tag_text(after)
    for secret in ("Probe Song", "Probe Artist", "secret comment", "Lavf63"):
        assert secret not in tags, secret


# ---------------------------------------------------------------------------
# Fragmented MP4 (moof/mfra/tfra/sidx/tfhd)
# ---------------------------------------------------------------------------


def _make_fragmented(tmp_path: Path, name: str, extra_flags: str = "") -> Path | None:
    out = tmp_path / name
    ok = ffmpeg_make(
        ["-f", "lavfi", "-i", "testsrc=size=128x96:rate=15:duration=0.6",
         "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=22050:duration=0.6",
         "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-g", "5",
         "-c:a", "aac", "-b:a", "48k",
         "-movflags", "+frag_keyframe+empty_moov+default_base_moof" + extra_flags],
        out,
    )
    if not ok:
        return None
    return out


@requires_ffmpeg
def test_fragmented_mp4_injected_metadata_removed_and_tfra_patched(tmp_path):
    src = _make_fragmented(tmp_path, "frag.mp4")
    if src is None:
        pytest.skip("FFmpeg lacks libx264/aac encoders needed to build a fragmented MP4")
    base = src.read_bytes()
    base_clean = clean_bytes(base).data
    boxes = _boxes(base)
    types = [b.type for b in boxes]
    assert b"moof" in types and b"mfra" in types and b"ftyp" in types
    ftyp = boxes[0]
    # tfra offsets in the clean base point at moof boxes.
    raw_tfra = _tfra_moof_offsets(base)
    assert raw_tfra and all(base[o + 4:o + 8] == b"moof" for o in raw_tfra)

    # Inject: padding after ftyp, metadata boxes before mfra, and a trailer.
    before_mfra = next(b for b in boxes if b.type == b"mfra")
    hdr_pad = make_free_box(24, b"FRAGHDR")
    injected = b"".join([
        make_free_box(48, b"FRAGPAD"),
        mp4_box(b"XMP_", xmp_packet()),
        make_uuid_box(UUID_C2PA, b"frag c2pa prompt: secret fragmented midjourney manifest"),
        mp4_box(b"meco", b"frag secret meco metadata"),
        make_uuid_box(bytes.fromhex("00112233445566778899aabbccddeeff"), b"frag vendor secret uuid"),
    ])
    mutated_buf = bytearray(
        base[:ftyp.end] + hdr_pad + base[ftyp.end:before_mfra.start]
        + injected + base[before_mfra.start:] + b"FRAGMENTED-TRAILER-JUNK"
    )
    # Keep input tfra moof_offset values valid after inserting hdr_pad before the moof boxes.
    _shift_tfra_offsets(mutated_buf, ftyp.end, len(hdr_pad))
    mutated = bytes(mutated_buf)

    insp = inspect_bytes(mutated)
    assert insp.supported and insp.format_key == "mp4" and insp.kind == "video"
    groups = {f.group for f in insp.findings}
    assert {"MP4 padding", "XMP", "C2PA", "MP4 metadata", "MP4 uuid", "Trailer"}.issubset(groups)
    assert insp.ai_count >= 4
    labels = {lab for f in insp.findings if f.ai_signal for lab in f.ai_labels}
    assert {"IPTC AI source type", "AI prompt / workflow", "generative-AI tool reference"}.issubset(labels)

    result = clean_bytes(mutated)
    cleaned = result.data
    assert result.post.metadata_count == 0
    # Every injected box was removed and the original layout restored.
    assert cleaned == base_clean
    clean_types = [b.type for b in _boxes(cleaned)]
    assert b"XMP_" not in clean_types and b"uuid" not in clean_types and b"meco" not in clean_types
    assert clean_types.count(b"free") == 0
    # mdat and moof payloads are byte-identical to the base file (shifted only).
    for typ in (b"mdat", b"moof"):
        assert [cleaned[b.payload_start:b.end] for b in _boxes(cleaned) if b.type == typ] == \
               [base[b.payload_start:b.end] for b in boxes if b.type == typ]

    # tfra moof offsets were recalculated and point at moof box starts.
    new_tfra = _tfra_moof_offsets(cleaned)
    assert new_tfra and new_tfra != raw_tfra
    assert new_tfra == _tfra_moof_offsets(base_clean)
    for off in new_tfra:
        assert cleaned[off + 4:off + 8] == b"moof"
        assert any(b.start == off and b.type == b"moof" for b in _boxes(cleaned))
    assert min(new_tfra) < min(raw_tfra)  # everything moved earlier

    # Decoding both streams gives identical PCM/planes before and after.
    before = _write(tmp_path, "frag_before.mp4", mutated)
    after = _write(tmp_path, "frag_after.mp4", cleaned)
    for stream in ("0:v:0", "0:a:0"):
        assert ffmpeg_decode_hash(before, stream) == ffmpeg_decode_hash(after, stream)
    tags = ffprobe_tag_text(after)
    for secret in ("Midjourney", "Stable Diffusion", "frag secret", "secret fragmented"):
        assert secret not in tags, secret
    _assert_idempotent(cleaned)


@requires_ffmpeg
def test_fragmented_mp4_global_sidx_runs_clean_and_decodes(tmp_path):
    src = _make_fragmented(tmp_path, "frag_sidx.mp4", "+global_sidx")
    if src is None:
        pytest.skip("FFmpeg lacks libx264/aac encoders needed to build a fragmented MP4")
    base = src.read_bytes()
    sidx_boxes = [b for b in _boxes(base) if b.type == b"sidx"]
    if not sidx_boxes:
        pytest.skip("This FFmpeg build did not write sidx boxes with +global_sidx")
    first, last = sidx_boxes[0], sidx_boxes[-1]
    moof0 = next(b for b in _boxes(base) if b.type == b"moof")
    # Sanity: the untouched ffmpeg sidx boxes resolve to the first moof.
    assert first.end + _sidx_first_offset(base, first) == moof0.start
    assert last.end + _sidx_first_offset(base, last) == moof0.start

    # Real-world-style padding between the segment index and the first moof,
    # with the (non-zero) first_offset values adjusted so the file stays valid.
    pad = make_free_box(40, b"SIDXPAD")
    mutated = bytearray(
        base[:last.end] + pad + base[last.end:]
        + mp4_box(b"XMP_", xmp_packet()) + b"SIDX-TRAILER"
    )
    for box in sidx_boxes:
        off = _sidx_first_offset(bytes(mutated), box)
        _set_sidx_first_offset(mutated, box, off + len(pad))
    # Keep input tfra moof_offset values valid after inserting pad before the moof boxes.
    _shift_tfra_offsets(mutated, last.end, len(pad))
    mutated = bytes(mutated)
    shifted_moof = moof0.start + len(pad)
    assert mutated[shifted_moof + 4:shifted_moof + 8] == b"moof"
    for box in sidx_boxes:
        assert box.end + _sidx_first_offset(mutated, box) == shifted_moof
    insp = inspect_bytes(mutated)
    assert insp.supported and insp.format_key == "mp4"
    assert {"MP4 padding", "XMP", "Trailer"}.issubset({f.group for f in insp.findings})

    result = clean_bytes(mutated)
    cleaned = result.data
    assert result.post.metadata_count == 0
    assert cleaned == clean_bytes(base).data
    new_sidx = [b for b in _boxes(cleaned) if b.type == b"sidx"]
    assert len(new_sidx) == len(sidx_boxes)
    new_moof = next(b for b in _boxes(cleaned) if b.type == b"moof")
    # Both first_offset values were rebased: the trailing sidx now sits right
    # before the moof (0), the leading one skips the second sidx again (64).
    assert [(_sidx_first_offset(cleaned, b)) for b in new_sidx] == \
           [(_sidx_first_offset(base, b)) for b in sidx_boxes]
    assert [b.end + _sidx_first_offset(cleaned, b) for b in new_sidx] == [new_moof.start] * len(new_sidx)
    assert b"SIDXPAD" not in cleaned and b"SIDX-TRAILER" not in cleaned

    before = _write(tmp_path, "sidx_before.mp4", mutated)
    after = _write(tmp_path, "sidx_after.mp4", cleaned)
    for stream in ("0:v:0", "0:a:0"):
        assert ffmpeg_decode_hash(before, stream) == ffmpeg_decode_hash(after, stream)
    _assert_idempotent(cleaned)


def _make_sidx(version: int, first_offset: int) -> bytes:
    """Minimal sidx with one reference: payload 36 B (v0) / 44 B (v1)."""
    if version == 0:
        timing = struct.pack(">II", 0, first_offset)          # EPT u32, first_offset u32
    else:
        timing = struct.pack(">QQ", 0, first_offset)          # EPT u64, first_offset u64
    payload = (
        bytes([version, 0, 0, 0])                             # version, flags
        + struct.pack(">I", 1)                                # reference_ID
        + struct.pack(">I", 1000)                             # timescale
        + timing
        + b"\x00\x00"                                         # reserved
        + struct.pack(">H", 1)                                # reference_count
        + struct.pack(">III", 500, 0, 0)                      # one reference
    )
    return mp4_box(b"sidx", payload)


@pytest.mark.parametrize("version", [0, 1])
def test_sidx_first_offset_is_rebased_after_removing_padding(version):
    """A sidx with a non-zero first_offset that skips a padding box is rebased."""
    free_between = make_free_box(24, b"BETWEEN")
    mdat = mp4_box(b"mdat", b"\x00" * 32)
    pad_before = make_free_box(16, b"BEFORE")
    moov = mp4_box(b"moov", b"")
    raw = FTYP + moov + pad_before + _make_sidx(version, 24) + free_between + mdat
    sidx_box = next(b for b in _boxes(raw) if b.type == b"sidx")
    # first_offset=24 skips exactly the 24-byte free box and lands on mdat.
    assert _sidx_first_offset(raw, sidx_box) == 24
    assert raw[sidx_box.end + 24 + 4:sidx_box.end + 24 + 8] == b"mdat"

    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "mp4"
    assert sum(1 for f in insp.findings if f.name == "Top-level 'free' box") == 2

    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0
    assert cleaned == FTYP + moov + _make_sidx(version, 0) + mdat
    new_sidx = [b for b in _boxes(cleaned) if b.type == b"sidx"][0]
    assert _sidx_first_offset(cleaned, new_sidx) == 0
    assert cleaned[new_sidx.end + 4:new_sidx.end + 8] == b"mdat"
    _assert_idempotent(cleaned)


def test_sidx_first_offset_pointing_into_removed_box_is_refused():
    free_between = make_free_box(24, b"BETWEEN")
    mdat = mp4_box(b"mdat", b"\x00" * 32)
    # first_offset=8 targets the middle of the removable free box.
    raw = FTYP + mp4_box(b"moov", b"") + _make_sidx(0, 8) + free_between + mdat
    assert detect_format(raw) == "mp4"
    with pytest.raises(InvalidMedia):
        clean_bytes(raw)


def test_tfhd_base_data_offset_is_rebased_after_removing_padding():
    """A moof with absolute tfhd base_data_offset is shifted with its mdat."""
    mfhd = mp4_box(b"mfhd", b"\x00\x00\x00\x00" + struct.pack(">I", 1))

    def tfhd(offset: int) -> bytes:
        # fullbox version 0, flags 0x000001 (base-data-offset-present), track 1
        return mp4_box(b"tfhd", b"\x00\x00\x00\x01" + struct.pack(">I", 1) + struct.pack(">Q", offset))

    def make_moof(offset: int) -> bytes:
        return mp4_box(b"moof", mfhd + mp4_box(b"traf", tfhd(offset)))

    moov = mp4_box(b"moov", b"")
    pad = make_free_box(64, b"TFHDPAD")
    moof_len = len(make_moof(0))
    mdat = mp4_box(b"mdat", b"\x00" * 64)
    # Layout: ftyp | moov | free | moof | mdat; offset points at the mdat payload.
    old_mdat_start = len(FTYP) + len(moov) + len(pad) + moof_len
    old_mdat_payload = old_mdat_start + 8
    raw = FTYP + moov + pad + make_moof(old_mdat_payload) + mdat
    assert raw[old_mdat_start:old_mdat_start + 8] == struct.pack(">I", 72) + b"mdat"

    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "mp4"
    assert any(f.group == "MP4 padding" for f in insp.findings)
    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0
    new_mdat_payload = len(FTYP) + len(moov) + moof_len + 8
    expected = FTYP + moov + make_moof(new_mdat_payload) + mdat
    assert cleaned == expected
    assert len(cleaned) == len(raw) - len(pad)

    new_moof = next(b for b in _boxes(cleaned) if b.type == b"moof")
    payload = cleaned[new_moof.payload_start:new_moof.end]
    i = payload.index(b"tfhd")  # index of the type field: box start + 4
    track_id = struct.unpack_from(">I", payload, i + 8)[0]
    base_off = struct.unpack_from(">Q", payload, i + 12)[0]
    new_mdat = next(b for b in _boxes(cleaned) if b.type == b"mdat")
    assert track_id == 1
    assert base_off == new_mdat.payload_start == new_mdat_payload
    assert base_off < old_mdat_payload

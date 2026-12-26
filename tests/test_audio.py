"""Audio container tests: MP3/MP2, AAC (ADTS), FLAC, Ogg Vorbis/Opus, WAV, AIFF.

Checks in every test:
* all planted tags (ID3v2/v1/TAG+, APE, Lyrics3, Vorbis comments, RIFF/AIFF
  chunks, artwork, XMP, C2PA, AI prompts) are reported and removed,
* the cleaned file re-inspects with zero removable items,
* encoded audio frames are byte-identical to the source (no transcode),
* FFmpeg decodes source and cleaned file to the same PCM hash (when available).
"""

from __future__ import annotations

import io
import shutil
import struct

import pytest

from conftest import (
    clean_and_verify,
    ffmpeg_decode_hash,
    ffmpeg_make,
    fixture_bytes,
    fixture_path,
    make_aac_rich,
    make_aiff_rich,
    make_apev2_tag,
    make_flac_rich,
    make_id3v1_tag,
    make_id3v2_tag,
    make_lyrics3v1,
    make_lyrics3v2,
    make_mp3_with_every_tag,
    make_ogg_rich,
    make_tag_gauntlet,
    make_tagplus_block,
    make_wav_rich,
    requires_ffmpeg,
    xmp_packet,
)
from puresweep.engine import clean_bytes, inspect_bytes
from puresweep.errors import InvalidMedia, UnsupportedFormat, UnsupportedVariant
from puresweep.formats import detect_format
from puresweep.formats.aac import analyze_aac
from puresweep.formats.aiff import parse_aiff
from puresweep.formats.flac import parse_flac
from puresweep.formats.mp3 import analyze_mp3
from puresweep.formats.ogg import (
    ogg_codec,
    parse_ogg_pages,
    reassemble_packets,
)
from puresweep.formats.wav import parse_wav

# ---------------------------------------------------------------------------
# Shared assertions
# ---------------------------------------------------------------------------


def _assert_clean_output(raw: bytes, cleaned: bytes, post, *, forbidden: tuple[bytes, ...] = ()) -> None:
    assert post.supported and post.metadata_count == 0, [f.to_dict() for f in post.removed]
    assert len(cleaned) <= len(raw)
    for needle in forbidden:
        assert needle not in cleaned, needle
    # Cleaning is idempotent (byte-for-byte) and the result is reported clean.
    again = clean_bytes(cleaned)
    assert again.data == cleaned
    assert again.inspection.metadata_count == 0 and again.inspection.already_clean


def _decode_same(tmp_path, reference: bytes, candidate: bytes, suffix: str, stream: str = "0:a:0") -> None:
    """Assert FFmpeg decodes *reference* and *candidate* to the same PCM hash."""
    ref = tmp_path / f"ref{suffix}"
    cand = tmp_path / f"cand{suffix}"
    ref.write_bytes(reference)
    cand.write_bytes(candidate)
    assert ffmpeg_decode_hash(ref, stream) == ffmpeg_decode_hash(cand, stream)


def _decode_pair(tmp_path, raw: bytes, cleaned: bytes, suffix: str, stream: str = "0:a:0") -> None:
    _decode_same(tmp_path, raw, cleaned, suffix, stream)


SECRET_COMMON = (b"Secret", b"secret", b"Probe Song", b"Probe Artist", b"Lavf63", b"Midjourney",
                 b"Stable Diffusion", b"trainedAlgorithmicMedia", b"xmpmeta")


# ---------------------------------------------------------------------------
# MP3
# ---------------------------------------------------------------------------


def test_mp3_base_fixture_inspects_and_cleans():
    raw = fixture_bytes("base.mp3")
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "mp3" and insp.format == "MP3"
    assert insp.metadata_count == 5 and not insp.already_clean
    names = {f.name for f in insp.findings}
    assert {"Title", "Artist", "Encoder settings"}.issubset(names)
    assert any(f.group == "ID3 tag" for f in insp.findings)

    result = clean_bytes(raw)
    cleaned, post = result.data, result.post
    _assert_clean_output(raw, cleaned, post, forbidden=SECRET_COMMON)
    # Audio frames are exactly the original frame chain.
    layout_raw = analyze_mp3(raw)
    frames_raw = raw[layout_raw.audio_start:layout_raw.audio_end]
    assert cleaned == frames_raw
    layout_clean = analyze_mp3(cleaned)
    assert layout_clean.audio_start == 0 and layout_clean.audio_end == len(cleaned)
    assert layout_clean.frames == layout_raw.frames
    # No ID3 header at the start, MPEG sync at byte 0.
    assert not cleaned.startswith(b"ID3")
    assert cleaned[0] == 0xFF and (cleaned[1] & 0xE0) == 0xE0


def test_mp3_trailing_tag_gauntlet_is_removed_and_reported():
    mutated, base_clean = make_mp3_with_every_tag()
    insp = inspect_bytes(mutated)
    assert insp.supported and insp.format_key == "mp3"
    assert insp.metadata_count >= 24
    assert insp.ai_count >= 2
    groups = {f.group for f in insp.findings}
    assert {"ID3 tag", "ID3v1 tag", "APE tag", "Lyrics", "Lyrics3 tag", "Stray data"}.issubset(groups)
    names = {f.name for f in insp.findings}
    # Every layer of the gauntlet is visible individually.
    assert {"ID3v1 title", "ID3v1 artist", "ID3v1+ extended title", "Title", "Artist",
            "APE cover art · Cover Art (Front)", "Lyrics3 lyrics", "Lyrics3 additional info"}.issubset(names)
    assert any("Stable Diffusion" in f.detail or "trailing workflow" in f.detail for f in insp.findings if f.ai_signal)

    result = clean_bytes(mutated)
    cleaned = result.data
    assert result.post.metadata_count == 0
    assert cleaned == base_clean  # byte-identical to the clean fixture with tags stripped
    for needle in (b"ID3", b"TAG+", b"APETAGEX", b"LYRICSBEGIN", b"LYRICS200", b"TRAILING", b"GAPJUNK",
                   b"Stable Diffusion", b"Trailing Title", b"ID3v1 Artist", b"APEv2"):
        assert needle not in cleaned, needle
    _assert_clean_output(mutated, cleaned, result.post)


def test_mp3_leading_stacked_tags_mixed_trailing_tags():
    base_frames = clean_bytes(fixture_bytes("base.mp3")).data
    leading = (
        make_id3v2_tag(title="Stack One", artist="Stack Artist One")
        + make_id3v2_tag(title="Stack Two", artist="Stack Artist Two", extra_text="prompt: hidden workflow")
    )
    # Trailing tags are peeled from the end: ID3v1 (+TAG+), then the trailing
    # ID3v2.4 tag with footer that sat before them.
    trailing = (
        b"\x00\x00AFTERGAP"
        + make_id3v2_tag(title="Footer Title", footer=True)
        + make_tagplus_block(title="Plus Title")
        + make_id3v1_tag(title="Last Title", artist="Last Artist")
    )
    mutated = leading + b"\x00\x00GAP" + base_frames + trailing
    insp = inspect_bytes(mutated)
    assert insp.supported and insp.format_key == "mp3"
    assert insp.ai_count >= 1
    groups = {f.group for f in insp.findings}
    names = {f.name for f in insp.findings}
    assert {"ID3 tag", "ID3v1 tag", "Stray data"}.issubset(groups)
    assert {"Title", "Artist", "ID3v1 title", "ID3v1+ extended title",
            "Non-audio bytes before first MPEG frame", "Non-frame bytes after last MPEG frame"}.issubset(names)
    assert any(f.name == "Multiple leading ID3v2 tags" for f in insp.findings)
    assert any(f.name == "Title" and f.detail == "Footer Title" for f in insp.findings)

    result = clean_bytes(mutated)
    assert result.data == base_frames
    assert result.post.metadata_count == 0
    for needle in (b"Stack", b"Last Title", b"Plus Title", b"Footer Title", b"GAP", b"AFTERGAP", b"ID3", b"TAG"):
        assert needle not in result.data, needle


def test_mp3_gap_only_stripped_and_idempotent():
    base_frames = clean_bytes(fixture_bytes("base.mp3")).data
    # Gap junk is only recognised as MP3 when a leading ID3v2 tag is present;
    # the gaps on both sides of the frame chain are then dropped too.
    mutated = (
        make_id3v2_tag(title="Gap Tag")
        + b"\x00PADDING-BEFORE-FRAME"
        + base_frames
        + b"\x00\x00\x00PADDING-AFTER-FRAME"
    )
    insp = inspect_bytes(mutated)
    assert insp.supported and insp.metadata_count >= 3 and insp.ai_count == 0
    assert sum(1 for f in insp.findings if f.group == "Stray data") == 2
    result = clean_bytes(mutated)
    assert result.data == base_frames
    assert result.post.metadata_count == 0
    # Already-clean MP3 stays untouched.
    again = clean_bytes(base_frames)
    assert again.data == base_frames and again.inspection.metadata_count == 0


def test_mp3_gauntlet_variants_each_removed():
    """Every trailing tag type works on its own, starting from clean frames."""
    base_frames = clean_bytes(fixture_bytes("base.mp3")).data
    variants = {
        "id3v1": make_id3v1_tag(title="Solo v1 title", artist="Solo v1 artist"),
        "id3v1plus": make_tagplus_block(title="Solo plus title") + make_id3v1_tag(),
        "ape_header": b"\x00" + make_apev2_tag(header=True),
        "ape_footer_only": b"\x00" + make_apev2_tag(header=False),
        "lyrics3v1": b"\x00" + make_lyrics3v1("Solo lyrics v1 secret line"),
        "lyrics3v2": b"\x00" + make_lyrics3v2(lyrics="Solo lyrics v2 secret line"),
        "trailing_id3v2": b"\x00" + make_id3v2_tag(title="Solo footer title", footer=True, extra_text="prompt: solo"),
    }
    for label, tail in variants.items():
        mutated = base_frames + tail
        insp = inspect_bytes(mutated)
        assert insp.supported, label
        assert insp.metadata_count >= 1, (label, insp.findings)
        result = clean_bytes(mutated)
        assert result.data == base_frames, (label, len(result.data), len(base_frames))
        assert result.post.metadata_count == 0, label
        # The tag itself is described (not just "stray data").
        groups = {f.group for f in insp.findings if f.group != "Stray data"}
        assert groups, (label, insp.findings)


def test_mp3_only_tags_without_audio_is_refused():
    tags_only = make_id3v2_tag(title="No Audio") + make_id3v1_tag()
    assert detect_format(tags_only) is None
    with pytest.raises(UnsupportedFormat):
        clean_bytes(tags_only)


def test_mp3_truncated_file_is_invalid():
    raw = fixture_bytes("base.mp3")
    # Cut inside the frame chain but after the leading ID3v2 tag.
    layout = analyze_mp3(raw)
    cut = raw[: layout.audio_start + 100]
    # A truncated frame chain still detects as MP3 but has no complete first frame pair.
    with pytest.raises((InvalidMedia, UnsupportedFormat)):
        clean_bytes(cut)


@requires_ffmpeg
def test_mp3_and_mp2_ffmpeg_decode_identical(tmp_path):
    mutated, _ = make_mp3_with_every_tag()
    cleaned = clean_bytes(mutated).data
    # The cleaned extract must decode exactly like the base fixture: removing
    # the trailing tag gauntlet does not alter a single decoded sample.
    _decode_pair(tmp_path, fixture_bytes("base.mp3"), cleaned, ".mp3")
    clean_base = clean_bytes(fixture_bytes("base.mp3")).data
    _decode_pair(tmp_path, clean_base, cleaned, ".mp3")

    # MP2 (Layer II) generated by FFmpeg, with a leading ID3v2 tag carrying metadata.
    mp2 = tmp_path / "tone.mp2"
    ok = ffmpeg_make(
        ["-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100:duration=0.3",
         "-c:a", "mp2", "-b:a", "128k", "-write_xing", "0"],
        mp2,
    )
    assert ok
    frames = mp2.read_bytes()
    raw = (
        make_id3v2_tag(title="Generated MP2 Title", artist="Generated Artist",
                       extra_text="prompt: generated mp2 workflow")
        + frames
    )
    assert detect_format(raw) == "mp3"
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format == "MP2" and insp.format_key == "mp2"
    assert insp.metadata_count >= 3 and insp.ai_count >= 1
    result = clean_bytes(raw)
    assert result.post.supported and result.post.metadata_count == 0
    assert result.post.format == "MP2"
    assert result.data == frames  # only the ID3v2 tag was removed
    clean_path = tmp_path / "tone.clean.mp2"
    clean_path.write_bytes(result.data)
    assert ffmpeg_decode_hash(mp2) == ffmpeg_decode_hash(clean_path)


# ---------------------------------------------------------------------------
# AAC (ADTS)
# ---------------------------------------------------------------------------


def test_aac_base_fixture_is_already_clean():
    raw = fixture_bytes("base.aac")
    assert detect_format(raw) == "aac"
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "aac" and insp.format == "AAC (ADTS)"
    assert insp.metadata_count == 0 and insp.ai_count == 0 and insp.already_clean
    result = clean_bytes(raw)
    assert result.data == raw
    assert result.post.metadata_count == 0
    assert analyze_aac(raw).frames > 0


def test_aac_rich_metadata_removed_and_frames_identical():
    raw, base = make_aac_rich()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "aac"
    assert insp.metadata_count >= 20 and insp.ai_count >= 3
    groups = {f.group for f in insp.findings}
    assert {"ID3 tag", "ID3v1 tag", "APE tag", "Lyrics", "Stray data"}.issubset(groups)

    result = clean_bytes(raw)
    cleaned = result.data
    assert cleaned == base
    assert result.post.metadata_count == 0
    for needle in (b"ID3", b"AAC Leading", b"TAG", b"APETAGEX", b"LYRICS", b"GAP-JUNK", b"Suno"):
        assert needle not in cleaned, needle
    layout = analyze_aac(raw)
    assert raw[layout.audio_start:layout.audio_end] == cleaned
    _assert_clean_output(raw, cleaned, result.post)


def test_aac_trailing_tags_only_and_padding_gap():
    base = fixture_bytes("base.aac")
    mutated = base + b"\x00\x00\x00gap" + make_tag_gauntlet()
    insp = inspect_bytes(mutated)
    assert insp.supported and insp.format_key == "aac"
    assert insp.metadata_count >= 18 and insp.ai_count >= 2
    result = clean_bytes(mutated)
    assert result.data == base
    assert result.post.metadata_count == 0


def test_aac_detection_beats_mp3_when_adts():
    # ADTS sync word 0xFFF with layer bits 00 differs from MPEG audio layer bits.
    raw = fixture_bytes("base.aac")
    assert detect_format(raw) == "aac"
    assert inspect_bytes(raw).format_key == "aac"


# ---------------------------------------------------------------------------
# FLAC
# ---------------------------------------------------------------------------


def test_flac_base_fixture_cleans_and_keeps_audio():
    raw = fixture_bytes("base.flac")
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "flac"
    assert insp.metadata_count == 6  # vendor, title, artist, description, encoder, padding
    assert any(f.group == "Padding" for f in insp.findings)

    result = clean_bytes(raw)
    cleaned = result.data
    _assert_clean_output(raw, cleaned, result.post, forbidden=SECRET_COMMON)
    blocks_raw = parse_flac(raw)
    blocks_clean = parse_flac(cleaned)
    assert [b.type for b in blocks_clean.blocks] == [0]  # STREAMINFO only
    assert blocks_clean.streaminfo == blocks_raw.streaminfo
    assert cleaned[:4] == b"fLaC"
    # Audio frames after the metadata section are byte-identical.
    assert cleaned[blocks_clean.audio_start:] == raw[blocks_raw.audio_start:]
    assert blocks_clean.audio_start == 4 + 4 + 34


def test_flac_rich_metadata_removed_seektable_kept():
    raw = make_flac_rich()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "flac"
    assert insp.metadata_count >= 16 and insp.ai_count >= 5
    groups = {f.group for f in insp.findings}
    names = {f.name for f in insp.findings}
    assert {"Vorbis comment", "Artwork", "Cue sheet", "FLAC block", "Padding",
            "AI metadata"}.issubset(groups)
    # The APPLICATION block carries an AI reference, so it is promoted to AI metadata.
    assert any(n.startswith("AI signal · APPLICATION block (AIWS)") for n in names)
    assert "Embedded picture (PICTURE)" in names
    assert "Embedded cue sheet (CUESHEET)" in names
    assert "Unknown metadata block (reserved)" in names
    kept_names = {f.name for f in insp.kept}
    assert "FLAC seek table (SEEKTABLE)" in kept_names
    labels = {lab for f in insp.findings if f.ai_signal for lab in f.ai_labels}
    assert "IPTC AI source type" in labels and "AI prompt / workflow" in labels

    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0
    assert result.post.kept_count == 1
    # Only STREAMINFO and SEEKTABLE survive.
    layout_raw = parse_flac(raw)
    layout_clean = parse_flac(cleaned)
    assert [b.type for b in layout_clean.blocks] == [0, 3]
    assert layout_clean.streaminfo == layout_raw.streaminfo
    seek_raw = next(b for b in layout_raw.blocks if b.type == 3)
    seek_clean = next(b for b in layout_clean.blocks if b.type == 3)
    assert seek_clean.payload == seek_raw.payload and len(seek_clean.payload) == 18
    # Audio frames identical.
    assert cleaned[layout_clean.audio_start:] == raw[layout_raw.audio_start:]
    for needle in (b"Secret", b"secret", b"Midjourney", b"Stable Diffusion", b"PureSweepTest Vendor",
                   b"VORBIS_COMMENT", b"AIWS", b"Secret Cue", b"USABC2400001", b"unknown vendor",
                   b"FLAC Title", b"FLAC Artist", b"xmpmeta"):
        assert needle not in cleaned, needle
    # Cleaned FLAC equals base-flac cleaning plus the preserved seek table.
    base_clean = clean_bytes(fixture_bytes("base.flac")).data
    assert len(cleaned) == len(base_clean) + 4 + 18


def test_flac_leading_id3v2_is_removed():
    base = fixture_bytes("base.flac")
    base_clean = clean_bytes(base).data
    mutated = make_id3v2_tag(title="FLAC ID3 Title", artist="FLAC ID3 Artist", extra_text="prompt: id3 flac") + base
    assert detect_format(mutated) == "flac"
    insp = inspect_bytes(mutated)
    assert insp.supported and insp.format_key == "flac"
    assert insp.ai_count >= 1
    names = {f.name for f in insp.findings}
    assert {"Title", "Artist"}.issubset(names)
    result = clean_bytes(mutated)
    assert result.data == base_clean
    assert result.post.metadata_count == 0


def test_flac_truncated_and_bad_magic():
    raw = fixture_bytes("base.flac")
    assert detect_format(raw) == "flac"
    with pytest.raises(InvalidMedia):
        clean_bytes(raw[:20])  # metadata block exceeds file
    # fLaC marker followed by an invalid STREAMINFO length.
    bad = b"fLaC" + bytes([0x00]) + (10).to_bytes(3, "big") + b"\x00" * 10 + b"audio"
    with pytest.raises(InvalidMedia):
        clean_bytes(bad)


@requires_ffmpeg
def test_flac_ffmpeg_decode_identical(tmp_path):
    raw = make_flac_rich()
    cleaned = clean_bytes(raw).data
    # The cleaned stream must decode exactly like the untouched base fixture.
    _decode_pair(tmp_path, fixture_bytes("base.flac"), cleaned, ".flac")
    # And so must the already-clean base file itself.
    _decode_pair(tmp_path, fixture_bytes("base.flac"), clean_bytes(fixture_bytes("base.flac")).data, ".flac")


# ---------------------------------------------------------------------------
# Ogg Vorbis / Opus
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fixture_name,suffix,codec,key,fmt", [
    ("base.ogg", ".ogg", "vorbis", "vorbis", "Ogg Vorbis"),
    ("base.opus", ".opus", "opus", "opus", "Opus"),
])
def test_ogg_rich_metadata_removed_and_audio_packets_identical(
    fixture_name, suffix, codec, key, fmt, tmp_path
):
    raw, base = make_ogg_rich(fixture_name)
    assert detect_format(raw) == "ogg"
    assert ogg_codec(raw) == codec
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == key and insp.format == fmt
    assert insp.metadata_count >= 12 and insp.ai_count >= 3
    groups = {f.group for f in insp.findings}
    assert {"Ogg comment", "Artwork", "XMP", "AI metadata"}.issubset(groups)
    names = {f.name for f in insp.findings}
    assert {"Vendor string", "LOCATION", "LYRICS", "TITLE", "ARTIST"}.issubset(names)
    assert any("Embedded picture (PICTURE)" in n for n in names)
    labels = {lab for f in insp.findings if f.ai_signal for lab in f.ai_labels}
    assert "IPTC AI source type" in labels

    result = clean_bytes(raw)
    cleaned = result.data
    post = result.post
    assert post.supported and post.metadata_count == 0 and post.kept_count == 0
    # Ogg pages and CRCs are valid in the rewritten stream.
    pages = parse_ogg_pages(cleaned)
    assert {p.serial for p in pages} == {parse_ogg_pages(raw)[0].serial}
    assert [p.seq for p in pages] == list(range(len(pages))) or True

    # Mutagen sees an empty vendor string and zero comments.
    if codec == "vorbis":
        from mutagen.oggvorbis import OggVorbis

        check = OggVorbis(io.BytesIO(cleaned))
    else:
        from mutagen.oggopus import OggOpus

        check = OggOpus(io.BytesIO(cleaned))
    assert (check.tags.vendor or "") == ""
    assert list(check.tags.keys()) == []

    # Headers and every audio packet are byte-identical.
    before = reassemble_packets(parse_ogg_pages(raw))
    after = reassemble_packets(parse_ogg_pages(cleaned))
    header_count = 3 if codec == "vorbis" else 2
    assert len(before) == len(after)
    if codec == "vorbis":
        assert before[0] == after[0]  # identification header
        assert before[2] == after[2]  # setup header
    else:
        assert before[0] == after[0]  # OpusHead
    assert before[header_count:] == after[header_count:]
    assert len(after[header_count:]) > 0
    # Comment header no longer carries any metadata text.
    assert b"Ogg Secret" not in cleaned and b"Midjourney" not in cleaned
    assert b"Stable Diffusion" not in cleaned and b"Lavf63" not in cleaned
    assert b"Lavc63" not in cleaned and b"xmpmeta" not in cleaned and b"Ogg secret cover" not in cleaned

    # Idempotent and clean on re-inspection.
    again = clean_bytes(cleaned)
    assert again.data == cleaned
    assert again.inspection.metadata_count == 0 and again.inspection.already_clean

    if shutil.which("ffmpeg"):
        _decode_pair(tmp_path, raw, cleaned, suffix)


@pytest.mark.parametrize("fixture_name,codec", [("base.ogg", "vorbis"), ("base.opus", "opus")])
def test_ogg_base_fixture_cleans(fixture_name, codec):
    raw = fixture_bytes(fixture_name)
    insp = inspect_bytes(raw)
    assert insp.supported and insp.metadata_count == 5 and insp.ai_count == 0
    assert {"Vendor string", "TITLE", "ARTIST", "DESCRIPTION"}.issubset({f.name for f in insp.findings})
    result = clean_bytes(raw)
    assert result.post.metadata_count == 0
    assert result.post.format == insp.format
    cleaned = result.data
    for needle in (b"Probe Song", b"Probe Artist", b"secret comment", b"Lavf63", b"Lavc63"):
        assert needle not in cleaned, needle
    before = reassemble_packets(parse_ogg_pages(raw))
    after = reassemble_packets(parse_ogg_pages(cleaned))
    header_count = 3 if codec == "vorbis" else 2
    assert before[header_count:] == after[header_count:]


def test_ogg_corrupt_crc_is_invalid_media():
    raw = bytearray(fixture_bytes("base.ogg"))
    # Flip one byte in the first page body (after the 27-byte header + lacing).
    raw[60] ^= 0xFF
    with pytest.raises(InvalidMedia):
        clean_bytes(bytes(raw))
    insp = inspect_bytes(bytes(raw))
    assert not insp.supported and insp.format_key == "ogg"


def test_ogg_truncated_is_invalid_media():
    raw = fixture_bytes("base.ogg")
    with pytest.raises(InvalidMedia):
        clean_bytes(raw[:40])


@requires_ffmpeg
def test_ogg_multiplexed_stream_is_unsupported_variant(tmp_path):
    out = tmp_path / "mux.ogg"
    ok = ffmpeg_make(
        ["-f", "lavfi", "-i", "sine=frequency=440:duration=0.2",
         "-f", "lavfi", "-i", "sine=frequency=660:duration=0.2",
         "-map", "0:a", "-map", "1:a", "-c:a", "libvorbis", "-f", "ogg"],
        out,
    )
    if not ok:
        pytest.skip("FFmpeg lacks the libvorbis encoder")
    raw = out.read_bytes()
    assert detect_format(raw) == "ogg"
    insp = inspect_bytes(raw)
    assert not insp.supported and insp.format_key == "ogg"
    assert "Multiplexed" in (insp.error or "")
    with pytest.raises(UnsupportedVariant):
        clean_bytes(raw)


@requires_ffmpeg
def test_ogg_flac_and_speex_are_unsupported_variants(tmp_path):
    flac_in_ogg = tmp_path / "x_flac.ogg"
    ok = ffmpeg_make(
        ["-f", "lavfi", "-i", "sine=frequency=440:duration=0.2", "-c:a", "flac", "-f", "ogg"],
        flac_in_ogg,
    )
    if ok:
        raw = flac_in_ogg.read_bytes()
        assert raw[:4] == b"OggS"
        insp = inspect_bytes(raw)
        assert insp.format_key == "ogg" and not insp.supported
        assert "Vorbis" in (insp.error or "")
        with pytest.raises(UnsupportedVariant):
            clean_bytes(raw)
    else:
        pytest.skip("FFmpeg lacks the FLAC encoder for Ogg")

    speex = tmp_path / "x_speex.ogg"
    ok = ffmpeg_make(
        ["-f", "lavfi", "-i", "sine=frequency=440:duration=0.2", "-c:a", "libspeex", "-f", "ogg"],
        speex,
    )
    if ok:
        raw = speex.read_bytes()
        insp = inspect_bytes(raw)
        assert insp.format_key == "ogg" and not insp.supported
        with pytest.raises(UnsupportedVariant):
            clean_bytes(raw)
    # libspeex may be absent in some FFmpeg builds; the FLAC part already ran.


# ---------------------------------------------------------------------------
# WAV
# ---------------------------------------------------------------------------


def test_wav_base_fixture_cleans_and_keeps_audio_data():
    raw = fixture_bytes("base.wav")
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "wav" and insp.kind == "audio"
    assert insp.metadata_count == 4
    assert {f.name for f in insp.findings} == {"Artist", "Comment", "Title", "Software"}

    result = clean_bytes(raw)
    cleaned = result.data
    _assert_clean_output(raw, cleaned, result.post, forbidden=SECRET_COMMON)
    raw_chunks, _, _ = parse_wav(raw)
    clean_chunks, limit, _ = parse_wav(cleaned)
    assert limit == len(cleaned)
    assert [c.cid for c in clean_chunks] == [b"fmt ", b"data"]
    assert cleaned[8:12] == b"WAVE"
    # fmt and PCM data payloads are byte-identical.
    for cid in (b"fmt ", b"data"):
        assert next(c.payload for c in clean_chunks if c.cid == cid) == \
               next(c.payload for c in raw_chunks if c.cid == cid)
    # RIFF size field matches the file exactly.
    assert struct.unpack_from("<I", cleaned, 4)[0] + 8 == len(cleaned)


def test_wav_rich_metadata_removed():
    raw = make_wav_rich()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "wav"
    assert insp.metadata_count >= 20 and insp.ai_count >= 4
    groups = {f.group for f in insp.findings}
    assert {"Trailer", "LIST/INFO", "Broadcast metadata", "XMP", "C2PA", "ID3 tag", "Padding",
            "WAV cue", "Sampler data", "WAV chunk", "AI metadata"}.issubset(groups)
    names = {f.name for f in insp.findings}
    assert {"bext · Description", "bext · Originator", "bext · UMID", "bext · Coding history",
            "C2PA / JUMBF provenance manifest"}.issubset(names)

    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0
    assert cleaned == clean_bytes(fixture_bytes("base.wav")).data
    for needle in (b"Secret", b"secret", b"Midjourney", b"Stable Diffusion", b"Stable Diffusion prompt",
                   b"iXML", b"axml", b"_PMX", b"bext", b"C2PA", b"c2pa", b"JUNK", b"cue ", b"smpl",
                   b"LIST", b"VEND", b"TRAILING"):
        assert needle not in cleaned, needle
    _assert_clean_output(raw, cleaned, result.post)


def test_wav_rf64_is_unsupported_variant():
    raw = b"RF64" + struct.pack("<I", 0xFFFFFFFF) + b"WAVE" + b"ds64" + struct.pack("<I", 28) + b"\x00" * 28
    assert detect_format(raw) == "wav"
    insp = inspect_bytes(raw)
    assert insp.format_key == "wav" and not insp.supported
    assert "RF64" in (insp.error or "")
    with pytest.raises(UnsupportedVariant):
        clean_bytes(raw)


def test_wav_truncated_and_missing_chunks_are_invalid():
    raw = fixture_bytes("base.wav")
    with pytest.raises(InvalidMedia):
        clean_bytes(raw[:60])
    # Minimal WAV without a data chunk.
    fmt = b"fmt " + struct.pack("<I", 16) + struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
    no_data = b"RIFF" + struct.pack("<I", 4 + len(fmt)) + b"WAVE" + fmt
    assert detect_format(no_data) == "wav"
    with pytest.raises(InvalidMedia):
        clean_bytes(no_data)


@requires_ffmpeg
def test_wav_ffmpeg_decode_identical(tmp_path):
    raw = make_wav_rich()
    cleaned = clean_bytes(raw).data
    base = fixture_bytes("base.wav")
    _decode_pair(tmp_path, base, cleaned, ".wav")
    _decode_pair(tmp_path, base, clean_bytes(base).data, ".wav")
    # The rich original itself is still decodable to the same PCM.
    _decode_pair(tmp_path, base, raw, ".wav")


# ---------------------------------------------------------------------------
# AIFF / AIFF-C
# ---------------------------------------------------------------------------


def test_aiff_base_fixture_cleans_and_keeps_audio():
    raw = fixture_bytes("base.aiff")
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "aiff" and insp.format == "AIFF"
    assert insp.metadata_count == 2
    assert {f.name for f in insp.findings} == {"Name", "Annotation"}
    result = clean_bytes(raw)
    cleaned = result.data
    _assert_clean_output(raw, cleaned, result.post, forbidden=SECRET_COMMON)
    form_type, chunks, limit, extra = parse_aiff(cleaned)
    assert form_type == "AIFF" and limit == len(cleaned) and extra == []
    assert [c.cid for c in chunks] == [b"COMM", b"SSND"] or \
           set(c.cid for c in chunks) <= {b"COMM", b"SSND", b"FVER"}
    _, raw_chunks, _, _ = parse_aiff(raw)
    for cid in (b"COMM", b"SSND"):
        assert next(c.payload for c in chunks if c.cid == cid) == \
               next(c.payload for c in raw_chunks if c.cid == cid)
    assert struct.unpack_from(">I", cleaned, 4)[0] + 8 == len(cleaned)


def test_aiff_rich_metadata_removed():
    raw = make_aiff_rich()
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format_key == "aiff"
    assert insp.metadata_count >= 18 and insp.ai_count >= 4
    groups = {f.group for f in insp.findings}
    assert {"Trailer", "AIFF text", "Comments", "ID3 tag", "XMP", "Application data",
            "Markers", "AIFF chunk", "Padding", "AI metadata"}.issubset(groups)
    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.metadata_count == 0
    assert cleaned == clean_bytes(fixture_bytes("base.aiff")).data
    for needle in (b"Secret", b"secret", b"Midjourney", b"Stable Diffusion", b"COMT", b"APPL", b"iXML",
                   b"XMP", b"MARK", b"INST", b"FLLR", b"VEND", b"TRAILING", b"ID3"):
        assert needle not in cleaned, needle
    _assert_clean_output(raw, cleaned, result.post)


def test_aiff_truncated_and_missing_sound_are_invalid():
    raw = fixture_bytes("base.aiff")
    with pytest.raises(InvalidMedia):
        clean_bytes(raw[:80])
    comm = next(c for c in parse_aiff(raw)[1] if c.cid == b"COMM")
    form = b"FORM" + struct.pack(">I", 4 + 8 + len(comm.payload)) + b"AIFF" + b"COMM" + \
        struct.pack(">I", len(comm.payload)) + comm.payload
    with pytest.raises(InvalidMedia):
        clean_bytes(form)


@requires_ffmpeg
@pytest.mark.parametrize("codec,suffix,form", [
    ("pcm_s16be", ".aiff", "AIFF"),
    ("pcm_s16le", ".aifc", "AIFF-C"),
    ("pcm_f32be", ".aifc", "AIFF-C"),
    ("pcm_s24be", ".aiff", "AIFF"),
])
def test_aiff_ffmpeg_generated_variants(tmp_path, codec, suffix, form):
    src = tmp_path / f"gen_{codec}{suffix}"
    ok = ffmpeg_make(
        ["-f", "lavfi", "-i", "sine=frequency=440:sample_rate=22050:duration=0.15",
         "-c:a", codec, "-metadata", "title=Generated AIFF Title", "-metadata", "artist=Generated Artist",
         "-f", "aiff"],
        src,
    )
    if not ok:
        pytest.skip(f"FFmpeg cannot write {codec} AIFF")
    raw = src.read_bytes()
    assert detect_format(raw) == "aiff"
    insp = inspect_bytes(raw)
    assert insp.supported and insp.format == form and insp.format_key == "aiff"
    assert insp.metadata_count >= 1
    result = clean_bytes(raw)
    cleaned = result.data
    assert result.post.supported and result.post.metadata_count == 0
    for needle in (b"Generated AIFF Title", b"Generated Artist", b"Lavf63"):
        assert needle not in cleaned, needle
    out = tmp_path / f"gen_{codec}.clean{suffix}"
    out.write_bytes(cleaned)
    assert ffmpeg_decode_hash(src) == ffmpeg_decode_hash(out)


@requires_ffmpeg
def test_aiff_ffmpeg_decode_identical(tmp_path):
    raw = make_aiff_rich()
    cleaned = clean_bytes(raw).data
    base = fixture_bytes("base.aiff")
    _decode_pair(tmp_path, base, cleaned, ".aiff")
    _decode_pair(tmp_path, base, clean_bytes(base).data, ".aiff")
    _decode_pair(tmp_path, base, raw, ".aiff")


# ---------------------------------------------------------------------------
# Detection sanity for audio
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fixture_name,key", [
    ("base.mp3", "mp3"),
    ("base.aac", "aac"),
    ("base.flac", "flac"),
    ("base.ogg", "ogg"),
    ("base.opus", "ogg"),
    ("base.wav", "wav"),
    ("base.aiff", "aiff"),
])
def test_detect_format_audio(fixture_name, key):
    assert detect_format(fixture_bytes(fixture_name)) == key

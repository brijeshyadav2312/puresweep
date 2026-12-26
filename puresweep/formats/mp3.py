"""MP3 / MPEG audio inspector and bit-exact cleaner.

Every MPEG audio frame (including Xing/Info/VBRI headers that live inside the
first audio frame) is copied byte for byte. Leading ID3v2 tags, trailing
ID3v1 / APEv2 / Lyrics3 / ID3v2 tags and any stray non-audio bytes around the
frame chain are removed.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..errors import InvalidMedia
from ..id3 import (
    leading_id3v2_end,
    leading_id3v2_findings,
    parse_trailing_tags,
)
from ..findings import text_finding
from ..heuristics import human_bytes
from ..models import Finding, Inspection, LOW, MEDIUM, REMOVED

_BITRATES = {
    (1, 1): [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0],
    (1, 2): [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0],
    (1, 3): [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0],
    (2, 1): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0],
    (2, 2): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0],
    (2, 3): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0],
}
_SAMPLE_RATES = {
    1: [44100, 48000, 32000],
    2: [22050, 24000, 16000],
    25: [11025, 12000, 8000],
}
_LAYER_NAMES = {1: "Layer I", 2: "Layer II", 3: "Layer III"}


@dataclass
class MpegFrameHeader:
    frame_length: int
    version: float  # 1, 2 or 2.5
    layer: int  # 1, 2, 3
    sample_rate: int
    bitrate_kbps: int
    channels: int
    padding: int
    protection: bool


def parse_mpeg_frame_header(data: bytes, pos: int) -> MpegFrameHeader | None:
    """Validate and parse a 4-byte MPEG audio frame header at *pos*."""
    if pos < 0 or pos + 4 > len(data):
        return None
    b0, b1, b2, b3 = data[pos], data[pos + 1], data[pos + 2], data[pos + 3]
    if b0 != 0xFF or (b1 & 0xE0) != 0xE0:
        return None
    ver_bits = (b1 >> 3) & 0x03
    layer_bits = (b1 >> 1) & 0x03
    if ver_bits == 1 or layer_bits == 0:
        return None
    version = {3: 1.0, 2: 2.0, 0: 2.5}[ver_bits]
    layer = 4 - layer_bits  # bits 11 -> Layer III (3), 10 -> II, 01 -> I
    br_idx = (b2 >> 4) & 0x0F
    sr_idx = (b2 >> 2) & 0x03
    if br_idx in (0, 15) or sr_idx == 3:
        return None
    vgroup = 1 if version == 1.0 else 2
    bitrate = _BITRATES[(vgroup, layer)][br_idx]
    if not bitrate:
        return None
    sample_rate = _SAMPLE_RATES[1 if version == 1.0 else (2 if version == 2.0 else 25)][sr_idx]
    padding = (b2 >> 1) & 0x01
    if layer == 1:
        frame_len = ((12 * bitrate * 1000 // sample_rate) + padding) * 4
    elif layer == 3 and version != 1.0:
        frame_len = 72 * bitrate * 1000 // sample_rate + padding
    else:
        frame_len = 144 * bitrate * 1000 // sample_rate + padding
    if frame_len < 8:
        return None
    channels = 1 if ((b3 >> 6) & 0x03) == 3 else 2
    return MpegFrameHeader(
        frame_length=frame_len, version=version, layer=layer, sample_rate=sample_rate,
        bitrate_kbps=bitrate, channels=channels, padding=padding,
        protection=not (b1 & 0x01),
    )


def find_first_mpeg_frame(data: bytes, start: int, end: int, *, max_scan: int = 262144) -> int | None:
    """Locate the first frame header whose successor also looks valid."""
    stop = min(end, start + max_scan)
    pos = start
    while pos + 4 <= stop:
        idx = data.find(b"\xff", pos, stop)
        if idx < 0:
            return None
        h = parse_mpeg_frame_header(data, idx)
        if h is not None:
            nxt = idx + h.frame_length
            if nxt + 4 <= end:
                h2 = parse_mpeg_frame_header(data, nxt)
                if h2 is not None:
                    return idx
            elif end - nxt <= 4 and end > idx:
                # Single-frame stream or last frame reaches the end.
                return idx
        pos = idx + 1
    return None


def walk_mpeg_frames(data: bytes, start: int, end: int) -> tuple[int, int]:
    """Walk contiguous frames from *start*. Returns (frames, last_good_end)."""
    pos = start
    frames = 0
    while pos + 4 <= end:
        h = parse_mpeg_frame_header(data, pos)
        if h is None or pos + h.frame_length > end:
            break
        pos += h.frame_length
        frames += 1
    return frames, pos


@dataclass
class Mp3Layout:
    audio_start: int
    audio_end: int
    frame_end: int
    trailer_start: int
    frames: int
    header: MpegFrameHeader


def analyze_mp3(data: bytes) -> Mp3Layout:
    """Determine metadata boundaries around an MPEG audio frame chain."""
    leading_end, _ = leading_id3v2_end(data)
    trailer_start, _ = parse_trailing_tags(data, floor=leading_end)
    if trailer_start <= leading_end:
        raise InvalidMedia("MP3 has no audio frames (only tags).")
    audio_start = find_first_mpeg_frame(data, leading_end, trailer_start)
    if audio_start is None:
        raise InvalidMedia("No MPEG audio frames found in MP3 file.")
    header = parse_mpeg_frame_header(data, audio_start)
    assert header is not None
    frames, frame_end = walk_mpeg_frames(data, audio_start, trailer_start)
    if frames == 0 or frame_end <= audio_start:
        raise InvalidMedia("MP3 audio frame chain is unreadable.")
    # Anything between the last valid frame and the first trailing tag is junk
    # or zero padding, never part of the frame chain, so it is dropped too.
    audio_end = frame_end
    return Mp3Layout(audio_start, audio_end, frame_end, trailer_start, frames, header)


def mpeg_identity(header: MpegFrameHeader) -> tuple[str, str, str]:
    if header.layer == 3:
        return "MP3", "mp3", "audio/mpeg"
    if header.layer == 2:
        return "MP2", "mp2", "audio/mpeg"
    return "MP1", "mp1", "audio/mpeg"


def _junk_detail(raw: bytes) -> str:
    printable = "".join(chr(c) if 32 <= c < 127 else " " for c in raw[:160]).strip()
    return printable or f"binary data, {human_bytes(len(raw))}"


def inspect_mp3(data: bytes, *, keep_color_profile: bool = True,
                keep_orientation: bool = True) -> Inspection:
    leading_end, tags = leading_id3v2_end(data)
    findings: list[Finding] = []
    findings.extend(leading_id3v2_findings(data, tags))
    layout = analyze_mp3(data)
    _, trailer_findings = parse_trailing_tags(data, floor=leading_end)
    findings.extend(trailer_findings)
    if layout.audio_start > leading_end:
        gap = data[leading_end:layout.audio_start]
        findings.append(text_finding("Stray data", "Non-audio bytes before first MPEG frame",
                                     f"{human_bytes(len(gap))}: {_junk_detail(gap)}", severity=MEDIUM))
    if layout.trailer_start > layout.audio_end:
        gap = data[layout.audio_end:layout.trailer_start]
        findings.append(text_finding("Stray data", "Non-frame bytes after last MPEG frame",
                                     f"{human_bytes(len(gap))}: {_junk_detail(gap)}", severity=MEDIUM))
    if len(tags) > 1:
        findings.append(Finding(group="ID3 tag", name="Multiple leading ID3v2 tags",
                                detail=f"{len(tags)} stacked tags", action=REMOVED, severity=MEDIUM))
    fmt, key, mime = mpeg_identity(layout.header)
    h = layout.header
    layer_name = _LAYER_NAMES[h.layer]
    notes = [
        f"{layout.frames} MPEG {layer_name} frame(s), {h.sample_rate} Hz, {h.channels} ch — copied byte for byte.",
        "Xing/Info/VBRI headers are inside the first audio frame and stay bit-exact with the audio stream.",
    ]
    return Inspection.from_findings(
        fmt=fmt, format_key=key, kind="audio", mime=mime,
        findings=findings, notes=notes,
    )


def clean_mp3(data: bytes, *, keep_color_profile: bool = True,
              keep_orientation: bool = True) -> bytes:
    layout = analyze_mp3(data)
    out = data[layout.audio_start:layout.audio_end]
    if len(out) < 4 or parse_mpeg_frame_header(out, 0) is None:
        raise InvalidMedia("MP3 cleaning failed to isolate audio frames.")
    return out

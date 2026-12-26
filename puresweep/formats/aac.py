"""Raw ADTS AAC inspector and bit-exact cleaner.

Only transport-level metadata (leading ID3v2, trailing ID3v1/APEv2/Lyrics3
and stray bytes) is removed. Every ADTS frame, including its header and error
protection bits, is copied without touching the AAC payload.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..errors import InvalidMedia
from ..id3 import leading_id3v2_end, leading_id3v2_findings, parse_trailing_tags
from ..findings import text_finding
from ..heuristics import human_bytes
from ..models import Finding, Inspection, MEDIUM

AAC_FORMAT = "AAC (ADTS)"
AAC_KEY = "aac"
AAC_MIME = "audio/aac"

_ADTS_RATES = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350]


@dataclass
class AdtsHeader:
    frame_length: int
    header_length: int
    profile: int
    sample_rate: int
    channels: int


def parse_adts_header(data: bytes, pos: int) -> AdtsHeader | None:
    if pos < 0 or pos + 7 > len(data):
        return None
    b0, b1, b2, b3, b4, b5, b6 = data[pos:pos + 7]
    if b0 != 0xFF or (b1 & 0xF0) != 0xF0:
        return None
    if (b1 & 0x06) != 0:  # layer bits must be 00 for ADTS
        return None
    protection_absent = b1 & 0x01
    profile = (b2 >> 6) & 0x03
    sf_idx = (b2 >> 2) & 0x0F
    if sf_idx >= len(_ADTS_RATES):
        return None
    channels = ((b2 & 0x01) << 2) | ((b3 >> 6) & 0x03)
    if channels == 0:
        return None
    frame_length = ((b3 & 0x03) << 11) | (b4 << 3) | ((b5 & 0xE0) >> 5)
    header_length = 7 if protection_absent else 9
    if frame_length < header_length:
        return None
    return AdtsHeader(frame_length, header_length, profile, _ADTS_RATES[sf_idx], channels)


def _find_first_adts(data: bytes, start: int, end: int, *, max_scan: int = 262144) -> int | None:
    stop = min(end, start + max_scan)
    pos = start
    while pos + 7 <= stop:
        idx = data.find(b"\xff", pos, stop)
        if idx < 0:
            return None
        h = parse_adts_header(data, idx)
        if h is not None and idx + h.frame_length <= end:
            nxt = idx + h.frame_length
            if nxt + 7 > end or parse_adts_header(data, nxt) is not None:
                return idx
        pos = idx + 1
    return None


def _walk_adts(data: bytes, start: int, end: int) -> tuple[int, int]:
    pos = start
    frames = 0
    while pos + 7 <= end:
        h = parse_adts_header(data, pos)
        if h is None or pos + h.frame_length > end:
            break
        pos += h.frame_length
        frames += 1
    return frames, pos


@dataclass
class AacLayout:
    leading_end: int
    trailer_start: int
    audio_start: int
    audio_end: int
    frame_end: int
    frames: int
    header: AdtsHeader


def analyze_aac(data: bytes) -> AacLayout:
    leading_end, _ = leading_id3v2_end(data)
    trailer_start, _ = parse_trailing_tags(data, floor=leading_end)
    if trailer_start <= leading_end:
        raise InvalidMedia("AAC file has no audio frames (only tags).")
    audio_start = _find_first_adts(data, leading_end, trailer_start)
    if audio_start is None:
        raise InvalidMedia("No ADTS AAC frames found in file.")
    h = parse_adts_header(data, audio_start)
    assert h is not None
    frames, frame_end = _walk_adts(data, audio_start, trailer_start)
    if frames == 0:
        raise InvalidMedia("ADTS frame chain is unreadable.")
    audio_end = frame_end
    return AacLayout(leading_end, trailer_start, audio_start, audio_end, frame_end, frames, h)


def _detail(raw: bytes) -> str:
    text = "".join(chr(c) if 32 <= c < 127 else " " for c in raw[:160]).strip()
    return text or f"binary data, {human_bytes(len(raw))}"


def inspect_aac(data: bytes, *, keep_color_profile: bool = True,
                keep_orientation: bool = True) -> Inspection:
    leading_end, tags = leading_id3v2_end(data)
    findings: list[Finding] = list(leading_id3v2_findings(data, tags))
    layout = analyze_aac(data)
    _, trailer_findings = parse_trailing_tags(data, floor=leading_end)
    findings.extend(trailer_findings)
    if layout.audio_start > leading_end:
        gap = data[leading_end:layout.audio_start]
        findings.append(text_finding("Stray data", "Non-audio bytes before first ADTS frame",
                                     f"{human_bytes(len(gap))}: {_detail(gap)}", severity=MEDIUM))
    if layout.trailer_start > layout.audio_end:
        gap = data[layout.audio_end:layout.trailer_start]
        findings.append(text_finding("Stray data", "Non-frame bytes after last ADTS frame",
                                     f"{human_bytes(len(gap))}: {_detail(gap)}", severity=MEDIUM))
    h = layout.header
    return Inspection.from_findings(
        fmt=AAC_FORMAT, format_key=AAC_KEY, kind="audio", mime=AAC_MIME, findings=findings,
        notes=[f"{layout.frames} ADTS frame(s), {h.sample_rate} Hz, {h.channels} ch — copied byte for byte.",
               "ID3/APE/Lyrics tags around the ADTS stream are removed; raw AAC payloads are untouched."],
    )


def clean_aac(data: bytes, *, keep_color_profile: bool = True,
              keep_orientation: bool = True) -> bytes:
    layout = analyze_aac(data)
    return data[layout.audio_start:layout.audio_end]

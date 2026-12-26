"""Format registry: detection and handler lookup."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..errors import InvalidMedia, UnsupportedFormat
from ..id3 import leading_id3v2_end
from . import aac, aiff, flac, gif, jpeg, mp3, mp4, ogg, png, wav, webp


@dataclass(frozen=True)
class Handler:
    key: str
    label: str
    kind: str
    mime: str
    inspect: Callable[..., object]
    clean: Callable[..., bytes]


def _h(key: str, label: str, kind: str, mime: str, mod) -> Handler:
    inspect = getattr(mod, f"inspect_{mod.__name__.rsplit('.', 1)[-1]}")
    clean = getattr(mod, f"clean_{mod.__name__.rsplit('.', 1)[-1]}")
    return Handler(key, label, kind, mime, inspect, clean)


HANDLERS: dict[str, Handler] = {
    "jpeg": _h("jpeg", "JPEG", "image", "image/jpeg", jpeg),
    "png": _h("png", "PNG", "image", "image/png", png),
    "webp": _h("webp", "WebP", "image", "image/webp", webp),
    "gif": _h("gif", "GIF", "image", "image/gif", gif),
    "mp3": Handler("mp3", "MP3", "audio", "audio/mpeg", mp3.inspect_mp3, mp3.clean_mp3),
    "aac": Handler("aac", "AAC (ADTS)", "audio", "audio/aac", aac.inspect_aac, aac.clean_aac),
    "flac": Handler("flac", "FLAC", "audio", "audio/flac", flac.inspect_flac, flac.clean_flac),
    "ogg": Handler("ogg", "Ogg Vorbis / Opus", "audio", "audio/ogg", ogg.inspect_ogg, ogg.clean_ogg),
    "wav": Handler("wav", "WAV", "audio", "audio/wav", wav.inspect_wav, wav.clean_wav),
    "aiff": Handler("aiff", "AIFF", "audio", "audio/aiff", aiff.inspect_aiff, aiff.clean_aiff),
    "mp4": Handler("mp4", "MP4 / M4A", "media", "audio/mp4", mp4.inspect_mp4, mp4.clean_mp4),
}

SUPPORTED_FORMATS: list[dict[str, object]] = [
    {"key": "jpeg", "name": "JPEG", "kind": "image", "extensions": [".jpg", ".jpeg", ".jpe"], "engine": "native"},
    {"key": "png", "name": "PNG / APNG", "kind": "image", "extensions": [".png", ".apng"], "engine": "native"},
    {"key": "webp", "name": "WebP", "kind": "image", "extensions": [".webp"], "engine": "native"},
    {"key": "gif", "name": "GIF", "kind": "image", "extensions": [".gif"], "engine": "native"},
    {"key": "mp3", "name": "MP3 / MP2 / MP1", "kind": "audio", "extensions": [".mp3", ".mp2", ".mp1"], "engine": "native"},
    {"key": "aac", "name": "AAC (ADTS)", "kind": "audio", "extensions": [".aac", ".adts"], "engine": "native"},
    {"key": "flac", "name": "FLAC", "kind": "audio", "extensions": [".flac"], "engine": "native"},
    {"key": "ogg", "name": "Ogg Vorbis / Opus", "kind": "audio", "extensions": [".ogg", ".oga", ".opus"], "engine": "native"},
    {"key": "wav", "name": "WAV (RIFF)", "kind": "audio", "extensions": [".wav"], "engine": "native"},
    {"key": "aiff", "name": "AIFF / AIFF-C", "kind": "audio", "extensions": [".aif", ".aiff", ".aifc"], "engine": "native"},
    {"key": "mp4", "name": "M4A / MP4", "kind": "media", "extensions": [".m4a", ".m4b", ".mp4", ".m4v", ".mov"], "engine": "native"},
]


def _chain_starts(data: bytes, idx: int, end: int, header_fn) -> bool:
    h = header_fn(data, idx)
    if h is None:
        return False
    nxt = idx + h.frame_length
    if nxt > end:
        return False
    if nxt == end or nxt + 7 > end:
        return True
    return header_fn(data, nxt) is not None


def _detect_mpeg_family(data: bytes, leading_end: int, has_tags: bool) -> str | None:
    end = len(data)
    start = leading_end
    if start >= end:
        return None
    # Immediate frame at the start of audio data.
    if _chain_starts(data, start, end, mp3.parse_mpeg_frame_header):
        return "mp3"
    if _chain_starts(data, start, end, aac.parse_adts_header):
        return "aac"
    if not has_tags:
        return None
    # ID3v2 tags followed by a little padding/junk before the first frame.
    best: tuple[int, str] | None = None
    try:
        m = mp3.find_first_mpeg_frame(data, start, end)
    except Exception:
        m = None
    if m is not None:
        best = (m, "mp3")
    a = aac._find_first_adts(data, start, end)
    if a is not None and (best is None or a < best[0]):
        best = (a, "aac")
    return best[1] if best else None


def detect_format(data: bytes) -> str | None:
    """Identify a supported container from its leading bytes."""
    if len(data) < 4:
        return None
    if data[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if data.startswith(png.PNG_SIG):
        return "png"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if len(data) >= 12 and data[:4] in (b"RIFF", b"RF64") and data[8:12] == b"WAVE":
        return "wav"
    if len(data) >= 12 and data[:4] == b"FORM" and data[8:12] in (b"AIFF", b"AIFC"):
        return "aiff"
    if data[:4] == b"OggS":
        return "ogg"
    if data[:4] == b"fLaC":
        return "flac"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "mp4"
    if len(data) >= 16 and data[4:8] in (b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"):
        size = int.from_bytes(data[:4], "big")
        if 8 <= size <= len(data):
            return "mp4"
    # Leading ID3v2 tags can precede MP3, AAC, FLAC and (rarely) Ogg.
    leading_end, tags = leading_id3v2_end(data)
    if tags:
        if data[leading_end:leading_end + 4] == b"fLaC":
            return "flac"
        if data[leading_end:leading_end + 4] == b"OggS":
            return "ogg"
        return _detect_mpeg_family(data, leading_end, True)
    return _detect_mpeg_family(data, 0, False)


def get_handler(key: str) -> Handler:
    try:
        return HANDLERS[key]
    except KeyError as exc:
        raise UnsupportedFormat(f"Unsupported format '{key}'.") from exc

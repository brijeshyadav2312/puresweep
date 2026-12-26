"""High-level PureSweep engine: detect, inspect, clean and verify in memory."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .errors import InvalidMedia, PureSweepError, UnsupportedFormat, UnsupportedVariant
from .formats import HANDLERS, detect_format
from .models import Inspection


@dataclass
class CleanResult:
    """A cleaned file plus its before/after inspection reports."""

    data: bytes
    inspection: Inspection
    post: Inspection
    format_key: str


def inspect_bytes(data: bytes, *, keep_color_profile: bool = True,
                  keep_orientation: bool = True) -> Inspection:
    """Inspect *data* and return a report. Never modifies or re-encodes anything."""
    key = detect_format(data)
    if key is None:
        return Inspection(
            format="Unrecognised", format_key="", kind="file", mime="application/octet-stream",
            supported=False,
            error=("Unrecognised or unsupported file type. Native support covers JPEG, PNG/APNG, WebP, GIF, "
                   "MP3/MP2/MP1, AAC (ADTS), FLAC, Ogg Vorbis/Opus, WAV, AIFF/AIFF-C and M4A/MP4."),
        )
    h = HANDLERS[key]
    try:
        return h.inspect(data, keep_color_profile=keep_color_profile, keep_orientation=keep_orientation)
    except UnsupportedVariant as exc:
        return Inspection(format=h.label, format_key=key, kind=h.kind, mime=h.mime,
                          supported=False, error=str(exc))
    except InvalidMedia as exc:
        return Inspection(format=h.label, format_key=key, kind=h.kind, mime=h.mime,
                          supported=False, error=f"Malformed {h.label}: {exc}")


def clean_bytes(data: bytes, *, keep_color_profile: bool = True,
                keep_orientation: bool = True) -> CleanResult:
    """Remove metadata losslessly and verify the cleaned output by re-inspecting it.

    Raises UnsupportedFormat for unknown files, InvalidMedia for malformed or
    inconsistent containers and UnsupportedVariant for recognised variants the
    native engine deliberately refuses to rewrite.
    """
    key = detect_format(data)
    if key is None:
        raise UnsupportedFormat(
            "Unrecognised or unsupported file type. Supported: JPEG, PNG, WebP, GIF, MP3, AAC, FLAC, "
            "Ogg Vorbis/Opus, WAV, AIFF and M4A/MP4."
        )
    h = HANDLERS[key]
    pre = inspect_bytes(data, keep_color_profile=keep_color_profile, keep_orientation=keep_orientation)
    if not pre.supported:
        msg = pre.error or "Unsupported file variant."
        if msg.startswith("Malformed") or msg.startswith("Malformed "):
            raise InvalidMedia(msg)
        raise UnsupportedVariant(msg)
    if pre.metadata_count == 0:
        # Nothing to strip: still rewrite deterministically so container quirks
        # (trailing bytes, padding) are normalised, then verify as usual.
        pass
    out = h.clean(data, keep_color_profile=keep_color_profile, keep_orientation=keep_orientation)
    if not isinstance(out, (bytes, bytearray)) or not out:
        raise InvalidMedia("Cleaner produced empty output.")
    out = bytes(out)
    post = inspect_bytes(out, keep_color_profile=keep_color_profile, keep_orientation=keep_orientation)
    if not post.supported:
        raise InvalidMedia(f"Output verification failed: {post.error}")
    if post.metadata_count:
        leftover = post.removed[0] if post.removed else None
        what = f" ({leftover.group}: {leftover.name})" if leftover else ""
        raise InvalidMedia(f"Output verification failed: {post.metadata_count} removable item(s) remain{what}.")
    return CleanResult(data=out, inspection=pre, post=post, format_key=key)


def atomic_write(path: str | os.PathLike[str], data: bytes) -> None:
    """Write *data* atomically: temp file in the destination folder, then replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".puresweep-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def clean_file(in_path: str | os.PathLike[str], out_path: str | os.PathLike[str], *,
               keep_color_profile: bool = True, keep_orientation: bool = True) -> CleanResult:
    """Clean one file on disk and write the result atomically."""
    try:
        data = Path(in_path).read_bytes()
    except OSError as exc:
        raise PureSweepError(f"Cannot read {in_path}: {exc}") from exc
    result = clean_bytes(data, keep_color_profile=keep_color_profile, keep_orientation=keep_orientation)
    atomic_write(out_path, result.data)
    return result

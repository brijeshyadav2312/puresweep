"""WebP inspector and lossless cleaner (RIFF container, whitelist rewrite).

The compressed VP8 / VP8L / ANMF bitstreams are copied byte for byte. Only the
structural image chunks and (by default) the ICC profile survive. EXIF is
replaced by a 26-byte orientation-only block when rotation is needed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..errors import InvalidMedia
from ..exif import findings_from_exif, minimal_orientation_tiff, orientation_from_blob
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes, scan_ai
from ..models import Finding, Inspection, HIGH, KEPT, MEDIUM, PROTECTED, REMOVED, finding

WEBP_FORMAT = "WebP"
WEBP_MIME = "image/webp"
WEBP_KEY = "webp"

_FRAME_CHUNKS = {b"ALPH", b"VP8 ", b"VP8L", b"ANIM", b"ANMF"}
_IMAGE_CHUNKS = {b"VP8 ", b"VP8L", b"ANMF"}

FLAG_ICC = 0x20
FLAG_ALPHA = 0x10
FLAG_EXIF = 0x08
FLAG_XMP = 0x04
FLAG_ANIM = 0x02


@dataclass
class WebpChunk:
    fourcc: bytes
    payload: bytes
    start: int
    data_end: int  # end of payload (excluding pad byte)
    end: int  # end including pad byte

    @property
    def name(self) -> str:
        return self.fourcc.decode("latin-1")


def _parse(data: bytes) -> tuple[list[WebpChunk], int, int]:
    """Return (chunks, riff_end, riff_size_field)."""
    n = len(data)
    if n < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise InvalidMedia("Not a WebP file (missing RIFF/WEBP header).")
    riff_size = int.from_bytes(data[4:8], "little")
    riff_end = 8 + riff_size
    if riff_end < 12:
        raise InvalidMedia("Malformed WebP: invalid RIFF size.")
    if riff_end > n + 1:
        raise InvalidMedia("Malformed WebP: RIFF size exceeds file length.")
    limit = min(riff_end, n)
    pos = 12
    chunks: list[WebpChunk] = []
    while pos + 8 <= limit:
        fourcc = data[pos:pos + 4]
        size = int.from_bytes(data[pos + 4:pos + 8], "little")
        data_end = pos + 8 + size
        if data_end > limit:
            raise InvalidMedia(f"Malformed WebP: chunk '{fourcc.decode('latin-1')}' exceeds RIFF size.")
        end = data_end + (size & 1)
        chunks.append(WebpChunk(fourcc, data[pos + 8:data_end], pos, data_end, min(end, limit)))
        pos = end
    if not chunks:
        raise InvalidMedia("Malformed WebP: no chunks found.")
    if not any(c.fourcc in _IMAGE_CHUNKS for c in chunks):
        raise InvalidMedia("Malformed WebP: no image bitstream chunk found.")
    return chunks, limit, riff_size


def _vp8x_info(payload: bytes) -> tuple[int, int, int]:
    if len(payload) < 10:
        raise InvalidMedia("Malformed WebP: truncated VP8X chunk.")
    flags = payload[0]
    w = int.from_bytes(payload[4:7], "little") + 1
    h = int.from_bytes(payload[7:10], "little") + 1
    return flags, w, h


def _image_dims(fourcc: bytes, payload: bytes) -> tuple[int, int, bool]:
    """Return (width, height, has_alpha) for a plain VP8 or VP8L bitstream."""
    if fourcc == b"VP8 ":
        if len(payload) < 10 or payload[3:6] != b"\x9d\x01\x2a":
            raise InvalidMedia("Malformed WebP: bad VP8 keyframe header.")
        w = struct.unpack_from("<H", payload, 6)[0] & 0x3FFF
        h = struct.unpack_from("<H", payload, 8)[0] & 0x3FFF
        return w, h, False
    if fourcc == b"VP8L":
        if len(payload) < 5 or payload[0] != 0x2F:
            raise InvalidMedia("Malformed WebP: bad VP8L signature.")
        bits = struct.unpack_from("<I", payload, 1)[0]
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1, bool((bits >> 28) & 1)
    raise InvalidMedia("Unsupported WebP image chunk.")


def _chunk(fourcc: bytes, payload: bytes) -> bytes:
    out = fourcc + len(payload).to_bytes(4, "little") + payload
    if len(payload) & 1:
        out += b"\x00"
    return out


def _loose_text(payload: bytes) -> str:
    out = bytearray()
    for b in payload[:600]:
        out.append(b if 32 <= b < 127 or b in (9, 10, 13) else 32)
    return clean_text(bytes(out), 160)


def inspect_webp(data: bytes, *, keep_color_profile: bool = True,
                 keep_orientation: bool = True) -> Inspection:
    chunks, limit, _ = _parse(data)
    findings: list[Finding] = []
    notes: list[str] = []
    icc: list[bytes] = []
    for c in chunks:
        cc, p = c.fourcc, c.payload
        if cc in _FRAME_CHUNKS or cc == b"VP8X":
            continue
        if cc == b"ICCP":
            icc.append(p)
        elif cc == b"EXIF":
            if p.startswith(b"Exif\x00\x00") or p[:4] in (b"II*\x00", b"MM\x00*"):
                fs, _ = findings_from_exif(p, orientation_kept=keep_orientation)
                findings.extend(fs)
            elif p:
                findings.append(text_finding("EXIF", "EXIF block", _loose_text(p), severity=HIGH))
        elif cc == b"XMP ":
            findings.extend(xmp_findings(p, "XMP"))
        elif cc == b"C2PA":
            text = p[:262144].decode("latin-1", "ignore")
            ai = scan_ai(text)
            findings.append(finding(
                "C2PA", "C2PA / JUMBF provenance manifest",
                f"{human_bytes(len(p))} manifest chunk",
                severity=HIGH, ai=bool(ai) or b"c2pa" in p[:4096].lower(),
                ai_labels=ai or (["C2PA provenance manifest"] if b"c2pa" in p[:4096].lower() else None),
            ))
        else:
            findings.append(text_finding(
                "WebP chunk", f"Unknown chunk '{c.name}'",
                _loose_text(p) or human_bytes(len(p)),
                severity=MEDIUM,
            ))
    if icc:
        entries = len(icc)
        detail = f"{entries} ICC profile chunk{'s' if entries != 1 else ''}, {human_bytes(sum(map(len, icc)))}"
        if keep_color_profile:
            findings.append(finding("Colour", "ICC colour profile", detail + " — kept so colours render identically",
                                    action=KEPT, severity=PROTECTED))
        else:
            findings.append(finding("Colour", "ICC colour profile", detail + " — stripped on request; colours may shift",
                                    action=REMOVED, severity=HIGH))
    trailing = data[limit:]
    if trailing:
        findings.append(text_finding("Trailer", "Data after WebP RIFF", _loose_text(trailing), severity=HIGH))
    notes.append("VP8/VP8L/ANMF bitstreams are copied byte for byte; only container chunks are rewritten.")
    return Inspection.from_findings(
        fmt=WEBP_FORMAT, format_key=WEBP_KEY, kind="image", mime=WEBP_MIME,
        findings=findings, notes=notes,
    )


def clean_webp(data: bytes, *, keep_color_profile: bool = True,
               keep_orientation: bool = True) -> bytes:
    chunks, _, _ = _parse(data)
    orientation: int | None = None
    for c in chunks:
        if c.fourcc == b"EXIF":
            orientation = orientation_from_blob(c.payload)
            if orientation is not None:
                break
    wanted_exif = bool(keep_orientation and orientation and orientation != 1)

    original_vp8x = next((c for c in chunks if c.fourcc == b"VP8X"), None)
    flags = 0
    width = height = 0
    had_vp8x = original_vp8x is not None
    if original_vp8x is not None:
        flags, width, height = _vp8x_info(original_vp8x.payload)

    kept_icc: list[bytes] = []
    body: list[bytes] = []
    animation = bool(flags & FLAG_ANIM)
    alpha = bool(flags & FLAG_ALPHA)

    for c in chunks:
        cc, p = c.fourcc, c.payload
        if cc == b"VP8X":
            continue
        if cc == b"ICCP":
            if keep_color_profile and not kept_icc:
                kept_icc.append(p)
            continue
        if cc in _FRAME_CHUNKS:
            body.append(_chunk(cc, p))
            if cc in (b"ANIM", b"ANMF"):
                animation = True
            if cc == b"ALPH":
                alpha = True
            continue
        # EXIF, XMP, C2PA and unknown chunks are dropped.
    if not had_vp8x and wanted_exif:
        # Need canvas dimensions for a new VP8X chunk.
        first = next((c for c in chunks if c.fourcc in (b"VP8 ", b"VP8L")), None)
        if first is None:
            raise InvalidMedia("Cannot add orientation: no still image bitstream found.")
        width, height, has_alpha = _image_dims(first.fourcc, first.payload)
        alpha = alpha or has_alpha
    if had_vp8x or wanted_exif:
        new_flags = 0
        if alpha:
            new_flags |= FLAG_ALPHA
        if animation:
            new_flags |= FLAG_ANIM
        if kept_icc:
            new_flags |= FLAG_ICC
        if wanted_exif:
            new_flags |= FLAG_EXIF
        vp8x = bytes([new_flags, 0, 0, 0]) + (width - 1).to_bytes(3, "little") + (height - 1).to_bytes(3, "little")
        parts = [_chunk(b"VP8X", vp8x)]
        for p in kept_icc:
            parts.append(_chunk(b"ICCP", p))
        parts.extend(body)
        if wanted_exif:
            parts.append(_chunk(b"EXIF", minimal_orientation_tiff(orientation or 1)))
    else:
        parts = []
        for p in kept_icc:
            parts.append(_chunk(b"ICCP", p))
        parts.extend(body)
    payload = b"WEBP" + b"".join(parts)
    return b"RIFF" + len(payload).to_bytes(4, "little") + payload

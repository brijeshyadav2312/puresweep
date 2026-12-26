"""JPEG inspector and lossless cleaner.

The compressed image is never decoded. Structural markers (DQT, DHT, SOF,
DRI, DAC, SOS and all entropy-coded scan bytes) are copied byte for byte.
Only marker segments that carry metadata are dropped, plus any bytes after EOI.

By default two appearance-critical items survive in minimal form:
  * ICC colour profile (APP2 ICC_PROFILE), unless strip_color=True
  * EXIF Orientation only (26-byte TIFF inside APP1), unless strip_orientation=True
The Adobe APP14 colour-transform segment is also kept because it changes how
CMYK/YCCK data is interpreted. A minimal JFIF APP0 replaces any original JFIF
density/thumbnail data.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..errors import InvalidMedia
from ..exif import (
    EXIF_PREFIX,
    findings_from_exif,
    orientation_from_blob,
    minimal_orientation_jpeg,
)
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes, scan_ai
from ..models import (
    Finding,
    Inspection,
    HIGH,
    KEPT,
    MEDIUM,
    PROTECTED,
    REMOVED,
    finding,
)

JPEG_FORMAT = "JPEG"
JPEG_MIME = "image/jpeg"
JPEG_KEY = "jpeg"

_STANDALONE = {0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9}
_MIN_JFIF = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
_APP_NAMES = {
    0xE0: "APP0", 0xE1: "APP1", 0xE2: "APP2", 0xE3: "APP3", 0xE4: "APP4",
    0xE5: "APP5", 0xE6: "APP6", 0xE7: "APP7", 0xE8: "APP8", 0xE9: "APP9",
    0xEA: "APP10", 0xEB: "APP11", 0xEC: "APP12", 0xED: "APP13", 0xEE: "APP14",
    0xEF: "APP15",
}
_SOF_MARKERS = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB,
                0xCD, 0xCE, 0xCF}
_XMP_JPEG = b"http://ns.adobe.com/xap/1.0/\x00"
_XMP_EXT = b"http://ns.adobe.com/xmp/extension/\x00"


@dataclass
class JpegSegment:
    marker: int
    payload: bytes
    entropy: bytes | None = None


def _header_findings(payload: bytes) -> list[Finding]:
    if not payload.startswith(b"EXIF\x00\x00") and not payload.startswith(EXIF_PREFIX):
        return []
    # Only canonical "Exif\0\0" marks EXIF; "EXIF" would be a vendor quirk.
    if not payload.startswith(EXIF_PREFIX):
        return []
    return []


def parse_jpeg(data: bytes) -> tuple[list[JpegSegment], int]:
    """Parse marker structure. Returns (segments, offset just past EOI)."""
    n = len(data)
    if n < 4 or data[:2] != b"\xff\xd8":
        raise InvalidMedia("Not a JPEG file (missing SOI marker).")
    pos = 2
    segments: list[JpegSegment] = []
    eoi_end: int | None = None
    while pos < n:
        if data[pos] != 0xFF:
            raise InvalidMedia(f"Malformed JPEG: expected marker at byte {pos}.")
        start = pos
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            raise InvalidMedia("Malformed JPEG: truncated marker.")
        marker = data[pos]
        pos += 1
        if marker in _STANDALONE:
            if marker == 0xD9:
                eoi_end = pos
                break
            if marker == 0xD8:
                raise InvalidMedia("Malformed JPEG: duplicate SOI marker.")
            # TEM or stray RST outside a scan: ignore but never emit.
            continue
        if pos + 2 > n:
            raise InvalidMedia("Malformed JPEG: truncated segment length.")
        length = int.from_bytes(data[pos:pos + 2], "big")
        if length < 2 or pos + length > n:
            raise InvalidMedia(f"Malformed JPEG: bad length for marker 0xFF{marker:02X}.")
        payload = data[pos + 2:pos + length]
        pos += length
        entropy: bytes | None = None
        if marker == 0xDA:  # SOS — entropy-coded data follows the header
            ent_start = pos
            q = pos
            while True:
                ff = data.find(b"\xff", q)
                if ff < 0 or ff + 1 >= n:
                    raise InvalidMedia("Malformed JPEG: scan data has no terminating marker.")
                k = ff + 1
                while k < n and data[k] == 0xFF:
                    k += 1
                if k >= n:
                    raise InvalidMedia("Malformed JPEG: truncated scan terminator.")
                nxt = data[k]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                    q = k + 1
                    continue
                break
            entropy = data[ent_start:ff]
            pos = ff
        segments.append(JpegSegment(marker, payload, entropy))
    if eoi_end is None:
        raise InvalidMedia("Malformed JPEG: missing EOI marker.")
    return segments, eoi_end


def _xmp_payload(payload: bytes) -> tuple[str | None, bytes]:
    if payload.startswith(_XMP_JPEG):
        return "xmp", payload[len(_XMP_JPEG):]
    if payload.startswith(_XMP_EXT):
        return "extended", payload[len(_XMP_EXT):]
    return None, payload


def _segment_findings(seg: JpegSegment, *, keep_color_profile: bool,
                      keep_orientation: bool) -> list[Finding]:
    m, p = seg.marker, seg.payload
    out: list[Finding] = []
    if m == 0xE0:
        if p.startswith(b"JFIF\x00"):
            if len(p) >= 14:
                units, xd, yd, xt, yt = p[7], int.from_bytes(p[8:10], "big"), int.from_bytes(p[10:12], "big"), p[12], p[13]
                if xt or yt:
                    out.append(finding("JFIF", "JFIF embedded thumbnail", f"{xt}×{yt} px", severity=HIGH))
                if units != 0 or xd != 1 or yd != 1:
                    out.append(finding("JFIF", "JFIF pixel density", f"{xd}×{yd}, units={units}"))
            else:
                out.append(finding("JFIF", "Malformed JFIF header", human_bytes(len(p)), severity=HIGH))
        elif p.startswith(b"JFXX\x00"):
            out.append(finding("JFIF", "JFIF extension (JFXX)", human_bytes(len(p))))
        elif p:
            out.append(text_finding("Vendor metadata", "APP0 vendor block", clean_text(p, 140)))
        return out
    if m == 0xE1:
        if p.startswith(EXIF_PREFIX):
            fs, _ = findings_from_exif(p, orientation_kept=keep_orientation)
            return fs
        kind, body = _xmp_payload(p)
        if kind == "xmp":
            return xmp_findings(body, "XMP")
        if kind == "extended":
            # Extended XMP is a GUID + full length + offset + chunk.
            head = body[:40]
            text = body[40:].decode("utf-8", "replace")
            ret = text_finding("XMP", "Extended XMP chunk", text or human_bytes(len(body)), detail_limit=150)
            ret.ai_signal = ret.ai_signal or any(scan_ai(body.decode("latin-1", "ignore")))
            return [ret]
        return [text_finding("Vendor metadata", "APP1 metadata block", p.decode("latin-1", "replace"), detail_limit=140)]
    if m == 0xE2:
        if p.startswith(b"ICC_PROFILE\x00"):
            return []  # handled collectively
        return [text_finding("Vendor metadata", "APP2 metadata (MPF/FPXR/vendor)", p.decode("latin-1", "replace"), detail_limit=140)]
    if m == 0xEB:
        low = p[:4096].lower()
        if b"jumb" in low or b"c2pa" in low or b"jp  " in low:
            ai = bool(scan_ai(p.decode("latin-1", "ignore")))
            return [finding("C2PA", "C2PA / JUMBF provenance manifest",
                            f"{human_bytes(len(p))} manifest segment",
                            severity=HIGH, ai=ai,
                            ai_labels=["C2PA provenance manifest"] if ai else None)]
        return [text_finding("Vendor metadata", "APP11 data block", p.decode("latin-1", "replace"), detail_limit=140)]
    if m == 0xED:
        ret = [text_finding("IPTC", "IPTC / Photoshop IRB block", p.decode("latin-1", "replace"), detail_limit=150)]
        return ret
    if m == 0xEE and p.startswith(b"Adobe"):
        version = p[5] if len(p) > 5 else 0
        transform = p[11] if len(p) > 11 else 0
        return [finding("Colour", "Adobe APP14 colour transform",
                        f"version {version}, transform {transform} — kept for correct colour decoding",
                        action=KEPT, severity=PROTECTED)]
    if 0xE0 <= m <= 0xEF:
        name = _APP_NAMES.get(m, f"APP{m - 0xE0}")
        return [text_finding("Vendor metadata", f"{name} vendor metadata", p.decode("latin-1", "replace"), detail_limit=140)]
    if m == 0xFE:
        return [text_finding("Comment", "JPEG comment", p.decode("utf-8", "replace"), detail_limit=200)]
    return out


def inspect_jpeg(data: bytes, *, keep_color_profile: bool = True,
                 keep_orientation: bool = True) -> Inspection:
    segments, eoi_end = parse_jpeg(data)
    findings: list[Finding] = []
    notes: list[str] = []
    icc_segments: list[bytes] = []
    for seg in segments:
        if seg.marker == 0xE2 and seg.payload.startswith(b"ICC_PROFILE\x00"):
            icc_segments.append(seg.payload)
        else:
            findings.extend(_segment_findings(seg, keep_color_profile=keep_color_profile,
                                              keep_orientation=keep_orientation))
    if icc_segments:
        if keep_color_profile:
            findings.append(finding(
                "Colour", "ICC colour profile",
                f"{len(icc_segments)} APP2 segment{'s' if len(icc_segments) != 1 else ''}, {human_bytes(sum(map(len, icc_segments)))} — kept so colours render identically",
                action=KEPT, severity=PROTECTED,
            ))
        else:
            findings.append(finding(
                "Colour", "ICC colour profile",
                f"{len(icc_segments)} APP2 segment(s), {human_bytes(sum(map(len, icc_segments)))} — stripped on request; colours may shift",
                action=REMOVED, severity=HIGH,
            ))
    trailing = data[eoi_end:]
    if trailing:
        findings.append(text_finding("Trailer", "Data after JPEG end", trailing.decode("latin-1", "replace"), detail_limit=140, severity=HIGH))
    if any(s.marker == 0xE0 and s.payload.startswith(b"JFIF\x00") for s in segments):
        notes.append("The JFIF APP0 header is normalised to neutral density with no thumbnail.")
    if any(s.marker in _SOF_MARKERS for s in segments) is False or not any(s.marker == 0xDA for s in segments):
        raise InvalidMedia("JPEG has no frame header or scan data.")
    return Inspection.from_findings(
        fmt=JPEG_FORMAT, format_key=JPEG_KEY, kind="image", mime=JPEG_MIME,
        findings=findings, notes=notes,
    )


def clean_jpeg(data: bytes, *, keep_color_profile: bool = True,
               keep_orientation: bool = True) -> bytes:
    segments, _ = parse_jpeg(data)
    if not any(s.marker in _SOF_MARKERS for s in segments) or not any(s.marker == 0xDA for s in segments):
        raise InvalidMedia("JPEG has no frame header or scan data.")

    orientation: int | None = None
    first_exif_idx: int | None = None
    for i, seg in enumerate(segments):
        if seg.marker == 0xE1 and seg.payload.startswith(EXIF_PREFIX):
            if orientation is None:
                orientation = orientation_from_blob(seg.payload)
            if first_exif_idx is None:
                first_exif_idx = i

    out = bytearray(b"\xff\xd8")
    wrote_jfif = False
    wrote_orientation = False

    def emit(marker: int, payload: bytes) -> None:
        out.append(0xFF)
        out.append(marker)
        out.extend((len(payload) + 2).to_bytes(2, "big"))
        out.extend(payload)

    for i, seg in enumerate(segments):
        m, p = seg.marker, seg.payload
        if m == 0xE0:
            if p.startswith(b"JFIF\x00") and not wrote_jfif:
                emit(0xE0, _MIN_JFIF)
                wrote_jfif = True
            # JFXX and other APP0 vendor blocks are dropped.
            continue
        if m == 0xE1:
            if i == first_exif_idx and keep_orientation and orientation and orientation != 1:
                emit(0xE1, minimal_orientation_jpeg(orientation))
                wrote_orientation = True
            # EXIF, XMP and every other APP1 block are dropped.
            continue
        if m == 0xE2:
            if keep_color_profile and p.startswith(b"ICC_PROFILE\x00"):
                emit(m, p)
            continue
        if m == 0xEE and p.startswith(b"Adobe"):
            emit(m, p)
            continue
        if 0xE3 <= m <= 0xEF or m == 0xFE:
            # APP3..APP13, APP15 vendor/metadata segments and COM comments.
            continue
        if m == 0xDA:
            emit(m, p)
            if seg.entropy:
                out.extend(seg.entropy)
            continue
        if m in _SOF_MARKERS or m in (0xC4, 0xCC, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF):
            emit(m, p)
            continue
        # Anything else (unknown/reserved marker with payload) is dropped.
    out.extend(b"\xff\xd9")
    return bytes(out)

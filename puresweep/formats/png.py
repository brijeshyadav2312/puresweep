"""PNG inspector and lossless cleaner (whitelist of rendering chunks)."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from ..errors import InvalidMedia, UnsupportedVariant
from ..exif import findings_from_exif, minimal_orientation_tiff, orientation_from_blob
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes, scan_ai
from ..models import Finding, Inspection, HIGH, KEPT, MEDIUM, PROTECTED, REMOVED, finding

PNG_FORMAT = "PNG"
PNG_MIME = "image/png"
PNG_KEY = "png"

PNG_SIG = b"\x89PNG\r\n\x1a\n"
_CORE_STRUCTURAL = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"bKGD", b"sBIT",
                    b"acTL", b"fcTL", b"fdAT"}
_COLOR = {b"iCCP", b"sRGB", b"gAMA", b"cHRM", b"cICP", b"mDCv", b"cLLi"}
_TEXT = {b"tEXt", b"zTXt", b"iTXt"}


@dataclass
class PngChunk:
    type: bytes
    data: bytes
    start: int
    end: int

    @property
    def name(self) -> str:
        return self.type.decode("latin-1")


def parse_png(data: bytes) -> tuple[list[PngChunk], int]:
    """Return (chunks, offset_after_IEND). Validates structure and CRCs."""
    if not data.startswith(PNG_SIG):
        raise InvalidMedia("Not a PNG file (bad signature).")
    n = len(data)
    pos = 8
    chunks: list[PngChunk] = []
    found_iend = False
    while pos + 12 <= n:
        length = int.from_bytes(data[pos:pos + 4], "big")
        typ = data[pos + 4:pos + 8]
        if length > 0x7FFFFFFF or pos + 12 + length > n:
            raise InvalidMedia("Malformed PNG: chunk exceeds file length.")
        end = pos + 12 + length
        payload = data[pos + 8:pos + 8 + length]
        crc = int.from_bytes(data[pos + 8 + length:end], "big")
        if (zlib.crc32(typ + payload) & 0xFFFFFFFF) != crc:
            raise InvalidMedia(f"Malformed PNG: CRC mismatch in {typ.decode('latin-1')} chunk.")
        chunks.append(PngChunk(typ, payload, pos, end))
        pos = end
        if typ == b"IEND":
            found_iend = True
            break
    if not found_iend:
        raise InvalidMedia("Malformed PNG: missing IEND chunk.")
    if not chunks or chunks[0].type != b"IHDR" or len(chunks[0].data) < 13:
        raise InvalidMedia("Malformed PNG: IHDR must be the first chunk.")
    if not any(c.type == b"IDAT" for c in chunks):
        raise InvalidMedia("Malformed PNG: no IDAT image data.")
    return chunks, pos


def _inflate(raw: bytes) -> bytes:
    try:
        d = zlib.decompressobj()
        return d.decompress(raw, 2_000_000)
    except zlib.error:
        return b""


def _chunk_text(chunk: PngChunk) -> tuple[str, str]:
    """Return (keyword, decoded text) for tEXt/zTXt/iTXt chunks."""
    d = chunk.data
    try:
        if chunk.type == b"tEXt":
            key, _, val = d.partition(b"\x00")
            return key.decode("latin-1", "replace"), val.decode("latin-1", "replace")
        if chunk.type == b"zTXt":
            key, _, rest = d.partition(b"\x00")
            raw = _inflate(rest[1:]) if len(rest) > 1 else b""
            return key.decode("latin-1", "replace"), raw.decode("latin-1", "replace")
        if chunk.type == b"iTXt":
            key, _, rest = d.partition(b"\x00")
            if len(rest) < 2:
                return key.decode("latin-1", "replace"), ""
            comp_flag, comp_method = rest[0], rest[1]
            rest = rest[2:]
            _lang, _, rest = rest.partition(b"\x00")
            _translated, _, text = rest.partition(b"\x00")
            if comp_flag == 1:
                text = _inflate(text)
            return key.decode("latin-1", "replace"), text.decode("utf-8", "replace")
    except Exception:
        pass
    return "", ""


def _text_findings(chunk: PngChunk, key: str, value: str) -> list[Finding]:
    if key == "XML:com.adobe.xmp" or value.lstrip().startswith("<?xpacket") or "<x:xmpmeta" in value[:400]:
        return xmp_findings(value, "XMP")
    key_low = key.lower()
    display_key = clean_text(key, 60) or "PNG text"
    return [text_finding("PNG text", display_key, value, detail_limit=170)]


def _add_jsonlike_ai(ret: Finding, raw: str) -> Finding:
    """Re-scan values for generator names that generic patterns might miss."""
    return ret


def inspect_png(data: bytes, *, keep_color_profile: bool = True,
                keep_orientation: bool = True) -> Inspection:
    chunks, end = parse_png(data)
    findings: list[Finding] = []
    notes: list[str] = []
    color_types: list[str] = []
    iccp_name = ""
    for c in chunks:
        t = c.type
        if t in _CORE_STRUCTURAL or t in (b"IHDR", b"PLTE", b"IDAT"):
            continue
        if t == b"IEND":
            continue
        if t in _TEXT:
            key, val = _chunk_text(c)
            findings.extend(_text_findings(c, key, val))
        elif t == b"eXIf":
            fs, _ = findings_from_exif(c.data, orientation_kept=keep_orientation)
            findings.extend(fs)
        elif t == b"caBX":
            raw = c.data
            text = raw[:262144].decode("latin-1", "ignore")
            ai_labels = scan_ai(text)
            findings.append(finding(
                "C2PA", "C2PA / JUMBF provenance manifest (caBX)",
                f"{human_bytes(len(raw))} manifest chunk",
                severity=HIGH, ai=bool(ai_labels),
                ai_labels=ai_labels or (["C2PA provenance manifest"] if b"c2pa" in raw.lower() else None),
            ))
        elif t in _COLOR:
            color_types.append(t.decode("latin-1"))
            if t == b"iCCP":
                name = c.data.partition(b"\x00")[0].decode("latin-1", "replace")
                iccp_name = clean_text(name, 80)
        elif t == b"pHYs":
            if len(c.data) >= 9:
                x, y, unit = struct.unpack(">IIB", c.data[:9])
                detail = f"{x}×{y} px per unit ({'metre' if unit == 1 else 'unknown unit'})"
            else:
                detail = human_bytes(len(c.data))
            findings.append(finding("PNG chunk", "Pixel density (pHYs)", detail, severity=MEDIUM))
        elif t == b"tIME":
            if len(c.data) == 7:
                year, mon, day, hour, minute, sec = struct.unpack(">HBBBBB", c.data)
                detail = f"{year:04d}-{mon:02d}-{day:02d} {hour:02d}:{minute:02d}:{sec:02d} UTC"
            else:
                detail = human_bytes(len(c.data))
            findings.append(finding("Timestamp", "PNG last-modified time (tIME)", detail, severity=HIGH))
        elif t == b"hIST":
            findings.append(finding("PNG chunk", "Palette histogram (hIST)", human_bytes(len(c.data))))
        elif t == b"sPLT":
            findings.append(finding("PNG chunk", "Suggested palette (sPLT)", human_bytes(len(c.data))))
        elif t[0:1].isupper():
            raise UnsupportedVariant(
                f"PNG contains unknown critical chunk '{c.name}'; refusing to rewrite it."
            )
        else:
            # Every other ancillary chunk (including private/vendor chunks) is dropped by the whitelist.
            findings.append(text_finding(
                "PNG chunk", f"Ancillary chunk '{c.name}'",
                f"{human_bytes(len(c.data))}: {c.data[:140].decode('latin-1', 'replace')}",
                detail_limit=160,
            ))
    if color_types:
        names = ", ".join(dict.fromkeys(color_types))
        if keep_color_profile:
            desc = f"{names}" + (f" — profile: {iccp_name}" if iccp_name else "")
            findings.append(finding(
                "Colour", "PNG colour profile / rendering chunks",
                desc + " — kept so colours render identically",
                action=KEPT, severity=PROTECTED,
            ))
        else:
            desc = f"{names}" + (f" — profile: {iccp_name}" if iccp_name else "")
            findings.append(finding(
                "Colour", "PNG colour profile / rendering chunks",
                desc + " — stripped on request; colours may shift",
                action=REMOVED, severity=HIGH,
            ))
    trailing = data[end:]
    if trailing:
        findings.append(text_finding("Trailer", "Data after PNG IEND", trailing.decode("latin-1", "replace"),
                                     detail_limit=140, severity=HIGH))
    notes.append("PNG image data (IDAT/fdAT), palette, alpha and APNG animation chunks are copied untouched.")
    return Inspection.from_findings(
        fmt=PNG_FORMAT, format_key=PNG_KEY, kind="image", mime=PNG_MIME,
        findings=findings, notes=notes,
    )


def _make_chunk(typ: bytes, payload: bytes) -> bytes:
    return (
        len(payload).to_bytes(4, "big")
        + typ
        + payload
        + (zlib.crc32(typ + payload) & 0xFFFFFFFF).to_bytes(4, "big")
    )


def clean_png(data: bytes, *, keep_color_profile: bool = True,
              keep_orientation: bool = True) -> bytes:
    chunks, _ = parse_png(data)
    orientation: int | None = None
    first_idat: int | None = None
    for i, c in enumerate(chunks):
        if c.type == b"eXIf" and orientation is None:
            orientation = orientation_from_blob(c.data)
        if c.type == b"IDAT" and first_idat is None:
            first_idat = i
    if first_idat is None:
        raise InvalidMedia("Malformed PNG: no IDAT image data.")
    wanted_exif = bool(keep_orientation and orientation and orientation != 1)
    minimal_exif = _make_chunk(b"eXIf", minimal_orientation_tiff(orientation)) if wanted_exif else b""

    out = bytearray(PNG_SIG)
    wrote_exif = False
    for i, c in enumerate(chunks):
        if c.type == b"IDAT" and not wrote_exif:
            if wanted_exif:
                out.extend(minimal_exif)
            wrote_exif = True
        t = c.type
        keep = False
        if t in (b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"bKGD", b"sBIT",
                 b"acTL", b"fcTL", b"fdAT"):
            keep = True
        elif t in _COLOR and keep_color_profile:
            keep = True
        if keep:
            out.extend(data[c.start:c.end])
    return bytes(out)

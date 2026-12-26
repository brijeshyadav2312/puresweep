"""Minimal, read-only EXIF/TIFF helpers and a 26-byte orientation block writer.

Only what PureSweep needs: read IFD0, ExifIFD and GPS IFD entries for the
inspector; read Orientation; and build the smallest possible EXIF block that
keeps display orientation without carrying any other tag.
"""

from __future__ import annotations

import struct
from typing import Any
from urllib.parse import unquote

from .heuristics import clean_text, scan_ai

EXIF_PREFIX = b"Exif\x00\x00"

_TYPE_SIZES = {
    1: 1,  # BYTE
    2: 1,  # ASCII
    3: 2,  # SHORT
    4: 4,  # LONG
    5: 8,  # RATIONAL
    6: 1,  # SBYTE
    7: 1,  # UNDEFINED
    8: 2,  # SSHORT
    9: 4,  # SLONG
    10: 8,  # SRATIONAL
    11: 4,  # FLOAT
    12: 8,  # DOUBLE
    13: 4,  # IFD
}

_IFD0_LABELS = {
    0x010E: "Image description",
    0x010F: "Camera make",
    0x0110: "Camera model",
    0x0128: "Resolution unit",
    0x0131: "Software",
    0x0132: "File change date",
    0x013B: "Artist",
    0x013C: "Host computer",
    0x8298: "Copyright",
    0x9C9B: "XPTitle",
    0x9C9C: "XPComment",
    0x9C9D: "XPAuthor",
    0x9C9E: "XPKeywords",
    0x9C9F: "XPSubject",
}

_EXIF_LABELS = {
    0x829A: "Exposure time",
    0x829D: "F-number",
    0x8822: "Exposure program",
    0x8827: "ISO speed",
    0x9003: "Date taken",
    0x9004: "Date digitised",
    0x9010: "Offset time",
    0x9011: "Offset time original",
    0x9012: "Offset time digitised",
    0x9201: "Shutter speed",
    0x9202: "Aperture",
    0x9204: "Exposure bias",
    0x9205: "Max aperture",
    0x9206: "Subject distance",
    0x9207: "Metering mode",
    0x9208: "Light source",
    0x9209: "Flash",
    0x920A: "Focal length",
    0x9214: "Subject area",
    0x927C: "Maker note",
    0x9286: "User comment",
    0x9290: "Sub-second time",
    0x9291: "Sub-second original",
    0x9292: "Sub-second digitised",
    0xA20E: "Focal plane X resolution",
    0xA20F: "Focal plane Y resolution",
    0xA210: "Focal plane resolution unit",
    0xA215: "Exposure index",
    0xA402: "Exposure mode",
    0xA403: "White balance",
    0xA404: "Digital zoom ratio",
    0xA405: "Focal length (35 mm)",
    0xA406: "Scene capture type",
    0xA408: "Contrast",
    0xA409: "Saturation",
    0xA40A: "Sharpness",
    0xA40C: "Subject distance range",
    0xA420: "Image unique ID",
    0xA430: "Camera owner name",
    0xA431: "Camera serial number",
    0xA432: "Lens specification",
    0xA433: "Lens make",
    0xA434: "Lens model",
    0xA435: "Lens serial number",
    0xA460: "Composite image",
    0xA500: "Gamma",
    0xC4A5: "Print image matching",
}

_GPS_LABELS = {
    0x0000: "GPS version",
    0x0001: "Latitude ref",
    0x0002: "Latitude",
    0x0003: "Longitude ref",
    0x0004: "Longitude",
    0x0005: "Altitude ref",
    0x0006: "Altitude",
    0x0007: "GPS time",
    0x0008: "GPS satellites",
    0x0009: "GPS status",
    0x000A: "GPS measure mode",
    0x000B: "GPS DOP",
    0x000C: "Speed ref",
    0x000D: "Speed",
    0x000E: "Track ref",
    0x000F: "Track",
    0x0010: "Image direction ref",
    0x0011: "Image direction",
    0x0012: "Geodetic survey data",
    0x001D: "GPS date",
    0x001E: "Differential correction",
}

# Technical values that are not identifying and are not useful in the inspector.
_SKIP_IFD0 = {0x0100, 0x0101, 0x0102, 0x0103, 0x0106, 0x0111, 0x0112, 0x0115,
              0x0116, 0x0117, 0x011A, 0x011B, 0x011C, 0x0212, 0x0213, 0x8769,
              0x8825, 0xA005, 0x014A, 0x0201, 0x0202}
_SKIP_EXIF = {0x9000, 0x9101, 0x9102, 0xA000, 0xA001, 0xA002, 0xA003, 0xA004,
              0xA005, 0xA300, 0xA301, 0xA302, 0xA401, 0xA407, 0xA40B}
_ASCII_TAGS = {0x010E, 0x010F, 0x0110, 0x0131, 0x013B, 0x013C, 0x8298,
               0x9003, 0x9004, 0x9010, 0x9011, 0x9012, 0xA430, 0xA431,
               0xA433, 0xA434, 0xA435, 0x9290, 0x9291, 0x9292}


def _u16(data: bytes, pos: int, little: bool) -> int:
    return struct.unpack_from("<H" if little else ">H", data, pos)[0]


def _u32(data: bytes, pos: int, little: bool) -> int:
    return struct.unpack_from("<I" if little else ">I", data, pos)[0]


def _decode_comment(raw: bytes) -> str:
    if raw.startswith(b"ASCII\x00\x00\x00"):
        raw = raw[8:]
    elif raw.startswith(b"UNICODE\x00"):
        raw = raw[8:]
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    elif raw.startswith(b"JIS\x00\x00\x00\x00\x00"):
        raw = raw[8:]
    return raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()


def _entry_value(data: bytes, tiff_start: int, entry_pos: int, little: bool,
                 typ: int, count: int, tag: int) -> Any:
    """Decode one IFD entry's value; returns a string, list, or None."""
    if typ not in _TYPE_SIZES or count < 0 or count > 4096:
        return None
    size = _TYPE_SIZES[typ] * count
    if size <= 4:
        raw = data[entry_pos + 8: entry_pos + 8 + size]
    else:
        off = _u32(data, entry_pos + 8, little)
        start = tiff_start + off
        if off < 8 or start < 0 or start + size > len(data):
            return None
        raw = data[start:start + size]

    try:
        if typ == 2:  # ASCII
            return raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
        if typ in (1, 6, 7, 8):  # bytes / shorts, incl. UNDEFINED
            if tag in (0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F):
                return raw.decode("utf-16-le", "replace").split("\x00", 1)[0].strip()
            if typ == 7 and tag == 0x9286:
                return _decode_comment(raw)
            if typ == 7:
                text = raw.decode("utf-8", "replace")
                printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
                if raw and printable / max(1, len(raw)) > 0.85:
                    return text.replace("\x00", " ").strip()
                return f"<binary, {len(raw)} bytes>"
            if typ == 8:
                vals = struct.unpack_from(("<" if little else ">") + f"{count}h", raw)
            else:
                vals = tuple(raw[:count])
            return ", ".join(str(v) for v in vals[:8]) + ("…" if count > 8 else "")
        if typ == 3:  # SHORT
            vals = struct.unpack_from(("<" if little else ">") + f"{count}H", raw)
            return ", ".join(str(v) for v in vals[:8]) + ("…" if count > 8 else "")
        if typ == 4:  # LONG
            vals = struct.unpack_from(("<" if little else ">") + f"{count}I", raw)
            return ", ".join(str(v) for v in vals[:8]) + ("…" if count > 8 else "")
        if typ == 9:  # SLONG
            vals = struct.unpack_from(("<" if little else ">") + f"{count}i", raw)
            return ", ".join(str(v) for v in vals[:8]) + ("…" if count > 8 else "")
        if typ in (5, 10):  # RATIONAL / SRATIONAL
            fmt = ("<" if little else ">") + ("II" if typ == 5 else "ii")
            vals = []
            for i in range(min(count, 4)):
                num, den = struct.unpack_from(fmt, raw, i * 8)
                if den == 0:
                    vals.append(f"{num}/0")
                elif typ == 5 and num % den == 0:
                    vals.append(str(num // den))
                else:
                    vals.append(f"{num / den:.4g}")
            return ", ".join(vals) + ("…" if count > 4 else "")
        if typ in (11, 12):
            fmt = ("<" if little else ">") + ("f" if typ == 11 else "d") * min(count, 4)
            vals = struct.unpack_from(fmt, raw)
            return ", ".join(f"{v:.4g}" for v in vals)
    except (struct.error, ValueError, OverflowError):
        return None
    return None


def _parse_ifd(data: bytes, tiff_start: int, ifd_offset: int, little: bool,
               labels: dict[int, str], skip: set[int], scope: str,
               limit: int = 96) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if ifd_offset < 8:
        return entries
    pos = tiff_start + ifd_offset
    if pos + 2 > len(data):
        return entries
    count = _u16(data, pos, little)
    count = min(count, limit)
    for i in range(count):
        e = pos + 2 + i * 12
        if e + 12 > len(data):
            break
        tag = _u16(data, e, little)
        if tag in skip:
            continue
        label = labels.get(tag)
        if not label:
            # Unknown maker-specific tag: preserve visibility, skip huge binaries.
            label = f"Tag 0x{tag:04X}"
        typ = _u16(data, e + 2, little)
        cnt = _u32(data, e + 4, little)
        value = _entry_value(data, tiff_start, e, little, typ, cnt, tag)
        if value is None or value == "":
            continue
        entries.append({"scope": scope, "tag": tag, "name": label, "value": value})
    return entries


def _first_ifd_pointer(data: bytes, tiff_start: int, little: bool, ifd_offset: int,
                       wanted_tag: int) -> int | None:
    pos = tiff_start + ifd_offset
    if pos + 2 > len(data):
        return None
    n = min(_u16(data, pos, little), 128)
    for i in range(n):
        e = pos + 2 + i * 12
        if e + 12 > len(data):
            break
        if _u16(data, e, little) == wanted_tag:
            typ = _u16(data, e + 2, little)
            if typ in (4, 13):
                return _u32(data, e + 8, little)
            if typ == 3:
                return _u16(data, e + 8, little)
    return None


def _tiff_view(blob: bytes) -> bytes | None:
    """Return bytes beginning at a TIFF header (strip Exif\\0\\0 if present)."""
    if blob.startswith(EXIF_PREFIX):
        blob = blob[len(EXIF_PREFIX):]
    if len(blob) < 8:
        return None
    if blob[:4] not in (b"II*\x00", b"MM\x00*"):
        return None
    return blob


def orientation_from_blob(blob: bytes) -> int | None:
    """Read Orientation (0x0112) from IFD0 of an EXIF/TIFF blob, if valid."""
    tiff = _tiff_view(blob)
    if tiff is None:
        return None
    little = tiff[:2] == b"II"
    try:
        ifd0 = _u32(tiff, 4, little)
        pos = ifd0
        if pos < 8 or pos + 2 > len(tiff):
            return None
        n = min(_u16(tiff, pos, little), 512)
        for i in range(n):
            e = pos + 2 + i * 12
            if e + 12 > len(tiff):
                break
            tag = _u16(tiff, e, little)
            if tag != 0x0112:
                continue
            typ = _u16(tiff, e + 2, little)
            cnt = _u32(tiff, e + 4, little)
            if cnt >= 1 and typ == 3:
                v = _u16(tiff, e + 8, little)
            elif cnt >= 1 and typ == 4:
                v = _u32(tiff, e + 8, little)
            else:
                return None
            return v if 1 <= v <= 8 else None
    except (struct.error, IndexError):
        return None
    return None


def exif_entries(blob: bytes) -> tuple[int | None, list[dict[str, Any]]]:
    """Return (orientation, entries) from an EXIF/TIFF blob.

    Entries have keys scope ('IFD0', 'ExifIFD', 'GPS'), tag, name, value.
    Orientation is returned separately because it is kept by default.
    """
    tiff = _tiff_view(blob)
    if tiff is None:
        return None, []
    little = tiff[:2] == b"II"
    orientation: int | None = None
    entries: list[dict[str, Any]] = []
    try:
        ifd0 = _u32(tiff, 4, little)
        if ifd0 < 8 or ifd0 + 2 > len(tiff):
            return None, []
        n0 = min(_u16(tiff, ifd0, little), 256)
        for i in range(n0):
            e = ifd0 + 2 + i * 12
            if e + 12 > len(tiff):
                break
            if _u16(tiff, e, little) == 0x0112:
                typ = _u16(tiff, e + 2, little)
                cnt = _u32(tiff, e + 4, little)
                if cnt >= 1 and typ == 3:
                    val = _u16(tiff, e + 8, little)
                    orientation = val if 1 <= val <= 8 else None
                elif cnt >= 1 and typ == 4:
                    val = _u32(tiff, e + 8, little)
                    orientation = val if 1 <= val <= 8 else None
                break
        entries.extend(_parse_ifd(tiff, 0, ifd0, little, _IFD0_LABELS, _SKIP_IFD0, "IFD0"))
        exif_ptr = _first_ifd_pointer(tiff, 0, little, ifd0, 0x8769)
        if exif_ptr:
            entries.extend(_parse_ifd(tiff, 0, exif_ptr, little, _EXIF_LABELS, _SKIP_EXIF, "ExifIFD"))
        gps_ptr = _first_ifd_pointer(tiff, 0, little, ifd0, 0x8825)
        if gps_ptr:
            gps_raw = _parse_ifd(tiff, 0, gps_ptr, little, _GPS_LABELS, set(), "GPS")
            entries.extend(_combine_gps(gps_raw))
    except (struct.error, IndexError, ValueError):
        return orientation, entries
    return orientation, entries


def _combine_gps(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Replace latitude/longitude component entries with one readable location."""
    by_tag = {e["tag"]: e for e in entries}
    out: list[dict[str, Any]] = []
    lat = by_tag.get(0x0002)
    lon = by_tag.get(0x0004)
    if lat and lon:
        lat_ref = by_tag.get(0x0001, {}).get("value", "")
        lon_ref = by_tag.get(0x0003, {}).get("value", "")
        out.append({
            "scope": "GPS",
            "tag": 0x0002,
            "name": "GPS coordinates",
            "value": clean_text(f"{lat['value']} {lat_ref}, {lon['value']} {lon_ref}", 120),
        })
    for e in entries:
        if e["tag"] in (0x0001, 0x0002, 0x0003, 0x0004):
            continue
        if e["tag"] == 0x0000:
            continue
        out.append(e)
    return out


def findings_from_exif(blob: bytes, *, orientation_kept: bool) -> tuple[list[Any], int | None]:
    """Build inspector Findings for an EXIF block. Returns (findings, orientation)."""
    from .models import Finding, REMOVED, KEPT, HIGH, MEDIUM, PROTECTED

    orientation, entries = exif_entries(blob)
    out: list[Finding] = []
    for e in entries:
        text = f"{e['value']}"
        labels = scan_ai(text)
        is_gps = e["scope"] == "GPS"
        severity = HIGH if is_gps or labels else MEDIUM
        name = e["name"]
        if labels:
            name = f"AI signal · {name}" if len(name) < 30 else "AI signal in EXIF"
        out.append(Finding(
            group="GPS location" if is_gps else "EXIF",
            name=name,
            detail=clean_text(text, 160),
            action=REMOVED,
            severity=HIGH if (is_gps or labels) else severity,
            ai_signal=bool(labels),
            ai_labels=labels,
        ))
    if orientation and orientation != 1:
        if orientation_kept:
            out.append(Finding(
                group="Orientation",
                name="EXIF orientation",
                detail=f"value {orientation} — minimal 26-byte tag kept so the image stays upright",
                action=KEPT,
                severity=PROTECTED,
            ))
        else:
            out.append(Finding(
                group="Orientation",
                name="EXIF orientation",
                detail=f"value {orientation} — removed on request; viewers may show the image rotated",
                action=REMOVED,
                severity=MEDIUM,
            ))
    return out, orientation


def minimal_orientation_tiff(orientation: int) -> bytes:
    """26-byte little-endian TIFF containing only Orientation (0x0112)."""
    if not 1 <= orientation <= 8:
        raise ValueError("orientation must be 1..8")
    return (
        b"II*\x00" + struct.pack("<I", 8)
        + struct.pack("<H", 1)
        + struct.pack("<HHI", 0x0112, 3, 1)
        + struct.pack("<HH", orientation, 0)
        + struct.pack("<I", 0)
    )


def minimal_orientation_jpeg(orientation: int) -> bytes:
    return EXIF_PREFIX + minimal_orientation_tiff(orientation)


def rgb_to_hex(data: bytes) -> str:
    return data.hex()


def decode_tag_uri(value: str) -> str:
    try:
        return unquote(value)
    except Exception:
        return value

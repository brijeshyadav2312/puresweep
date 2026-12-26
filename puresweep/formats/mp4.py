"""MP4 / M4A / MOV inspector and lossless metadata cleaner.

ISO BMFF box-level rewriting:

* Keeps ``ftyp``, ``moov`` (minus metadata), ``mdat``, ``moof``, ``mfra``,
  ``sidx``, ``styp``, ``ssix``, ``prft`` and ``pdin``.
* Drops every metadata box: ``udta``, ``meta``, ``XMP_``, ``meco``, iTunes
  ``ilst`` (inside ``meta``), C2PA/XMP ``uuid`` boxes, top-level padding
  (``free``/``skip``/``wide``) and unknown top-level boxes.
* Copies ``mdat`` and fragmented ``moof`` payloads byte for byte.
* Recomputes chunk offsets (``stco``/``co64``) and fragment offsets
  (``tfhd`` base-data-offset, ``sidx`` first-offset, ``tfra`` moof offsets)
  from the old→new top-level layout, so playback and seeking stay intact.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Callable

from ..errors import InvalidMedia, UnsupportedVariant
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes, scan_ai
from ..models import Finding, Inspection, HIGH, KEPT, LOW, MEDIUM, PROTECTED, REMOVED, finding

MP4_MIME = "audio/mp4"

_TOP_KEEP = {b"ftyp", b"moov", b"mdat", b"moof", b"mfra", b"sidx", b"styp", b"ssix", b"prft", b"pdin"}
_META_DROP = {b"udta", b"meta", b"XMP_", b"meco", b"uuid"}
_CONTAINERS = {b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"mvex"}
_PATCH_CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"mvex"}
_TOP_PADDING = {b"free", b"skip", b"wide"}
_TOP_META = {b"meta", b"udta", b"meco", b"XMP_"}

_UUID_XMP = bytes.fromhex("BE7ACFCB97A942E89C71999491E3AFAC")
_UUID_C2PA = bytes.fromhex("D8FEC3D61B0E483C92975828877EC481")
_UUID_PIFF = bytes.fromhex("A2394F525A9B4F14A2446C427C648DF4")  # common encryption protection info

_ILST_NAMES: dict[str, str] = {
    "\xa9nam": "Title", "\xa9ART": "Artist", "aART": "Album artist", "\xa9alb": "Album",
    "\xa9day": "Date", "\xa9too": "Encoder / software", "\xa9cmt": "Comment", "\xa9gen": "Genre",
    "gnre": "Genre (ID3 index)", "\xa9wrt": "Composer", "cprt": "Copyright", "\xa9cpy": "Copyright",
    "desc": "Description", "\xa9des": "Description", "\xa9grp": "Grouping", "trkn": "Track number",
    "disk": "Disc number", "covr": "Cover art", "cpil": "Compilation", "pgap": "Gapless playback",
    "tmpo": "Tempo (BPM)", "\xa9lyr": "Lyrics", "\xa9enc": "Encoded by", "\xa9dir": "Director",
    "\xa9prd": "Producer", "\xa9url": "URL", "\xa9xyz": "Location (ISO 6709)", "\xa9mak": "Device make",
    "\xa9mod": "Device model", "\xa9swr": "Software", "purd": "Purchase date", "purl": "Podcast URL",
    "egid": "Episode GUID", "catg": "Category", "keyw": "Keywords", "tvsh": "Show name",
    "tven": "Episode ID", "tves": "Episode number", "tvsn": "Season number", "stik": "Media kind",
    "rtng": "Content rating", "pcst": "Podcast flag", "plID": "Playlist ID", "cnID": "Catalog ID",
    "geID": "Genre ID", "atID": "Artist ID", "sfID": "Store ID", "cmID": "Composer ID",
    "akID": "Account ID", "apID": "Apple ID", "xid ": "Vendor ID", "ownr": "Owner",
    "soal": "Album sort", "soaa": "Album artist sort", "soar": "Artist sort", "sonm": "Title sort",
    "soco": "Composer sort", "sosn": "Show sort", "hdvd": "HD video", "shwm": "Work/movement",
    "\xa9wrk": "Work", "\xa9mvn": "Movement", "\xa9mvi": "Movement index", "\xa9mvc": "Movement count",
    "\xa9st3": "Subtitle", "loci": "Location (loci)", "albm": "Album title", "auth": "Author",
    "yrrc": "Recording year", "titl": "Title", "dscp": "Description", "perf": "Performer",
    "\xa9aut": "Author", "\xa9alb": "Album", "\xa9arg": "Arranger", "\xa9com": "Composer",
    "name": "Name", "chpl": "Chapters",
}

# QuickTime user-data text atoms (direct children of udta).
_QT_UDTA_NAMES = {
    "\xa9nam": "Title", "\xa9ART": "Artist", "\xa9alb": "Album", "\xa9day": "Date",
    "\xa9cmt": "Comment", "\xa9gen": "Genre", "\xa9wrt": "Composer", "\xa9cpy": "Copyright",
    "\xa9too": "Encoder / software", "\xa9des": "Description", "\xa9dir": "Director",
    "\xa9prd": "Producer", "\xa9mak": "Device make", "\xa9mod": "Device model",
    "\xa9swr": "Software", "\xa9xyz": "Location (ISO 6709)", "\xa9grp": "Grouping",
    "\xa9lyr": "Lyrics", "\xa9enc": "Encoded by", "\xa9arg": "Arranger", "\xa9com": "Composer",
    "\xa9aut": "Author", "\xa9lab": "Record label", "\xa9isr": "ISRC", "\xa9fmt": "Format",
    "\xa9inf": "Information", "\xa9nak": "Title keywords", "\xa9url": "URL",
    "\xa9st3": "Subtitle", "\xa9wrk": "Work", "\xa9mvn": "Movement", "\xa9mvi": "Movement index",
    "\xa9mvc": "Movement count", "\xa9arg": "Arranger",
}


@dataclass
class Box:
    type: bytes
    start: int
    size: int
    header_size: int
    usertype: bytes = b""

    @property
    def end(self) -> int:
        return self.start + self.size

    @property
    def payload_start(self) -> int:
        return self.start + self.header_size

    @property
    def name(self) -> str:
        return self.type.decode("latin-1", "replace")


def _be16(b: bytes, off: int = 0) -> int:
    return struct.unpack_from(">H", b, off)[0]


def _be32(b: bytes, off: int = 0) -> int:
    return struct.unpack_from(">I", b, off)[0]


def _be64(b: bytes, off: int = 0) -> int:
    return struct.unpack_from(">Q", b, off)[0]


def parse_boxes(data: bytes, start: int, end: int, *, allow_trailing: bool = False) -> tuple[list[Box], int]:
    """Parse a list of boxes.

    With ``allow_trailing=True`` (top level only), an invalid header after one
    or more valid boxes ends parsing instead of raising; the caller treats the
    remaining bytes as a trailer to strip.
    """
    pos = start
    boxes: list[Box] = []
    while pos + 8 <= end:
        size = _be32(data, pos)
        typ = data[pos + 4:pos + 8]
        hdr = 8
        if size == 1:
            if pos + 16 > end:
                if allow_trailing:
                    break
                raise InvalidMedia("Malformed MP4: truncated 64-bit box size.")
            size = _be64(data, pos + 8)
            hdr = 16
        elif size == 0:
            size = end - pos
        if size < hdr or pos + size > end:
            if allow_trailing:
                break
            raise InvalidMedia(f"Malformed MP4: box '{typ.decode('latin-1', 'replace')}' has invalid size.")
        usertype = b""
        if typ == b"uuid":
            if size < hdr + 16:
                if allow_trailing and boxes:
                    break
                raise InvalidMedia("Malformed MP4: uuid box too short for its user type.")
            usertype = data[pos + hdr:pos + hdr + 16]
            hdr += 16
        boxes.append(Box(typ, pos, size, hdr, usertype))
        pos += size
        if len(boxes) > 500000:
            raise InvalidMedia("Malformed MP4: too many boxes.")
    if pos != end and not allow_trailing:
        raise InvalidMedia("Malformed MP4: stray bytes at the end of a container box.")
    return boxes, pos


def _make_box(typ: bytes, payload: bytes) -> bytes:
    total = len(payload) + 8
    if total <= 0xFFFFFFFF:
        return struct.pack(">I", total) + typ + payload
    return struct.pack(">I", 0x00000001) + typ + struct.pack(">Q", len(payload) + 16) + payload


def _looks_like_type(raw: bytes) -> bool:
    return len(raw) == 4 and all(0x20 <= c <= 0x7E or c == 0xA9 for c in raw)


def _meta_children_start(data: bytes, box: Box) -> int:
    """ISO ``meta`` is a FullBox; QuickTime's is a plain container."""
    p = box.payload_start
    if p + 8 > box.end:
        return box.end
    first4 = data[p:p + 4]
    next4 = data[p + 4:p + 8]
    if first4 == b"\x00\x00\x00\x00" and _looks_like_type(next4):
        return p + 4
    if _looks_like_type(first4):
        return p
    return p + 4


def _decode_text(raw: bytes, encoding: str = "utf-8") -> str:
    raw = raw.split(b"\x00", 1)[0] if encoding not in ("utf-16",) else raw
    try:
        if raw.startswith(b"\xfe\xff"):
            return raw[2:].decode("utf-16-be", "replace").split("\x00", 1)[0]
        if raw.startswith(b"\xff\xfe"):
            return raw[2:].decode("utf-16-le", "replace").split("\x00", 1)[0]
        if encoding == "mac_roman":
            return raw.decode("mac_roman", "replace")
        return raw.decode(encoding, "replace").split("\x00", 1)[0]
    except Exception:
        return raw.decode("latin-1", "replace").split("\x00", 1)[0]


def _decode_qt_text(payload: bytes) -> str:
    """Decode a QuickTime classic udta text record ([size:u16][lang:u16][text])."""
    if len(payload) >= 4:
        rec_size = _be16(payload, 0)
        lang = _be16(payload, 2)
        if 4 <= rec_size <= len(payload):
            raw = payload[4:rec_size]
            if raw.startswith(b"\xfe\xff"):
                raw = raw[2:]
            enc = "utf-8" if lang >= 0x800 else "mac_roman"
            return clean_text(_decode_text(raw, enc), 300)
    # Fallback: some writers omit the record header or use plain UTF-8.
    for skip in (0, 4):
        if len(payload) > skip:
            text = _decode_text(payload[skip:], "utf-8")
            if text and sum(ch.isprintable() for ch in text) >= 0.8 * len(text):
                return clean_text(text, 300)
    return ""


def _text_finding(group: str, name: str, value: str, *, severity: str = MEDIUM) -> Finding:
    labels = scan_ai(f"{name} {value}")
    is_ai = bool(labels)
    if is_ai and not labels:
        labels = ["AI / provenance marker"]
    return Finding(
        group="AI metadata" if is_ai else group,
        name=f"AI signal · {name}" if is_ai else name,
        detail=clean_text(value, 220),
        action=REMOVED,
        severity=HIGH if is_ai else severity,
        ai_signal=is_ai,
        ai_labels=labels,
    )


# ---------------------------------------------------------------------------
# Inspection helpers
# ---------------------------------------------------------------------------

def _uuid_findings(data: bytes, box: Box) -> list[Finding]:
    payload = data[box.payload_start:box.end]
    ut = box.usertype
    if ut == _UUID_C2PA:
        text = payload[:262144].decode("latin-1", "ignore")
        labels = scan_ai(text)
        return [finding(
            "C2PA", "C2PA / JUMBF provenance manifest (uuid)",
            f"{human_bytes(len(payload))} manifest box · UUID {ut.hex()}",
            severity=HIGH, ai=True,
            ai_labels=labels + ([] if "C2PA provenance manifest" in labels else ["C2PA provenance manifest"]),
        )]
    if ut == _UUID_XMP:
        text = payload.decode("utf-8", "replace") if payload[:1] != b"\x00" else _decode_qt_text(payload)
        return [text_finding("XMP", "XMP packet (uuid)", text or human_bytes(len(payload)), detail_limit=200)]
    if ut == _UUID_PIFF:
        return [finding("MP4 uuid", f"Protection info uuid {ut.hex()}", human_bytes(len(payload)), severity=MEDIUM)]
    text = "".join(chr(c) if 32 <= c < 127 or c in (9, 10, 13) else " " for c in payload[:300]).strip()
    return [text_finding("MP4 uuid", f"Vendor uuid box {ut.hex()}", clean_text(text, 140) or human_bytes(len(payload)))]


def _decode_ilst_value(type_ind: int, value: bytes, key: str) -> tuple[str, str]:
    """Return (kind, text) for one ilst data payload."""
    k = key.lower()
    if k == "covr":
        fmt = {13: "JPEG", 14: "PNG", 27: "BMP"}.get(type_ind, f"type {type_ind}")
        return "image", f"{fmt} · {human_bytes(len(value))}"
    if type_ind in (1, 2, 4, 5):
        if type_ind in (2, 5):
            if value.startswith(b"\xfe\xff"):
                s = value[2:].decode("utf-16-be", "replace")
            elif value.startswith(b"\xff\xfe"):
                s = value[2:].decode("utf-16-le", "replace")
            else:
                s = value.decode("utf-16-be", "replace")
        else:
            s = value.decode("utf-8", "replace")
        return "text", clean_text(s.replace("\x00", ""), 300)
    if type_ind in (21, 22, 65, 66, 67, 74, 75, 76, 77, 78):
        signed = type_ind in (21, 65, 66, 67, 74)
        n = len(value)
        if n not in (1, 2, 4, 8):
            n = 4 if n >= 4 else (2 if n >= 2 else 1)
        try:
            val = int.from_bytes(value[:n], "big", signed=signed)
            return "int", str(val)
        except Exception:
            return "bytes", value.hex()
    if type_ind == 23 and len(value) >= 4:
        return "number", f"{struct.unpack('>f', value[:4])[0]:.6g}"
    if type_ind == 24 and len(value) >= 8:
        return "number", f"{struct.unpack('>d', value[:8])[0]:.6g}"
    if k in ("trkn", "disk") and len(value) >= 6:
        number = _be16(value, 2)
        total = _be16(value, 4)
        return "text", f"{number} of {total}" if total else str(number)
    if type_ind == 0 and value:
        try:
            s = value.decode("utf-8")
            if s and all(ch.isprintable() or ch in "\r\n\t" for ch in s):
                return "text", clean_text(s.replace("\x00", ""), 300)
        except UnicodeDecodeError:
            pass
    text = "".join(chr(c) if 32 <= c < 127 else " " for c in value[:200]).strip()
    if text and len(text) >= 4:
        return "bytes", f"{human_bytes(len(value))} · {clean_text(text, 120)}"
    return "bytes", f"{human_bytes(len(value))} · {value[:24].hex()}"


def _ilst_item_findings(data: bytes, item: Box, keys: list[str] | None) -> list[Finding]:
    out: list[Finding] = []
    try:
        children, _ = parse_boxes(data, item.payload_start, item.end)
    except InvalidMedia:
        children = []
    label: str
    raw_key: str | None = None
    if item.type == b"----":
        mean = ""
        name = ""
        for ch in children:
            if ch.type == b"mean":
                mean = data[ch.payload_start + 4:ch.end].decode("utf-8", "replace")
            elif ch.type == b"name":
                name = data[ch.payload_start + 4:ch.end].decode("utf-8", "replace")
        label = f"Freeform {mean + ':' if mean else ''}{name or 'unnamed'}"
        group = "iTunes metadata"
        data_boxes = [c for c in children if c.type == b"data"]
    elif keys is not None and all(c == 0 for c in item.type[:3]):
        idx = int.from_bytes(item.type, "big")
        label = keys[idx - 1] if 1 <= idx <= len(keys) else f"mdta #{idx}"
        raw_key = label
        group = "QuickTime metadata"
        data_boxes = [c for c in children if c.type == b"data"]
    else:
        key_s = item.type.decode("latin-1", "replace")
        raw_key = key_s
        label = _ILST_NAMES.get(key_s, f"Atom {key_s!r}")
        group = "iTunes metadata"
        data_boxes = [c for c in children if c.type == b"data"]
    if not data_boxes:
        raw = data[item.payload_start:item.end]
        text = "".join(chr(c) if 32 <= c < 127 else " " for c in raw[:120]).strip()
        out.append(_text_finding(group, label, text or human_bytes(len(raw))))
        return out
    for db in data_boxes:
        p = data[db.payload_start:db.end]
        if len(p) < 8:
            continue
        type_ind = _be32(p, 0)
        value = p[8:]
        kind, text = _decode_ilst_value(type_ind, value, raw_key if raw_key is not None else label)
        if not text:
            continue
        if kind == "image":
            out.append(Finding(group="Artwork", name=f"{label} ({text.split(' · ')[0]})", detail=text,
                               action=REMOVED, severity=HIGH))
        else:
            out.append(_text_finding(group, label, text))
    return out


def _meta_findings(data: bytes, box: Box) -> list[Finding]:
    out: list[Finding] = []
    try:
        children, _ = parse_boxes(data, _meta_children_start(data, box), box.end)
    except InvalidMedia as exc:
        raw = data[box.payload_start:box.end]
        text = "".join(chr(c) if 32 <= c < 127 else " " for c in raw[:160]).strip()
        return [finding("MP4 metadata", "meta box", clean_text(text, 140) or f"unreadable meta box ({exc})")]
    keys: list[str] | None = None
    ilst_boxes: list[Box] = []
    for ch in children:
        if ch.type == b"keys":
            p = data[ch.payload_start:ch.end]
            keys = []
            if len(p) >= 8:
                count = _be32(p, 4)
                pos = 8
                for _ in range(min(count, 4096)):
                    if pos + 8 > len(p):
                        break
                    size = _be32(p, pos)
                    if size < 8 or pos + size > len(p):
                        break
                    keys.append(p[pos + 8:pos + size].decode("utf-8", "replace"))
                    pos += size
        elif ch.type == b"ilst":
            ilst_boxes.append(ch)
    for ilst in ilst_boxes:
        try:
            items, _ = parse_boxes(data, ilst.payload_start, ilst.end)
        except InvalidMedia:
            out.append(finding("MP4 metadata", "iTunes item list (ilst)", "unreadable item list"))
            continue
        for item in items:
            out.extend(_ilst_item_findings(data, item, keys))
    # Other metadata-bearing children inside meta (rare): free is padding.
    for ch in children:
        if ch.type not in (b"hdlr", b"keys", b"ilst", b"free", b"skip"):
            raw = data[ch.payload_start:ch.end]
            text = "".join(c2 if 32 <= (c2 := chr(c)) < 127 else " " for c in raw[:160]).strip()
            if text:
                out.append(_text_finding("MP4 metadata", f"meta/{ch.name}", text))
    if keys and not ilst_boxes:
        out.append(finding("MP4 metadata", "Metadata keys", f"{len(keys)} key(s) defined"))
    return out


def _udta_findings(data: bytes, box: Box) -> list[Finding]:
    out: list[Finding] = []
    try:
        children, _ = parse_boxes(data, box.payload_start, box.end)
    except InvalidMedia as exc:
        raw = data[box.payload_start:box.end]
        text = "".join(chr(c) if 32 <= c < 127 else " " for c in raw[:200]).strip()
        return [finding("MP4 metadata", "User data (udta)", clean_text(text, 160) or f"unreadable udta ({exc})", severity=MEDIUM)]
    for ch in children:
        if ch.type == b"meta":
            out.extend(_meta_findings(data, ch))
            continue
        typ_s = ch.type.decode("latin-1", "replace")
        payload = data[ch.payload_start:ch.end]
        if ch.type == b"loci":
            text = "".join(chr(c) if 32 <= c < 127 else "." for c in payload[:120])
            out.append(_text_finding("Location", "3GPP location (loci)", text or human_bytes(len(payload)), severity=HIGH))
        elif ch.type == b"chpl":
            out.append(_text_finding("MP4 metadata", "Chapters (chpl)", human_bytes(len(payload))))
        elif ch.type in (b"name", b"auth", b"cprt", b"titl", b"dscp", b"perf", b"albm", b"yrrc", b"gnre"):
            raw = payload[4:] if len(payload) >= 4 else payload
            text = clean_text(_decode_text(raw, "utf-8"), 300)
            out.append(_text_finding("QuickTime metadata", _QT_UDTA_NAMES.get(typ_s, typ_s), text or human_bytes(len(payload))))
        elif ch.type[:1] == b"\xa9" or typ_s in _QT_UDTA_NAMES:
            # Apple international text: one or more [size:u16][lang:u16][text] records.
            texts: list[str] = []
            p = 0
            while p + 4 <= len(payload):
                rec_size = _be16(payload, p)
                if rec_size < 4 or p + rec_size > len(payload):
                    break
                lang = _be16(payload, p + 2)
                raw = payload[p + 4:p + rec_size]
                if raw.startswith(b"\xfe\xff"):
                    raw = raw[2:]
                enc = "utf-8" if lang >= 0x800 else "mac_roman"
                t = _decode_text(raw, enc).strip()
                if t:
                    texts.append(t)
                p += rec_size
            if not texts:
                t = _decode_qt_text(payload)
                if t:
                    texts.append(t)
            name = _QT_UDTA_NAMES.get(typ_s, f"udta {typ_s!r}")
            value = " / ".join(texts) or human_bytes(len(payload))
            sev = HIGH if "xyz" in typ_s or "location" in name.lower() else MEDIUM
            out.append(_text_finding("QuickTime metadata", name, value, severity=sev))
        else:
            text = "".join(chr(c) if 32 <= c < 127 else " " for c in payload[:160]).strip()
            out.append(_text_finding("QuickTime metadata", f"udta/{typ_s!r}", clean_text(text, 140) or human_bytes(len(payload))))
    return out


def _moov_findings(data: bytes, moov: Box, findings: list[Finding], notes: list[str]) -> None:
    try:
        children, _ = parse_boxes(data, moov.payload_start, moov.end)
    except InvalidMedia as exc:
        raise InvalidMedia(f"Malformed MP4 moov box: {exc}") from exc

    def walk(boxes: list[Box], path: str) -> None:
        for b in boxes:
            if b.type == b"udta":
                findings.extend(_udta_findings(data, b))
            elif b.type == b"meta":
                findings.extend(_meta_findings(data, b))
            elif b.type == b"uuid":
                findings.extend(_uuid_findings(data, b))
            elif b.type in (b"XMP_", b"meco"):
                payload = data[b.payload_start:b.end]
                text = payload.decode("utf-8", "replace")
                if b.type == b"XMP_":
                    findings.extend(xmp_findings(text, "XMP"))
                else:
                    text_f = _text_finding("MP4 metadata", "Additional metadata container (meco)", text[:200] or human_bytes(len(payload)))
                    findings.append(text_f)
            elif b.type in _CONTAINERS:
                try:
                    ch, _ = parse_boxes(data, b.payload_start, b.end)
                except InvalidMedia:
                    continue
                walk(ch, f"{path}/{b.name}")

    walk(children, "moov")
    # Track summary for notes.
    handlers: list[str] = []
    for b in children:
        if b.type == b"trak":
            try:
                trak_ch, _ = parse_boxes(data, b.payload_start, b.end)
            except InvalidMedia:
                continue
            for c in trak_ch:
                if c.type == b"mdia":
                    try:
                        mdia_ch, _ = parse_boxes(data, c.payload_start, c.end)
                    except InvalidMedia:
                        continue
                    for m in mdia_ch:
                        if m.type == b"hdlr":
                            p = data[m.payload_start:m.end]
                            if len(p) >= 12:
                                h = p[8:12].decode("latin-1", "replace").strip()
                                if h:
                                    handlers.append(h)
    if handlers:
        notes.append("Tracks: " + ", ".join(f"{h} ({handlers.count(h)})" for h in dict.fromkeys(handlers)) + ".")


def inspect_mp4(data: bytes, *, keep_color_profile: bool = True,
                keep_orientation: bool = True) -> Inspection:
    boxes, consumed = parse_boxes(data, 0, len(data), allow_trailing=True)
    if not boxes:
        raise InvalidMedia("Not an MP4 file (no boxes).")
    findings: list[Finding] = []
    notes: list[str] = []
    trailing = data[consumed:]
    if trailing:
        text = "".join(chr(c) if 32 <= c < 127 else " " for c in trailing[:160]).strip()
        findings.append(finding("Trailer", "Data after last MP4 box", f"{human_bytes(len(trailing))}: {clean_text(text, 120)}",
                                severity=HIGH))
    ftyp = next((b for b in boxes if b.type == b"ftyp"), None)
    moov = next((b for b in boxes if b.type == b"moov"), None)
    has_media = any(b.type in (b"mdat", b"moof") for b in boxes)
    if moov is None:
        raise InvalidMedia("MP4 has no moov box (not playable).")
    if not has_media:
        raise InvalidMedia("MP4 has no mdat/moof media data.")
    brand = ""
    if ftyp is not None:
        p = data[ftyp.payload_start:ftyp.end]
        brand = p[:4].decode("latin-1", "replace").strip()
        compat = [p[i:i + 4].decode("latin-1", "replace").strip() for i in range(8, min(len(p), 8 + 32), 4)]
        notes.append(f"Major brand '{brand}'" + (f", compatible: {', '.join(c for c in compat if c)}." if compat else "."))
    for b in boxes:
        if b.type == b"moov":
            _moov_findings(data, b, findings, notes)
        elif b.type in (b"udta",):
            findings.extend(_udta_findings(data, b))
        elif b.type == b"meta":
            findings.extend(_meta_findings(data, b))
        elif b.type == b"uuid":
            findings.extend(_uuid_findings(data, b))
        elif b.type in _TOP_PADDING:
            findings.append(finding("MP4 padding", f"Top-level '{b.name}' box", human_bytes(b.size), severity=LOW))
        elif b.type == b"XMP_":
            text = data[b.payload_start:b.end].decode("utf-8", "replace")
            findings.extend(xmp_findings(text, "XMP"))
        elif b.type == b"meco":
            raw = data[b.payload_start:b.end]
            text = "".join(chr(c) if 32 <= c < 127 else " " for c in raw[:200]).strip()
            findings.append(_text_finding("MP4 metadata", "Additional metadata container (meco)", text or human_bytes(len(raw))))
        elif b.type in _TOP_KEEP:
            continue
        else:
            raw = data[b.payload_start:min(b.end, b.payload_start + 160)]
            text = "".join(chr(c) if 32 <= c < 127 else " " for c in raw).strip()
            findings.append(_text_finding("MP4 box", f"Unknown top-level box '{b.name}'",
                                          text or human_bytes(b.size), severity=MEDIUM))
    notes.append("mdat/moof media payloads are copied byte for byte; moov technical tables (stsd/stts/stsc/stsz) are untouched.")
    notes.append("Chunk offsets (stco/co64), fragment base offsets and sidx/tfra offsets are recalculated after every removal.")
    handlers = next((n for n in notes if n.startswith("Tracks: ")), "")
    audio_only = bool(handlers) and "soun" in handlers and not any(h in handlers for h in ("vide", "sbtl", "clcp"))
    audio_brand = brand.upper().startswith(("M4A", "M4B", "M4P", "F4A"))
    if audio_only or audio_brand:
        kind, fmt, key, mime = "audio", "M4A", "m4a", "audio/mp4"
    else:
        kind, fmt, key, mime = "video", "MP4", "mp4", "video/mp4"
    return Inspection.from_findings(
        fmt=fmt, format_key=key, kind=kind, mime=mime,
        findings=findings, notes=notes,
    )


# ---------------------------------------------------------------------------
# Cleaning
# ---------------------------------------------------------------------------

def _clean_container(data: bytes, start: int, end: int, *, top: bool = False) -> tuple[bytes, int]:
    """Strip metadata boxes from a container payload. Returns (new_payload, dropped_boxes)."""
    try:
        boxes, _ = parse_boxes(data, start, end)
    except InvalidMedia as exc:
        raise InvalidMedia(f"Malformed MP4: {exc}") from exc
    out = bytearray()
    dropped = 0
    for box in boxes:
        if box.type in _META_DROP:
            dropped += 1
            continue
        if box.type in _CONTAINERS:
            payload, sub = _clean_container(data, box.payload_start, box.end)
            dropped += sub
            out.extend(_make_box(box.type, payload))
        else:
            out.extend(data[box.start:box.end])
    return bytes(out), dropped


def _walk_moov_boxes(buf: bytes) -> list[Box]:
    found: list[Box] = []

    def walk(start: int, end: int) -> None:
        boxes, _ = parse_boxes(buf, start, end)
        for b in boxes:
            if b.type in _PATCH_CONTAINERS:
                walk(b.payload_start, b.end)
            elif b.type in (b"stco", b"co64"):
                found.append(b)

    walk(0, len(buf))
    return found


def _patch_stco(buf: bytearray, map_offset: Callable[[int], int | None]) -> None:
    for box in _walk_moov_boxes(bytes(buf)):
        p = box.payload_start
        if p + 8 > box.end:
            raise InvalidMedia("Malformed MP4: truncated chunk offset table.")
        count = _be32(buf, p + 4)
        width = 4 if box.type == b"stco" else 8
        if p + 8 + count * width > box.end:
            raise InvalidMedia("Malformed MP4: chunk offset table exceeds its box.")
        for i in range(count):
            pos = p + 8 + i * width
            old = _be32(buf, pos) if width == 4 else _be64(buf, pos)
            new = map_offset(old)
            if new is None:
                raise InvalidMedia("MP4 chunk offset points into removed data; refusing to write a broken file.")
            if width == 4 and new > 0xFFFFFFFF:
                raise UnsupportedVariant("Chunk offset no longer fits stco after rewrite.")
            if width == 4:
                struct.pack_into(">I", buf, pos, new)
            else:
                struct.pack_into(">Q", buf, pos, new)


def _patch_moof(buf: bytearray, map_offset: Callable[[int], int | None]) -> None:
    """Patch tfhd base-data-offset (absolute) when present."""
    try:
        top, _ = parse_boxes(buf, 0, len(buf))
    except InvalidMedia:
        return
    for moof in top:
        if moof.type != b"moof":
            continue
        try:
            mchildren, _ = parse_boxes(buf, moof.payload_start, moof.end)
        except InvalidMedia:
            continue
        for traf in mchildren:
            if traf.type != b"traf":
                continue
            try:
                tchildren, _ = parse_boxes(buf, traf.payload_start, traf.end)
            except InvalidMedia:
                continue
            for tbox in tchildren:
                if tbox.type != b"tfhd":
                    continue
                p = tbox.payload_start
                if p + 8 > tbox.end:
                    continue
                flags = (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]
                if flags & 0x000001:
                    if p + 16 > tbox.end:
                        continue
                    old = _be64(buf, p + 4)
                    if old == 0:
                        continue
                    new = map_offset(old)
                    if new is None:
                        raise InvalidMedia("MP4 tfhd base-data-offset points into removed data.")
                    struct.pack_into(">Q", buf, p + 4, new)


def _patch_sidx(buf: bytearray, old_start: int, old_end: int, map_offset: Callable[[int], int | None],
                new_start: int) -> None:
    """Patch first_offset (relative distance from end of this sidx to its first moof)."""
    try:
        boxes, _ = parse_boxes(buf, 0, len(buf))
    except InvalidMedia:
        return
    if not boxes or boxes[0].type != b"sidx":
        return
    b = boxes[0]
    p = b.payload_start
    version = buf[p]
    if version == 0:
        # v0: EPT (u32) then first_offset (u32), then reserved(2)+count(2).
        if p + 22 > b.end:
            return
        first_offset = _be32(buf, p + 16)
        field = p + 16
        field_size = 4
    elif version == 1:
        # v1: EPT (u64) then first_offset (u64), then reserved(2)+count(2).
        if p + 30 > b.end:
            return
        first_offset = _be64(buf, p + 20)
        field = p + 20
        field_size = 8
    else:
        return
    if first_offset == 0:
        return
    target_old = old_end + first_offset
    target_new = map_offset(target_old)
    if target_new is None:
        raise InvalidMedia("MP4 sidx first_offset points into removed data; cannot rebase it.")
    new_end = new_start + len(buf)
    new_first = target_new - new_end
    if new_first < 0 or new_first > (0xFFFFFFFF if field_size == 4 else 0xFFFFFFFFFFFFFFFF):
        raise InvalidMedia("MP4 sidx first_offset became invalid after rewrite.")
    if field_size == 4:
        struct.pack_into(">I", buf, field, new_first)
    else:
        struct.pack_into(">Q", buf, field, new_first)


def _patch_mfra(buf: bytearray, map_offset: Callable[[int], int | None]) -> None:
    """Patch tfra moof_offset values (absolute file offsets)."""
    try:
        top, _ = parse_boxes(buf, 0, len(buf))
    except InvalidMedia:
        return
    if not top or top[0].type != b"mfra":
        return
    try:
        children, _ = parse_boxes(buf, top[0].payload_start, top[0].end)
    except InvalidMedia:
        return
    for tfra in children:
        if tfra.type != b"tfra":
            continue
        p = tfra.payload_start
        if p + 16 > tfra.end:
            continue
        version = buf[p]
        lengths = _be32(buf, p + 8)
        count = _be32(buf, p + 12)
        pos = p + 16
        off_size = 4 if version == 0 else 8
        len_traf = ((lengths >> 4) & 3) + 1
        len_trun = ((lengths >> 2) & 3) + 1
        len_sample = (lengths & 3) + 1
        time_size = off_size
        entry_size = time_size + off_size + len_traf + len_trun + len_sample
        if pos + count * entry_size > tfra.end:
            continue
        for i in range(count):
            e = pos + i * entry_size
            opos = e + time_size
            old = _be32(buf, opos) if off_size == 4 else _be64(buf, opos)
            new = map_offset(old)
            if new is None:
                raise InvalidMedia("MP4 tfra moof_offset points into removed data.")
            if off_size == 4:
                struct.pack_into(">I", buf, opos, new)
            else:
                struct.pack_into(">Q", buf, opos, new)


def clean_mp4(data: bytes, *, keep_color_profile: bool = True,
              keep_orientation: bool = True) -> bytes:
    boxes, consumed = parse_boxes(data, 0, len(data), allow_trailing=True)
    if not boxes:
        raise InvalidMedia("Not an MP4 file.")
    if not any(b.type == b"moov" for b in boxes):
        raise InvalidMedia("MP4 has no moov box.")
    if not any(b.type in (b"mdat", b"moof") for b in boxes):
        raise InvalidMedia("MP4 has no mdat/moof media data.")

    # Pass 1: rewrite moov (metadata removal changes its size).
    staged: list[tuple[Box, bytes]] = []
    for b in boxes:
        if b.type not in _TOP_KEEP:
            continue
        if b.type == b"moov":
            payload, _ = _clean_container(data, b.payload_start, b.end, top=True)
            staged.append((b, _make_box(b"moov", payload)))
        else:
            staged.append((b, data[b.start:b.end]))

    # Pass 2: layout mapping old absolute offsets -> new absolute offsets.
    layout: list[tuple[int, int, int]] = []  # (old_start, old_end, new_start)
    cursor = 0
    for old_box, raw_new in staged:
        layout.append((old_box.start, old_box.end, cursor))
        cursor += len(raw_new)

    def map_offset(old: int) -> int | None:
        for old_start, old_end, new_start in layout:
            if old_start <= old < old_end:
                return new_start + (old - old_start)
        return None

    # Pass 3: emit in order, patching offsets in moov/moof/sidx/mfra.
    out = bytearray()
    for old_box, raw_new in staged:
        new_start = len(out)
        if old_box.type == b"moov":
            buf = bytearray(raw_new)
            _patch_stco(buf, map_offset)
            out.extend(buf)
        elif old_box.type == b"moof":
            buf = bytearray(raw_new)
            _patch_moof(buf, map_offset)
            out.extend(buf)
        elif old_box.type == b"sidx":
            buf = bytearray(raw_new)
            _patch_sidx(buf, old_box.start, old_box.end, map_offset, new_start)
            out.extend(buf)
        elif old_box.type == b"mfra":
            buf = bytearray(raw_new)
            _patch_mfra(buf, map_offset)
            out.extend(buf)
        else:
            out.extend(raw_new)
    if len(out) > 0xFFFFFFFFFFFFFFFF:
        raise UnsupportedVariant("Output exceeds MP4 size limits.")
    return bytes(out)

"""AIFF / AIFF-C inspector and bit-exact cleaner.

Whitelist: ``COMM``, ``SSND`` and ``FVER`` chunks survive; text chunks (NAME,
AUTH, (c) , ANNO), COMT comments, ID3, XMP, iXML, application chunks, markers,
instrument data, padding and unknown chunks are removed. SSND sample bytes are
copied untouched.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..errors import InvalidMedia
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes
from ..id3 import id3v2_findings, read_id3v2
from ..models import Finding, Inspection, HIGH, LOW, MEDIUM, REMOVED, finding

AIFF_FORMAT = "AIFF"
AIFF_KEY = "aiff"
AIFF_MIME = "audio/aiff"

_KEEP = {b"COMM", b"SSND", b"FVER"}
_TEXT_CHUNKS = {
    b"NAME": "Name", b"AUTH": "Author", b"(c) ": "Copyright", b"ANNO": "Annotation",
}


@dataclass
class AiffChunk:
    cid: bytes
    payload: bytes
    start: int
    end: int

    @property
    def name(self) -> str:
        return self.cid.decode("latin-1")


def _text(raw: bytes, limit: int = 200) -> str:
    return clean_text(raw.split(b"\x00", 1)[0].decode("utf-8", "replace"), limit)


def parse_aiff(data: bytes) -> tuple[str, list[AiffChunk], int, list[Finding]]:
    n = len(data)
    if n < 12 or data[:4] != b"FORM" or data[8:12] not in (b"AIFF", b"AIFC"):
        raise InvalidMedia("Not an AIFF file (missing FORM/AIFF header).")
    form_type = data[8:12].decode("latin-1")
    form_size = struct.unpack_from(">I", data, 4)[0]
    limit = 8 + form_size
    if limit > n:
        raise InvalidMedia("Malformed AIFF: FORM size exceeds file length.")
    if limit < 12:
        raise InvalidMedia("Malformed AIFF: invalid FORM size.")
    extra: list[Finding] = []
    pos = 12
    chunks: list[AiffChunk] = []
    while pos + 8 <= limit:
        cid = data[pos:pos + 4]
        size = struct.unpack_from(">I", data, pos + 4)[0]
        payload_start = pos + 8
        payload_end = payload_start + size
        if payload_end > limit:
            raise InvalidMedia(f"Malformed AIFF: chunk '{cid.decode('latin-1')}' exceeds FORM size.")
        chunks.append(AiffChunk(cid, data[payload_start:payload_end], pos, min(payload_end + (size & 1), limit)))
        pos = min(payload_end + (size & 1), limit)
        if len(chunks) > 100000:
            raise InvalidMedia("Malformed AIFF: too many chunks.")
    if pos < limit:
        stray = data[pos:limit]
        extra.append(text_finding("Stray data", "Bytes after last AIFF chunk",
                                  f"{human_bytes(len(stray))}: {clean_text(stray[:120].decode('latin-1', 'replace'), 120)}",
                                  severity=MEDIUM))
    if not any(c.cid == b"COMM" for c in chunks):
        raise InvalidMedia("Malformed AIFF: missing COMM chunk.")
    if not any(c.cid == b"SSND" for c in chunks):
        raise InvalidMedia("Malformed AIFF: missing SSND chunk.")
    trailing = data[limit:]
    if trailing:
        extra.append(text_finding("Trailer", "Data after FORM container",
                                  f"{human_bytes(len(trailing))}: {clean_text(trailing[:120].decode('latin-1', 'replace'), 120)}",
                                  severity=HIGH))
    return form_type, chunks, limit, extra


def _comt_findings(p: bytes) -> list[Finding]:
    out: list[Finding] = []
    if len(p) < 2:
        return [finding("Comments", "COMT comment chunk", human_bytes(len(p)))]
    count = struct.unpack_from(">H", p, 0)[0]
    pos = 2
    for _ in range(min(count, 128)):
        if pos + 8 > len(p):
            break
        _timestamp, marker = struct.unpack_from(">IH", p, pos)
        text_len = struct.unpack_from(">H", p, pos + 6)[0]
        pos += 8
        raw = p[pos:pos + text_len]
        pos += text_len + (text_len & 1)
        text = _text(raw)
        if text:
            out.append(text_finding("Comments", f"COMT comment (marker {marker})", text))
    if not out:
        out.append(finding("Comments", "COMT comment chunk", f"{count} comment(s)", severity=MEDIUM))
    return out


def _chunk_findings(c: AiffChunk) -> list[Finding]:
    cid, p = c.cid, c.payload
    if cid in _KEEP:
        return []
    if cid in _TEXT_CHUNKS:
        text = _text(p)
        if not text:
            return []
        return [text_finding("AIFF text", _TEXT_CHUNKS[cid], text, detail_limit=200)]
    if cid == b"COMT":
        return _comt_findings(p)
    if cid == b"ID3 ":
        tag = read_id3v2(p, 0)
        if tag is None:
            return [text_finding("ID3 tag", "ID3 chunk", _text(p) or human_bytes(len(p)))]
        return id3v2_findings(tag)
    if cid in (b"XMP ", b"iXML"):
        text = p.decode("utf-8", "replace").strip("\x00")
        if cid == b"XMP " or "<x:xmpmeta" in text or "<?xpacket" in text:
            return xmp_findings(text, "XMP")
        return [text_finding("XML metadata", "iXML document", text, detail_limit=200)]
    if cid == b"APPL":
        sig = p[:4].decode("latin-1", "replace")
        text = clean_text(p[4:204].decode("latin-1", "replace"), 140)
        return [text_finding("Application data", f"APPL chunk '{sig.strip()}'", text or human_bytes(len(p) - 4))]
    if cid == b"FLLR":
        return [finding("Padding", "FLLR padding chunk", human_bytes(len(p)), severity=LOW)]
    if cid == b"MARK":
        return [finding("Markers", "Marker chunk (MARK)", f"{human_bytes(len(p))} of marker names/positions",
                        severity=MEDIUM)]
    if cid in (b"INST", b"MIDI", b"BASE", b"AESD"):
        return [finding("AIFF chunk", f"Chunk '{c.name}'", human_bytes(len(p)), severity=MEDIUM)]
    return [text_finding("AIFF chunk", f"Chunk '{c.name}'", clean_text(p[:160].decode("latin-1", "replace"), 140)
                         or human_bytes(len(p)), severity=MEDIUM)]


def inspect_aiff(data: bytes, *, keep_color_profile: bool = True,
                 keep_orientation: bool = True) -> Inspection:
    form_type, chunks, _, findings = parse_aiff(data)
    for c in chunks:
        findings.extend(_chunk_findings(c))
    notes = ["COMM, SSND and FVER chunks are copied byte for byte; audio samples are untouched."]
    comm = next((c for c in chunks if c.cid == b"COMM"), None)
    if comm is not None and len(comm.payload) >= 18:
        try:
            channels, frames, bits = struct.unpack_from(">HIH", comm.payload, 0)
            rate_raw = comm.payload[8:18]
            exponent = ((rate_raw[0] & 0x7F) << 8) | rate_raw[1]
            mantissa = int.from_bytes(rate_raw[2:10], "big")
            rate = mantissa * (2 ** (exponent - 16383 - 63))
            notes.insert(0, f"{channels} ch, {bits}-bit, {rate:.0f} Hz, {frames} sample frames.")
        except Exception:
            pass
    return Inspection.from_findings(
        fmt=f"AIFF{'-C' if form_type == 'AIFC' else ''}", format_key=AIFF_KEY, kind="audio", mime=AIFF_MIME,
        findings=findings, notes=notes,
    )


def clean_aiff(data: bytes, *, keep_color_profile: bool = True,
               keep_orientation: bool = True) -> bytes:
    form_type, chunks, _, _ = parse_aiff(data)
    body = bytearray()
    for c in chunks:
        if c.cid not in _KEEP:
            continue
        body.extend(c.cid)
        body.extend(struct.pack(">I", len(c.payload)))
        body.extend(c.payload)
        if len(c.payload) & 1:
            body.append(0)
    if len(body) + 4 > 0xFFFFFFFF:
        raise InvalidMedia("Cleaned AIFF would exceed the 4 GB FORM limit.")
    return b"FORM" + struct.pack(">I", len(body) + 4) + form_type.encode("latin-1") + bytes(body)

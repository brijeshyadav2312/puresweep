"""WAV (RIFF/WAVE) inspector and bit-exact cleaner.

Whitelist: only ``fmt ``, ``data``, ``ds64`` and ``fact`` survive. Every other
chunk — LIST/INFO, bext, iXML, axml, \_PMX, ID3, C2PA, cue/labels, JUNK,
vendor chunks — is removed. The audio ``data`` payload is copied byte for byte.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..errors import InvalidMedia, UnsupportedVariant
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes, scan_ai
from ..id3 import id3v2_findings, read_id3v2
from ..models import Finding, Inspection, HIGH, KEPT, LOW, MEDIUM, PROTECTED, REMOVED, finding

WAV_FORMAT = "WAV"
WAV_KEY = "wav"
WAV_MIME = "audio/wav"

_KEEP = {b"fmt ", b"data", b"ds64", b"fact"}
_INFO_NAMES = {
    "INAM": "Title", "IART": "Artist", "ICMT": "Comment", "ICRD": "Creation date",
    "ISFT": "Software", "IENG": "Engineer", "IGNR": "Genre", "ITCH": "Technician",
    "ICMS": "Commissioner", "ISRC": "Source", "IPRD": "Product", "ISBJ": "Subject",
    "IKEY": "Keywords", "IMED": "Medium", "ICOP": "Copyright", "IARL": "Archival location",
    "ILNG": "Language", "IWRI": "Written by", "ICRP": "Cropped", "IDIT": "Date/time",
    "ISRF": "Source form", "ITOC": "Table of contents", "IADR": "Address",
    "ICMT": "Comment", "IPRT": "Part", "ITRK": "Track",
}


@dataclass
class WavChunk:
    cid: bytes
    payload: bytes
    start: int
    payload_start: int
    payload_end: int
    end: int  # including pad byte where present

    @property
    def name(self) -> str:
        return self.cid.decode("latin-1")


def _loose(raw: bytes, limit: int = 160) -> str:
    return clean_text(" ".join(_ascii_runs(raw[:limit * 4])), limit)


def _ascii_runs(raw: bytes, min_len: int = 3) -> list[str]:
    out: list[str] = []
    cur = bytearray()
    for b in raw:
        if 32 <= b < 127 or b in (9, 10, 13):
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(cur.decode("ascii").strip())
            cur.clear()
    if len(cur) >= min_len:
        out.append(cur.decode("ascii").strip())
    return [s for s in out if s]


def _cstr(raw: bytes) -> str:
    return clean_text(raw.split(b"\x00", 1)[0].decode("latin-1", "replace"), 200)


def parse_wav(data: bytes) -> tuple[list[WavChunk], int, list[Finding]]:
    n = len(data)
    if n < 12 or data[8:12] != b"WAVE":
        raise InvalidMedia("Not a WAV file (missing RIFF/WAVE header).")
    if data[:4] == b"RF64":
        raise UnsupportedVariant("RF64 files (>4 GB WAV) are recognised but not rewritten by the native engine.")
    if data[:4] != b"RIFF":
        raise InvalidMedia("Not a WAV file (missing RIFF header).")
    riff_size = struct.unpack_from("<I", data, 4)[0]
    limit = 8 + riff_size
    if limit > n:
        raise InvalidMedia("Malformed WAV: RIFF size exceeds file length.")
    if limit < 12:
        raise InvalidMedia("Malformed WAV: invalid RIFF size.")
    extra_findings: list[Finding] = []
    pos = 12
    chunks: list[WavChunk] = []
    while pos + 8 <= limit:
        cid = data[pos:pos + 4]
        size = struct.unpack_from("<I", data, pos + 4)[0]
        payload_start = pos + 8
        payload_end = payload_start + size
        if payload_end > limit:
            raise InvalidMedia(f"Malformed WAV: chunk '{cid.decode('latin-1')}' exceeds RIFF size.")
        pad = size & 1
        end = payload_end + pad
        if end > limit:
            end = limit  # tolerate a missing final pad byte
        chunks.append(WavChunk(cid, data[payload_start:payload_end], pos, payload_start, payload_end, end))
        pos = end
        if len(chunks) > 100000:
            raise InvalidMedia("Malformed WAV: too many chunks.")
    if pos < limit:
        stray = data[pos:limit]
        extra_findings.append(text_finding("Stray data", "Bytes after last WAV chunk",
                                           f"{human_bytes(len(stray))}: {_loose(stray)}", severity=MEDIUM))
    if not any(c.cid == b"fmt " for c in chunks):
        raise InvalidMedia("Malformed WAV: missing fmt chunk.")
    if not any(c.cid == b"data" for c in chunks):
        raise InvalidMedia("Malformed WAV: missing data chunk.")
    if data[:4] == b"RF64":
        raise UnsupportedVariant("RF64 files are recognised but not rewritten by the native engine.")
    trailing = data[limit:]
    if trailing:
        extra_findings.append(text_finding("Trailer", "Data after RIFF container",
                                           f"{human_bytes(len(trailing))}: {_loose(trailing)}", severity=HIGH))
    return chunks, limit, extra_findings


def _findings_list(chunk: WavChunk) -> list[Finding]:
    p = chunk.payload
    if len(p) < 4:
        return [text_finding("WAV LIST", "LIST chunk", human_bytes(len(p)))]
    list_type = p[:4].decode("latin-1", "replace")
    out: list[Finding] = []
    pos = 4
    if list_type == "INFO":
        while pos + 8 <= len(p):
            fourcc = p[pos:pos + 4].decode("latin-1", "replace")
            size = struct.unpack_from("<I", p, pos + 4)[0]
            raw = p[pos + 8:pos + 8 + size]
            pos += 8 + size + (size & 1)
            value = _cstr(raw)
            if not value:
                continue
            name = _INFO_NAMES.get(fourcc, f"INFO {fourcc}")
            out.append(text_finding("LIST/INFO", name, value, detail_limit=200))
    elif list_type == "adtl":
        while pos + 8 <= len(p):
            fourcc = p[pos:pos + 4]
            size = struct.unpack_from("<I", p, pos + 4)[0]
            raw = p[pos + 8:pos + 8 + size]
            pos += 8 + size + (size & 1)
            if fourcc in (b"labl", b"note"):
                # cue point ID (4) + null-terminated text
                text = _cstr(raw[4:]) if len(raw) > 4 else ""
                if text:
                    out.append(text_finding("WAV cue", "Cue label" if fourcc == b"labl" else "Cue note", text))
            elif fourcc == b"ltxt":
                text = _cstr(raw[20:]) if len(raw) > 20 else ""
                if text:
                    out.append(text_finding("WAV cue", "Cue text label", text))
            elif raw:
                out.append(text_finding("WAV cue", f"Associated data '{fourcc.decode('latin-1', 'replace')}'",
                                        _loose(raw)))
        if not out:
            out.append(finding("WAV cue", "Associated data list (adtl)", "cue labels/notes", severity=MEDIUM))
    else:
        out.append(text_finding("WAV LIST", f"LIST '{list_type}' metadata", _loose(p[4:]) or human_bytes(len(p))))
    return out


def _bext_findings(p: bytes) -> list[Finding]:
    out: list[Finding] = []
    fields = [
        ("Description", p[0:256]),
        ("Originator", p[256:512]),
        ("Originator reference", p[512:544]),
        ("Origination date", p[544:554]),
        ("Origination time", p[554:562]),
    ]
    for name, raw in fields:
        if len(raw) == 0:
            continue
        text = _cstr(raw)
        if text:
            out.append(text_finding("Broadcast metadata", f"bext · {name}", text))
    if len(p) >= 602:
        umid = p[348:412]
        if any(umid):
            out.append(text_finding("Broadcast metadata", "bext · UMID", umid.hex()))
        history = p[602:]
        if history:
            lines = [_cstr(x) for x in history.split(b"\r\n") if _cstr(x)]
            text = " | ".join(lines[:12])
            if text:
                out.append(text_finding("Broadcast metadata", "bext · Coding history", text, detail_limit=200))
        if not out:
            out.append(finding("Broadcast metadata", "bext broadcast extension", f"{human_bytes(len(p))} of data",
                               severity=MEDIUM))
    return out


def _chunk_findings(c: WavChunk, *, keep_color_profile: bool, keep_orientation: bool) -> list[Finding]:
    cid, p = c.cid, c.payload
    if cid in _KEEP:
        return []
    if cid == b"LIST":
        return _findings_list(c)
    if cid == b"bext":
        return _bext_findings(p)
    if cid in (b"iXML", b"axml"):
        text = p.decode("utf-8", "replace").strip("\x00")
        if "<x:xmpmeta" in text or "<?xpacket" in text or "<rdf:RDF" in text:
            return xmp_findings(text, "XMP")
        return [text_finding("XML metadata", f"{cid.decode('latin-1')} document", text, detail_limit=200)]
    if cid in (b"_PMX", b"XMP "):
        return xmp_findings(p, "XMP")
    if cid in (b"id3 ", b"ID3 ", b"id3"):
        tag = read_id3v2(p, 0)
        if tag is None:
            return [text_finding("ID3 tag", f"{c.name} chunk", _loose(p) or human_bytes(len(p)))]
        return id3v2_findings(tag)
    if cid == b"C2PA":
        text = p[:262144].decode("latin-1", "ignore")
        labels = scan_ai(text)
        return [finding("C2PA", "C2PA / JUMBF provenance manifest",
                        f"{human_bytes(len(p))} RIFF C2PA chunk", severity=HIGH,
                        ai=bool(labels) or b"c2pa" in p[:4096].lower(),
                        ai_labels=labels or (["C2PA provenance manifest"] if b"c2pa" in p[:4096].lower() else None))]
    if cid in (b"JUNK", b"PAD ", b"FLLR"):
        return [finding("Padding", f"Padding chunk '{c.name}'", human_bytes(len(p)), severity=LOW)]
    if cid == b"cue ":
        count = struct.unpack_from("<I", p, 0)[0] if len(p) >= 4 else 0
        return [finding("WAV cue", "Cue point list (cue )", f"{count} cue point(s)", severity=MEDIUM)]
    if cid in (b"labl", b"note", b"ltxt", b"plst"):
        return [text_finding("WAV cue", f"Cue metadata '{c.name}'", _loose(p) or human_bytes(len(p)))]
    if cid in (b"smpl", b"inst"):
        return [finding("Sampler data", f"Sampler chunk '{c.name}'", f"{human_bytes(len(p))} of loop/instrument data",
                        severity=MEDIUM)]
    return [text_finding("WAV chunk", f"Chunk '{c.name}'", _loose(p) or human_bytes(len(p)), severity=MEDIUM)]


def inspect_wav(data: bytes, *, keep_color_profile: bool = True,
                keep_orientation: bool = True) -> Inspection:
    chunks, limit, findings = parse_wav(data)
    for c in chunks:
        findings.extend(_chunk_findings(c, keep_color_profile=keep_color_profile,
                                        keep_orientation=keep_orientation))
    fmt = next(c for c in chunks if c.cid == b"fmt ")
    data_chunk = next(c for c in chunks if c.cid == b"data")
    notes = ["fmt, data, ds64 and fact chunks are copied byte for byte; the PCM/compressed audio payload is untouched."]
    if len(fmt.payload) >= 16:
        try:
            tag, ch, rate, byte_rate, block_align, bits = struct.unpack_from("<HHIIHH", fmt.payload, 0)
            notes.insert(0, f"Format tag 0x{tag:04X}, {ch} ch, {rate} Hz, {bits}-bit; {human_bytes(len(data_chunk.payload))} of audio data.")
        except struct.error:
            pass
    return Inspection.from_findings(
        fmt=WAV_FORMAT, format_key=WAV_KEY, kind="audio", mime=WAV_MIME,
        findings=findings, notes=notes,
    )


def clean_wav(data: bytes, *, keep_color_profile: bool = True,
              keep_orientation: bool = True) -> bytes:
    chunks, _, _ = parse_wav(data)
    body = bytearray()
    for c in chunks:
        if c.cid not in _KEEP:
            continue
        body.extend(c.cid)
        body.extend(struct.pack("<I", len(c.payload)))
        body.extend(c.payload)
        if len(c.payload) & 1:
            body.append(0)
    if len(body) + 4 > 0xFFFFFFFF:
        raise UnsupportedVariant("Cleaned WAV would exceed the 4 GB RIFF limit.")
    return b"RIFF" + struct.pack("<I", len(body) + 4) + b"WAVE" + bytes(body)

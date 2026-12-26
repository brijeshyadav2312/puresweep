"""FLAC inspector and lossless cleaner (RFC 9639 metadata block rewriting).

Only STREAMINFO and SEEKTABLE blocks survive. Padding, APPLICATION, VORBIS_COMMENT,
CUESHEET, PICTURE and unknown metadata blocks are dropped by whitelist. Audio
frames after the metadata section are copied bit for bit, so the STREAMINFO
MD5 signature stays valid.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..errors import InvalidMedia
from ..id3 import leading_id3v2_end, leading_id3v2_findings
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes, scan_ai
from ..models import Finding, Inspection, HIGH, KEPT, LOW, MEDIUM, PROTECTED, REMOVED, finding

FLAC_FORMAT = "FLAC"
FLAC_KEY = "flac"
FLAC_MIME = "audio/flac"

_STREAMINFO = 0
_PADDING = 1
_APPLICATION = 2
_SEEKTABLE = 3
_VORBIS_COMMENT = 4
_CUESHEET = 5
_PICTURE = 6

_BLOCK_NAMES = {
    0: "STREAMINFO", 1: "PADDING", 2: "APPLICATION", 3: "SEEKTABLE", 4: "VORBIS_COMMENT",
    5: "CUESHEET", 6: "PICTURE", 7: "reserved", 8: "reserved", 9: "reserved", 10: "reserved",
    11: "reserved", 12: "reserved", 13: "reserved", 14: "reserved", 15: "reserved",
}


@dataclass
class FlacBlock:
    type: int
    is_last: bool
    payload: bytes
    start: int  # offset of block header in file
    end: int  # offset after block payload


@dataclass
class FlacLayout:
    magic_pos: int
    blocks: list[FlacBlock]
    audio_start: int
    streaminfo: bytes


def _printable(raw: bytes, limit: int = 200) -> str:
    return clean_text("".join(chr(c) if 32 <= c < 127 or c in (9, 10, 13) else " " for c in raw[:limit * 3]), limit)


def parse_flac(data: bytes) -> FlacLayout:
    leading_end, _ = leading_id3v2_end(data)
    if data[leading_end:leading_end + 4] != b"fLaC":
        raise InvalidMedia("Not a FLAC file (missing fLaC marker).")
    pos = leading_end + 4
    n = len(data)
    blocks: list[FlacBlock] = []
    last = False
    while not last:
        if pos + 4 > n:
            raise InvalidMedia("Malformed FLAC: truncated metadata block header.")
        b0 = data[pos]
        last = bool(b0 & 0x80)
        btype = b0 & 0x7F
        length = int.from_bytes(data[pos + 1:pos + 4], "big")
        if btype == 127:
            raise InvalidMedia("Malformed FLAC: invalid metadata block type 127.")
        if pos + 4 + length > n:
            raise InvalidMedia("Malformed FLAC: metadata block exceeds file length.")
        if btype == _STREAMINFO and length != 34:
            raise InvalidMedia("Malformed FLAC: STREAMINFO block must be 34 bytes.")
        blocks.append(FlacBlock(btype, last, data[pos + 4:pos + 4 + length], pos, pos + 4 + length))
        pos += 4 + length
        if len(blocks) > 4096:
            raise InvalidMedia("Malformed FLAC: too many metadata blocks.")
    if not blocks or blocks[0].type != _STREAMINFO:
        raise InvalidMedia("Malformed FLAC: STREAMINFO must be the first metadata block.")
    if pos >= n:
        raise InvalidMedia("Malformed FLAC: no audio frames after metadata.")
    return FlacLayout(leading_end, blocks, pos, blocks[0].payload)


def _stream_info(payload: bytes) -> dict[str, int]:
    packed = int.from_bytes(payload[10:18], "big")
    return {
        "sample_rate": (packed >> 44) & 0xFFFFF,
        "channels": ((packed >> 41) & 0x7) + 1,
        "bits": ((packed >> 36) & 0x1F) + 1,
        "total_samples": packed & 0xFFFFFFFFF,
    }


def _vorbis_findings(payload: bytes, group: str = "Vorbis comment") -> list[Finding]:
    findings: list[Finding] = []
    n = len(payload)
    if n < 8:
        return [text_finding(group, "Vorbis comment block", human_bytes(n))]
    vlen = struct.unpack_from("<I", payload, 0)[0]
    if 4 + vlen + 4 > n:
        return [text_finding(group, "Vorbis comment block", "malformed comment header")]
    vendor = payload[4:4 + vlen].decode("utf-8", "replace")
    pos = 4 + vlen
    count = struct.unpack_from("<I", payload, pos)[0]
    pos += 4
    if vendor:
        findings.append(text_finding(group, "Vendor string", vendor))
    if count > 100000:
        count = 100000
    parsed = 0
    while parsed < count and pos + 4 <= n:
        clen = struct.unpack_from("<I", payload, pos)[0]
        pos += 4
        if pos + clen > n:
            break
        raw = payload[pos:pos + clen]
        pos += clen
        parsed += 1
        text = raw.decode("utf-8", "replace")
        key, sep, value = text.partition("=")
        key = key.strip() or "comment"
        if key.upper() == "METADATA_BLOCK_PICTURE" or key.upper() == "COVERART":
            findings.append(Finding(group="Artwork", name=f"Embedded picture ({key})",
                                    detail=human_bytes(len(value)), action=REMOVED, severity=HIGH))
        elif key.upper() == "REPLAYGAIN_TRACK_GAIN" or key.upper().startswith("REPLAYGAIN"):
            findings.append(text_finding("Vorbis comment", key, value, severity=MEDIUM))
        elif key.upper() in ("XMP", "XMP.XMP") or value.lstrip().startswith("<?xpacket"):
            findings.extend(xmp_findings(value, "XMP"))
        else:
            findings.append(text_finding(group, key, value if sep else text, detail_limit=200))
    if parsed < count:
        findings.append(text_finding(group, "Vorbis comment block",
                                     f"{count} declared comment(s), {parsed} readable", severity=MEDIUM))
    return findings


def _picture_findings(payload: bytes) -> list[Finding]:
    if len(payload) < 32:
        return [Finding(group="Artwork", name="Embedded picture (PICTURE)", detail=human_bytes(len(payload)),
                        action=REMOVED, severity=HIGH)]
    pic_type = int.from_bytes(payload[0:4], "big")
    mlen = int.from_bytes(payload[4:8], "big")
    pos = 8
    mime = payload[pos:pos + mlen].decode("latin-1", "replace")
    pos += mlen
    if pos + 4 > len(payload):
        return [Finding(group="Artwork", name="Embedded picture (PICTURE)", detail=human_bytes(len(payload)),
                        action=REMOVED, severity=HIGH)]
    dlen = int.from_bytes(payload[pos:pos + 4], "big")
    pos += 4
    desc = payload[pos:pos + dlen].decode("utf-8", "replace")
    pos += dlen
    w = h = depth = 0
    if pos + 16 <= len(payload):
        # width, height, colour depth, colours used — 16 bytes, no padding.
        w = int.from_bytes(payload[pos:pos + 4], "big")
        h = int.from_bytes(payload[pos + 4:pos + 8], "big")
        depth = int.from_bytes(payload[pos + 8:pos + 12], "big")
        pos += 16
    dlen2 = int.from_bytes(payload[pos:pos + 4], "big") if pos + 4 <= len(payload) else 0
    types = {3: "front cover", 4: "back cover", 5: "leaflet", 6: "media", 7: "lead artist",
             8: "artist", 9: "conductor", 10: "band", 11: "composer", 12: "lyricist",
             13: "recording location", 14: "during recording", 15: "during performance",
             16: "video screen capture", 17: "bright coloured fish", 18: "illustration",
             19: "band logo", 20: "publisher logo"}
    detail = f"{types.get(pic_type, 'type ' + str(pic_type))} · {mime or 'unknown MIME'}"
    if w and h:
        detail += f" · {w}×{h}"
    if depth:
        detail += f" · {depth}-bit"
    detail += f" · {human_bytes(dlen2 or len(payload))}"
    if desc.strip():
        detail += f" · {clean_text(desc, 60)}"
    ret = Finding(group="Artwork", name="Embedded picture (PICTURE)", detail=detail,
                  action=REMOVED, severity=HIGH)
    return [ret]


def _cue_findings(payload: bytes) -> list[Finding]:
    texts: list[str] = []
    # Media catalogue number (128 bytes) then text-ish metadata.
    cat = payload[:128].split(b"\x00", 1)[0].decode("latin-1", "replace").strip()
    if cat and cat.isprintable():
        texts.append(f"catalogue {cat}")
    if len(payload) >= 396:
        # Track ISRCs start at offset 396 + 36 bytes per track.
        if len(payload) >= 432:
            isrc = payload[396:408].decode("latin-1", "replace").strip("\x00 ")
            if isrc:
                texts.append(f"ISRC {isrc}")
    raw_ascii = _printable(payload[:2048], 200)
    ascii_runs = [s.strip() for s in _ascii_runs(payload[:2048]) if len(s.strip()) >= 4]
    for s in ascii_runs[:8]:
        if s not in texts:
            texts.append(s)
    detail = " · ".join(texts) if texts else human_bytes(len(payload))
    labels = scan_ai(detail)
    return [Finding(group="AI metadata" if labels else "Cue sheet", name="Embedded cue sheet (CUESHEET)",
                    detail=clean_text(detail, 200), action=REMOVED, severity=HIGH if labels else MEDIUM,
                    ai_signal=bool(labels), ai_labels=labels)]


def _ascii_runs(raw: bytes, min_len: int = 4) -> list[str]:
    out: list[str] = []
    cur = bytearray()
    for b in raw:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(cur.decode("ascii"))
            cur.clear()
    if len(cur) >= min_len:
        out.append(cur.decode("ascii"))
    return out


def inspect_flac(data: bytes, *, keep_color_profile: bool = True,
                 keep_orientation: bool = True) -> Inspection:
    leading_end, id3_tags = leading_id3v2_end(data)
    layout = parse_flac(data)
    findings: list[Finding] = []
    if id3_tags:
        findings.extend(leading_id3v2_findings(data, id3_tags))
    info = _stream_info(layout.streaminfo)
    for b in layout.blocks:
        if b.type == _STREAMINFO:
            continue
        if b.type == _SEEKTABLE:
            entries = len(b.payload) // 18
            findings.append(finding("Seek table", "FLAC seek table (SEEKTABLE)",
                                    f"{entries} seek point(s) — kept so seeking stays instant",
                                    action=KEPT, severity=PROTECTED))
        elif b.type == _PADDING:
            findings.append(finding("Padding", "FLAC padding block", f"{human_bytes(len(b.payload))} of padding",
                                    severity=LOW))
        elif b.type == _VORBIS_COMMENT:
            findings.extend(_vorbis_findings(b.payload, "Vorbis comment"))
        elif b.type == _PICTURE:
            findings.extend(_picture_findings(b.payload))
        elif b.type == _APPLICATION:
            app_id = b.payload[:4].decode("latin-1", "replace")
            text = _printable(b.payload[4:], 160)
            findings.append(text_finding("FLAC application", f"APPLICATION block ({app_id.strip() or 'unknown'})",
                                         text or human_bytes(len(b.payload) - 4)))
        elif b.type == _CUESHEET:
            findings.extend(_cue_findings(b.payload))
        else:
            name = _BLOCK_NAMES.get(b.type, f"type {b.type}")
            findings.append(text_finding("FLAC block", f"Unknown metadata block ({name})",
                                         f"{human_bytes(len(b.payload))}: {_printable(b.payload, 120)}",
                                         severity=MEDIUM))
    notes = [
        f"STREAMINFO: {info['sample_rate']} Hz, {info['channels']} ch, {info['bits']}-bit. Audio frames are copied bit for bit; the MD5 stays valid.",
        "Vendor string, every Vorbis comment, cover art, application data, cue sheets and padding are removed.",
    ]
    return Inspection.from_findings(
        fmt=FLAC_FORMAT, format_key=FLAC_KEY, kind="audio", mime=FLAC_MIME,
        findings=findings, notes=notes,
    )


picture_findings = _picture_findings


def _block_header(btype: int, length: int, *, last: bool) -> bytes:
    return bytes([(0x80 if last else 0) | btype]) + length.to_bytes(3, "big")


def clean_flac(data: bytes, *, keep_color_profile: bool = True,
               keep_orientation: bool = True) -> bytes:
    layout = parse_flac(data)
    kept = [b for b in layout.blocks if b.type in (_STREAMINFO, _SEEKTABLE)]
    out = bytearray(b"fLaC")
    for i, b in enumerate(kept):
        out.extend(_block_header(b.type, len(b.payload), last=(i == len(kept) - 1)))
        out.extend(b.payload)
    out.extend(data[layout.audio_start:])
    return bytes(out)

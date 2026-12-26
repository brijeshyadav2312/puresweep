"""Ogg Vorbis / Ogg Opus inspector and lossless cleaner.

Ogg page parsing and CRC validation are implemented here. Metadata rewriting is
delegated to mutagen, which rebuilds only the comment header packet; after the
save we re-parse the result and prove that every identification, setup and
audio packet is byte-identical. Comment headers are reduced to an empty vendor
string and zero comments.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import io
import struct

from ..errors import InvalidMedia, UnsupportedVariant
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes
from ..models import Finding, Inspection, HIGH, MEDIUM, REMOVED
from .flac import picture_findings

OGG_MIME = "audio/ogg"

# Ogg CRC-32 (polynomial 0x04C11DB7, MSB first, init 0, no reflection, xorout 0)
def _make_crc_table() -> list[int]:
    table: list[int] = []
    for i in range(256):
        r = i << 24
        for _ in range(8):
            r = ((r << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if (r & 0x80000000) else (r << 1) & 0xFFFFFFFF
        table.append(r)
    return table


_CRC_TABLE = _make_crc_table()


def ogg_crc(data: bytes) -> int:
    crc = 0
    table = _CRC_TABLE
    for b in data:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ table[((crc >> 24) & 0xFF) ^ b]
    return crc


@dataclass
class OggPage:
    header_type: int
    granule: int
    serial: int
    seq: int
    crc: int
    lacing: bytes
    body: bytes
    start: int
    end: int


def parse_ogg_pages(data: bytes, *, verify_crc: bool = True) -> list[OggPage]:
    n = len(data)
    pos = 0
    pages: list[OggPage] = []
    while pos < n:
        if pos + 27 > n or data[pos:pos + 4] != b"OggS":
            raise InvalidMedia(f"Malformed Ogg: missing OggS capture pattern at byte {pos}.")
        version = data[pos + 4]
        if version != 0:
            raise InvalidMedia(f"Unsupported Ogg bitstream version {version}.")
        header_type = data[pos + 5]
        granule = struct.unpack_from("<q", data, pos + 6)[0]
        serial, seq, crc = struct.unpack_from("<III", data, pos + 14)
        nseg = data[pos + 26]
        seg_end = pos + 27 + nseg
        if seg_end > n:
            raise InvalidMedia("Malformed Ogg: truncated segment table.")
        lacing = data[pos + 27:seg_end]
        body_len = sum(lacing)
        end = seg_end + body_len
        if end > n:
            raise InvalidMedia("Malformed Ogg: page payload exceeds file length.")
        raw = bytearray(data[pos:end])
        raw[22:26] = b"\x00\x00\x00\x00"
        if verify_crc and ogg_crc(bytes(raw)) != crc:
            raise InvalidMedia(f"Malformed Ogg: CRC mismatch on page {len(pages)}.")
        pages.append(OggPage(header_type, granule, serial, seq, crc, lacing,
                             data[seg_end:end], pos, end))
        pos = end
    if not pages:
        raise InvalidMedia("Empty Ogg file.")
    return pages


def reassemble_packets(pages: list[OggPage]) -> list[bytes]:
    """Reassemble packets for a single logical bitstream."""
    packets: list[bytes] = []
    cur = bytearray()
    for page in pages:
        pos = 0
        for lacing in page.lacing:
            cur.extend(page.body[pos:pos + lacing])
            pos += lacing
            if lacing < 255:
                packets.append(bytes(cur))
                cur.clear()
    if cur:
        packets.append(bytes(cur))
    return packets


def ogg_codec(data: bytes) -> str:
    """Identify the codec of an Ogg file from its first packet."""
    try:
        pages = parse_ogg_pages(data, verify_crc=False)
    except InvalidMedia:
        return "invalid"
    packets = reassemble_packets(pages[:4])
    if not packets:
        return "invalid"
    first = packets[0]
    if first.startswith(b"OpusHead"):
        return "opus"
    if first.startswith(b"\x01vorbis"):
        return "vorbis"
    if first.startswith(b"\x7fFLAC"):
        return "oggflac"
    if first.startswith(b"Speex   "):
        return "speex"
    if first.startswith(b"fishead\x00"):
        return "skeleton"
    return "unknown"


def _single_serial(pages: list[OggPage]) -> int:
    serials = {p.serial for p in pages}
    if len(serials) != 1:
        raise UnsupportedVariant(
            "Multiplexed or chained Ogg streams (several logical bitstreams) are not rewritten."
        )
    return next(iter(serials))


def _load_ogg(data: bytes, codec: str):
    if codec == "opus":
        from mutagen.oggopus import OggOpus
        return OggOpus(io.BytesIO(data))
    if codec == "vorbis":
        from mutagen.oggvorbis import OggVorbis
        return OggVorbis(io.BytesIO(data))
    raise UnsupportedVariant("Only Ogg Vorbis and Ogg Opus streams can be rewritten.")


def _tag_findings(tags) -> list[Finding]:
    findings: list[Finding] = []
    vendor = clean_text(getattr(tags, "vendor", "") or "", 200)
    if vendor:
        findings.append(text_finding("Ogg comment", "Vendor string", vendor))
    items: list[tuple[str, object]] = []
    try:
        for key, values in tags.items():
            if isinstance(values, (list, tuple)):
                for v in values:
                    items.append((str(key), v))
            else:
                items.append((str(key), values))
    except Exception:
        pass
    for key, raw in items[:300]:
        key_up = key.upper()
        value = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        if key_up in ("METADATA_BLOCK_PICTURE",):
            try:
                blob = base64.b64decode(value, validate=False)
                findings.extend(picture_findings(blob))
            except Exception:
                findings.append(Finding(group="Artwork", name="Embedded picture (base64)",
                                        detail=human_bytes(len(value)), action=REMOVED, severity=HIGH))
        elif key_up in ("COVERART", "COVERARTMIME"):
            findings.append(Finding(group="Artwork", name=f"Embedded artwork ({key_up})",
                                    detail=human_bytes(len(value)), action=REMOVED, severity=HIGH))
        elif "XMP" in key_up or value.lstrip().startswith("<?xpacket"):
            findings.extend(xmp_findings(value, "XMP"))
        else:
            findings.append(text_finding("Ogg comment", key_up, value, detail_limit=200))
    if len(items) > 300:
        findings.append(Finding(group="Ogg comment", name="Additional comments",
                                detail=f"{len(items) - 300} more comment values in the same header",
                                action=REMOVED, severity=MEDIUM))
    return findings


def _codec_label(codec: str) -> tuple[str, str, str, int]:
    if codec == "opus":
        return "Opus", "opus", "audio/opus", 2
    if codec == "vorbis":
        return "Ogg Vorbis", "vorbis", "audio/ogg", 3
    raise UnsupportedVariant("Only Ogg Vorbis and Ogg Opus streams are supported.")


def inspect_ogg(data: bytes, *, keep_color_profile: bool = True,
                keep_orientation: bool = True) -> Inspection:
    pages = parse_ogg_pages(data)
    serial = _single_serial(pages)
    codec = ogg_codec(data)
    fmt, key, mime, header_count = _codec_label(codec)
    packets = reassemble_packets(pages)
    if len(packets) <= header_count:
        raise InvalidMedia("Ogg stream has no audio packets after its headers.")
    try:
        audio = _load_ogg(data, codec)
    except UnsupportedVariant:
        raise
    except Exception as exc:
        raise InvalidMedia(f"Could not read Ogg {fmt} headers: {exc}") from exc
    findings = _tag_findings(audio.tags)
    notes = [
        f"{len(pages)} Ogg page(s), {len(packets) - header_count} audio packet(s); the comment header is rebuilt as vendor=\"\" with zero comments.",
        "Audio packets are verified byte-identical before and after cleaning; pages are re-paginated and CRCs recomputed.",
    ]
    ident = packets[0]
    if codec == "opus" and len(ident) >= 19:
        channels = ident[9]
        rate = struct.unpack_from("<I", ident, 12)[0]
        notes.insert(0, f"OpusHead: {channels} ch, original input rate {rate} Hz.")
    elif codec == "vorbis" and len(ident) >= 16:
        channels = ident[11]
        rate = struct.unpack_from("<I", ident, 12)[0]
        notes.insert(0, f"Vorbis identification: {channels} ch, {rate} Hz.")
    return Inspection.from_findings(
        fmt=fmt, format_key=key, kind="audio", mime=mime,
        findings=findings, notes=notes,
    )


def clean_ogg(data: bytes, *, keep_color_profile: bool = True,
              keep_orientation: bool = True) -> bytes:
    pages = parse_ogg_pages(data)
    _single_serial(pages)
    codec = ogg_codec(data)
    _, _, _, header_count = _codec_label(codec)
    packets_before = reassemble_packets(pages)
    if len(packets_before) <= header_count:
        raise InvalidMedia("Ogg stream has no audio packets after its headers.")
    try:
        audio = _load_ogg(data, codec)
        audio.clear()
        audio.tags.vendor = ""
        out = io.BytesIO(data)
        audio.save(out)
        new = out.getvalue()
    except UnsupportedVariant:
        raise
    except Exception as exc:
        raise InvalidMedia(f"Ogg rewrite failed: {exc}") from exc
    try:
        pages_after = parse_ogg_pages(new)
        _single_serial(pages_after)
        packets_after = reassemble_packets(pages_after)
    except InvalidMedia as exc:
        raise InvalidMedia(f"Ogg rewrite produced an invalid stream: {exc}") from exc
    if len(packets_after) != len(packets_before):
        raise InvalidMedia("Ogg rewrite changed the number of packets; output was rejected.")
    if codec == "vorbis":
        if packets_before[0] != packets_after[0] or packets_before[2] != packets_after[2]:
            raise InvalidMedia("Ogg rewrite altered the Vorbis identification/setup headers; output was rejected.")
    elif packets_before[0] != packets_after[0]:
        raise InvalidMedia("Ogg rewrite altered OpusHead; output was rejected.")
    if packets_before[header_count:] != packets_after[header_count:]:
        raise InvalidMedia("Ogg rewrite did not preserve every audio packet bit-exactly; output was rejected.")
    # Confirm the new comment header really is empty.
    check = _load_ogg(new, codec)
    if getattr(check.tags, "vendor", "") or list(check.tags.keys()):
        raise InvalidMedia("Ogg comment header still contains data after cleaning; output was rejected.")
    return new

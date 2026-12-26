"""Read-only ID3v1/v2, APEv2 and Lyrics3 parsing used for inspection.

Nothing here rewrites tags: the cleaner drops whole tag regions, so these
parsers only need to find tag boundaries and turn their contents into
human-readable findings. Shared by MP3, AAC, WAV, AIFF and FLAC-with-ID3.
"""

from __future__ import annotations

import base64
import re
import struct
from dataclasses import dataclass

from .findings import text_finding
from .heuristics import clean_text, human_bytes
from .models import Finding, HIGH, MEDIUM, REMOVED

# ---------------------------------------------------------------------------
# ID3v2
# ---------------------------------------------------------------------------

_FRAME_NAMES = {
    "TIT1": "Content group", "TIT2": "Title", "TIT3": "Subtitle", "TPE1": "Artist",
    "TPE2": "Album artist", "TPE3": "Conductor", "TPE4": "Remixer", "TALB": "Album",
    "TRCK": "Track", "TPOS": "Disc", "TCON": "Genre", "TCOM": "Composer",
    "TEXT": "Lyricist", "TCOP": "Copyright", "TPUB": "Publisher", "TOWN": "Owner",
    "TSRC": "ISRC", "TBPM": "Tempo", "TKEY": "Key", "TLAN": "Language",
    "TLEN": "Length", "TMED": "Media", "TMOO": "Mood", "TSST": "Set subtitle",
    "TSOA": "Album sort", "TSOP": "Artist sort", "TSOT": "Title sort",
    "TSO2": "Album artist sort", "TCMP": "Compilation", "TDRC": "Recording date",
    "TDOR": "Original date", "TDRL": "Release date", "TYER": "Year", "TDAT": "Date",
    "TIME": "Time", "TRDA": "Recording dates", "TORY": "Original year",
    "TSSE": "Encoder settings", "TENC": "Encoded by", "TIT1": "Content group",
    "TXXX": "Custom tag", "WXXX": "Custom URL", "COMM": "Comment", "USLT": "Lyrics",
    "APIC": "Cover art", "PIC": "Cover art", "PRIV": "Private data",
    "GEOB": "Embedded object", "UFID": "Unique file ID", "MCDI": "Music CD ID",
    "POPM": "Popularity", "PCNT": "Play count", "RVA2": "ReplayGain",
    "SYLT": "Synchronised lyrics", "USER": "Terms of use", "WCOM": "Commercial URL",
    "WOAR": "Artist URL", "WOAF": "File URL", "WCOP": "Copyright URL",
    "WPAY": "Payment URL", "WPUB": "Publisher URL", "TOAL": "Original album",
    "TOPE": "Original artist", "IPLS": "Involved people", "TIPL": "Involved people",
    "TMCL": "Musician credits", "EQU2": "Equalisation", "SEEK": "Seek",
    "ASPI": "Audio seek point", "CHAP": "Chapter", "CTOC": "Table of contents",
    "MVNM": "Movement name", "MVIN": "Movement number", "GRP1": "Grouping",
    "TSO2": "Album artist sort",
}

_PIC_TYPES = {
    0: "Other", 1: "32×32 icon", 2: "Other icon", 3: "Front cover", 4: "Back cover",
    5: "Leaflet", 6: "Media", 7: "Lead artist", 8: "Artist", 9: "Conductor",
    10: "Band", 11: "Composer", 12: "Lyricist", 13: "Recording location",
    14: "During recording", 15: "During performance", 16: "Video screen capture",
    17: "Bright coloured fish", 18: "Illustration", 19: "Band logo", 20: "Publisher logo",
}


@dataclass
class Id3Tag:
    offset: int
    total_size: int
    version: int
    revision: int
    flags: int
    body: bytes
    has_footer: bool
    footer: bytes = b""


def _syncsafe(b: bytes) -> int:
    return ((b[0] & 0x7F) << 21) | ((b[1] & 0x7F) << 14) | ((b[2] & 0x7F) << 7) | (b[3] & 0x7F)


def _is_syncsafe(b: bytes) -> bool:
    return len(b) == 4 and all(x < 0x80 for x in b)


def read_id3v2(data: bytes, offset: int = 0) -> Id3Tag | None:
    """Parse an ID3v2.2/2.3/2.4 header at *offset*, or return None."""
    n = len(data)
    if offset < 0 or offset + 10 > n or data[offset:offset + 3] != b"ID3":
        return None
    major, rev, flags = data[offset + 3], data[offset + 4], data[offset + 5]
    if major not in (2, 3, 4) or rev == 0xFF:
        return None
    size_b = data[offset + 6:offset + 10]
    if not _is_syncsafe(size_b):
        return None
    size = _syncsafe(size_b)
    has_footer = major == 4 and bool(flags & 0x10)
    total = 10 + size + (10 if has_footer else 0)
    if offset + total > n or size < 0:
        return None
    footer = data[offset + 10 + size:offset + total] if has_footer else b""
    if has_footer and (len(footer) != 10 or footer[:3] != b"3DI"):
        return None
    body = data[offset + 10:offset + 10 + size]
    return Id3Tag(offset=offset, total_size=total, version=major, revision=rev,
                  flags=flags, body=body, has_footer=has_footer, footer=footer)


def leading_id3v2_end(data: bytes) -> tuple[int, list[Id3Tag]]:
    """Return (offset_after_leading_tags, tags) for consecutive ID3v2 tags at byte 0."""
    pos = 0
    tags: list[Id3Tag] = []
    while True:
        tag = read_id3v2(data, pos)
        if tag is None:
            break
        tags.append(tag)
        pos += tag.total_size
        if len(tags) > 8:
            break
    return pos, tags


def _decode_encoded(raw: bytes, enc: int) -> str:
    if enc == 0:
        return raw.decode("latin-1", "replace").replace("\x00", " / ").strip(" /")
    if enc == 1:
        if raw.startswith(b"\xfe\xff"):
            s = raw[2:].decode("utf-16-be", "replace")
        elif raw.startswith(b"\xff\xfe"):
            s = raw[2:].decode("utf-16-le", "replace")
        else:
            s = raw.decode("utf-16-le", "replace")
        return s.replace("\x00", " / ").strip(" /")
    if enc == 2:
        return raw.decode("utf-16-be", "replace").replace("\x00", " / ").strip(" /")
    if enc == 3:
        return raw.decode("utf-8", "replace").replace("\x00", " / ").strip(" /")
    return raw.decode("latin-1", "replace").strip()


def _split_encoded(raw: bytes, enc: int) -> tuple[bytes, bytes]:
    """Split one encoding-terminated string from *raw*."""
    if enc in (1, 2):
        for i in range(0, len(raw) - 1, 2):
            if raw[i] == 0 and raw[i + 1] == 0:
                return raw[:i], raw[i + 2:]
        return raw, b""
    idx = raw.find(b"\x00")
    if idx < 0:
        return raw, b""
    return raw[:idx], raw[idx + 1:]


def _text_frame(text: str, name: str, raw: bytes | None = None) -> Finding:
    return text_finding("ID3 tag", name, text, detail_limit=200)


def _parse_frames(tag: Id3Tag) -> list[Finding]:
    body = tag.body
    n = len(body)
    pos = 0
    out: list[Finding] = []
    if tag.version == 2:
        header_len, id_len, size_len = 6, 3, 3
    else:
        header_len, id_len, size_len = 10, 4, 4
    count = 0
    while pos + header_len <= n and count < 512:
        fid_raw = body[pos:pos + id_len]
        if fid_raw[0] == 0:
            break
        if not all(65 <= c <= 90 or 48 <= c <= 57 for c in fid_raw):
            break
        if tag.version == 2:
            size = int.from_bytes(body[pos + 3:pos + 6], "big")
            flags = 0
        elif tag.version == 3:
            size = int.from_bytes(body[pos + 4:pos + 8], "big")
            flags = int.from_bytes(body[pos + 8:pos + 10], "big")
        else:
            size_b = body[pos + 4:pos + 8]
            if not _is_syncsafe(size_b):
                break
            size = _syncsafe(size_b)
            flags = int.from_bytes(body[pos + 8:pos + 10], "big")
        start = pos + header_len
        if size <= 0 or start + size > n:
            break
        payload = body[start:start + size]
        pos = start + size
        count += 1
        fid = fid_raw.decode("latin-1")
        v22_map = {"TT2": "TIT2", "TP1": "TPE1", "TP2": "TPE2", "TAL": "TALB", "TRK": "TRCK",
                   "TYE": "TYER", "TCO": "TCON", "COM": "COMM", "TXX": "TXXX", "PIC": "PIC",
                   "ULT": "USLT", "TEN": "TENC", "TSS": "TSSE", "TBP": "TBPM", "TCR": "TCOP",
                   "TPB": "TPUB", "TCM": "TCOM", "TLA": "TLAN", "TT1": "TIT1", "TT3": "TIT3",
                   "TXT": "TEXT", "WXX": "WXXX", "GEO": "GEOB", "UFI": "UFID", "POP": "POPM"}
        fid = v22_map.get(fid, fid)
        name = _FRAME_NAMES.get(fid, f"Frame {fid}")
        # Skip encrypted frames; compressed frames are decoded best-effort only.
        if flags & 0x0004 and tag.version == 3:
            out.append(text_finding("ID3 tag", name, f"encrypted frame, {human_bytes(len(payload))}"))
            continue
        if flags & 0x0040 and tag.version == 4:
            out.append(text_finding("ID3 tag", name, f"encrypted frame, {human_bytes(len(payload))}"))
            continue
        if flags & 0x0080 and tag.version == 3 and len(payload) < 4:
            continue
        if flags & 0x0001 and tag.version == 4 and len(payload) < 4:
            continue
        try:
            if fid == "TXXX" and payload:
                enc = payload[0]
                desc, rest = _split_encoded(payload[1:], enc)
                d = clean_text(_decode_encoded(desc, enc), 80)
                v = _decode_encoded(rest, enc)
                label = f"Custom tag · {d}" if d else "Custom tag"
                ret = text_finding("ID3 tag", label, v or human_bytes(len(payload)))
                out.append(ret)
            elif fid == "WXXX" and payload:
                enc = payload[0]
                desc, rest = _split_encoded(payload[1:], enc)
                d = clean_text(_decode_encoded(desc, enc), 80)
                v = rest.split(b"\x00", 1)[0].decode("latin-1", "replace")
                out.append(text_finding("ID3 tag", f"Custom URL · {d}" if d else "Custom URL", v or human_bytes(len(payload))))
            elif fid in ("COMM", "USLT") and len(payload) >= 4:
                enc = payload[0]
                lang = payload[1:4].decode("latin-1", "replace")
                desc, rest = _split_encoded(payload[4:], enc)
                d = clean_text(_decode_encoded(desc, enc), 80)
                v = _decode_encoded(rest, enc)
                base = "Comment" if fid == "COMM" else "Lyrics"
                label = f"{base} · {d}" if d else base
                out.append(text_finding("Lyrics" if fid == "USLT" else "ID3 tag", label, v or f"({lang})"))
            elif fid in ("APIC", "PIC") and payload:
                enc = payload[0]
                if fid == "APIC":
                    mime, rest = payload[1:].split(b"\x00", 1) if b"\x00" in payload[1:] else (b"", b"")
                    if len(rest) < 1:
                        raise ValueError("truncated APIC")
                    pic_type = rest[0]
                    desc_raw, data = _split_encoded(rest[1:], enc)
                    mime_s = mime.decode("latin-1", "replace") or "image"
                else:
                    fmt = payload[1:4].decode("latin-1", "replace")
                    pic_type = payload[4] if len(payload) > 4 else 0
                    desc_raw, data = _split_encoded(payload[5:], enc)
                    mime_s = "image/" + fmt.strip().lower().replace("jpg", "jpeg")
                desc = clean_text(_decode_encoded(desc_raw, enc), 80)
                type_name = _PIC_TYPES.get(pic_type, f"type {pic_type}")
                detail = f"{type_name} · {mime_s} · {human_bytes(len(data))}" + (f" · {desc}" if desc else "")
                out.append(Finding(
                    group="Artwork", name=f"ID3 cover art ({fid})", detail=detail,
                    action=REMOVED, severity=HIGH, ai_signal=False, ai_labels=[],
                ))
            elif fid == "PRIV" and payload:
                owner, _, blob = payload.partition(b"\x00")
                owner_s = owner.decode("latin-1", "replace")
                printable = clean_text(blob[:300].decode("latin-1", "replace"), 120) if blob else ""
                detail = f"{owner_s or 'unknown owner'} · {human_bytes(len(blob))}"
                if printable and sum(ch.isprintable() for ch in printable) > 12:
                    detail += f" · {printable}"
                out.append(text_finding("ID3 tag", f"Private frame (PRIV) · {owner_s}" if owner_s else "Private frame (PRIV)", detail))
            elif fid == "GEOB" and len(payload) >= 2:
                enc = payload[0]
                mime, _, rest = payload[1:].partition(b"\x00")
                fname, rest = _split_encoded(rest, enc)
                desc, data = _split_encoded(rest, enc)
                detail = (f"{mime.decode('latin-1', 'replace') or 'application/octet-stream'} · {human_bytes(len(data))}"
                          + (f" · {clean_text(_decode_encoded(desc, enc), 80)}" if desc else "")
                          + (f" · {clean_text(_decode_encoded(fname, enc), 80)}" if fname else ""))
                out.append(text_finding("ID3 tag", "Embedded object (GEOB)", detail))
            elif fid.startswith("T") and payload and fid not in ("TXXX",):
                text = _decode_encoded(payload[1:], payload[0])
                out.append(_text_frame(text or human_bytes(len(payload)), name))
            elif fid.startswith("W") and payload:
                url = payload.split(b"\x00", 1)[0].decode("latin-1", "replace")
                out.append(text_finding("ID3 tag", name, url))
            elif fid in ("UFID", "MCDI", "PRIV", "RVA2", "PCNT", "POPM", "SYLT", "USER", "CHAP", "CTOC"):
                text = clean_text(payload[:200].decode("latin-1", "replace"), 140)
                out.append(text_finding("ID3 tag", name, text or human_bytes(len(payload))))
            else:
                text = clean_text(payload[:200].decode("latin-1", "replace"), 140)
                out.append(text_finding("ID3 tag", name, text or human_bytes(len(payload))))
        except Exception:
            out.append(text_finding("ID3 tag", name, f"unreadable frame, {human_bytes(len(payload))}"))
    return out


def id3v2_findings(tag: Id3Tag) -> list[Finding]:
    """Turn one parsed ID3v2 tag into findings."""
    out: list[Finding] = []
    version = f"ID3v2.{tag.version}"
    if tag.version == 2:
        version = "ID3v2.2"
    # Extended header bytes aren't frames; skip them.
    if tag.version == 3 and tag.flags & 0x40 and len(tag.body) >= 4:
        ext_size = int.from_bytes(tag.body[:4], "big")
        tag = Id3Tag(tag.offset, tag.total_size, tag.version, tag.revision, tag.flags,
                     tag.body[4 + ext_size:], tag.has_footer, tag.footer)
    elif tag.version == 4 and tag.flags & 0x40 and len(tag.body) >= 4:
        ext_size = _syncsafe(tag.body[:4])
        if 4 < ext_size <= len(tag.body):
            tag = Id3Tag(tag.offset, tag.total_size, tag.version, tag.revision, tag.flags,
                         tag.body[ext_size:], tag.has_footer, tag.footer)
    frames = _parse_frames(tag)
    if not frames:
        out.append(text_finding("ID3 tag", f"{version} tag", f"tag header only ({human_bytes(tag.body.__len__())} body)"))
    out.extend(frames)
    if len(out) > 64:
        extra = len(out) - 64
        out = out[:64]
        out.append(Finding(group="ID3 tag", name="Additional ID3 frames", detail=f"{extra} more frames in the same tag",
                           action=REMOVED, severity=MEDIUM))
    return out


def leading_id3v2_findings(data: bytes, tags: list[Id3Tag]) -> list[Finding]:
    out: list[Finding] = []
    for tag in tags:
        out.extend(id3v2_findings(tag))
    return out


def trailing_id3v2_tag(data: bytes, end: int) -> Id3Tag | None:
    """If a complete ID3v2.4 tag with footer ends at *end*, return it."""
    if end < 20 or data[end - 10:end - 7] != b"3DI":
        return None
    footer = data[end - 10:end]
    if footer[3] not in (2, 3, 4) or footer[4] == 0xFF:
        return None
    size_b = footer[6:10]
    if not _is_syncsafe(size_b):
        return None
    size = _syncsafe(size_b)
    total = 10 + size + 10
    start = end - total
    if start < 0:
        return None
    tag = read_id3v2(data, start)
    if tag is None or tag.offset + tag.total_size != end:
        return None
    return tag


# ---------------------------------------------------------------------------
# Trailing tag structures: ID3v1, APEv2, Lyrics3
# ---------------------------------------------------------------------------

_APE_ITEM_NAMES = {
    "title": "Title", "artist": "Artist", "album": "Album", "album artist": "Album artist",
    "comment": "Comment", "year": "Year", "track": "Track", "disc": "Disc", "genre": "Genre",
    "composer": "Composer", "publisher": "Publisher", "copyright": "Copyright",
    "lyrics": "Lyrics", "cover art (front)": "Cover art (front)", "cover art (back)": "Cover art (back)",
    "replaygain_track_gain": "ReplayGain track gain", "replaygain_track_peak": "ReplayGain track peak",
    "replaygain_album_gain": "ReplayGain album gain", "replaygain_album_peak": "ReplayGain album peak",
    "encoder": "Encoder", "language": "Language", "isrc": "ISRC", "catalog": "Catalogue number",
}


def _clean_field(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1", "replace").strip()


def id3v1_findings(tag128: bytes) -> list[Finding]:
    out: list[Finding] = []
    if len(tag128) != 128 or tag128[:3] != b"TAG":
        return out
    title = _clean_field(tag128[3:33])
    artist = _clean_field(tag128[33:63])
    album = _clean_field(tag128[63:93])
    year = _clean_field(tag128[93:97])
    comment_raw = tag128[97:127]
    track = 0
    if comment_raw[28] == 0 and comment_raw[29] != 0:
        track = comment_raw[29]
        comment = _clean_field(comment_raw[:28])
    else:
        comment = _clean_field(comment_raw)
    for name, value in (("ID3v1 title", title), ("ID3v1 artist", artist), ("ID3v1 album", album),
                        ("ID3v1 year", year), ("ID3v1 comment", comment)):
        if value:
            out.append(text_finding("ID3v1 tag", name, value))
    if track:
        out.append(Finding(group="ID3v1 tag", name="ID3v1 track number", detail=str(track),
                           action=REMOVED, severity=MEDIUM))
    if not out:
        out.append(Finding(group="ID3v1 tag", name="ID3v1 tag", detail="present (no readable text fields)",
                           action=REMOVED, severity=MEDIUM))
    return out


def id3v1_ext_findings(tag227: bytes) -> list[Finding]:
    """TAG+ (ID3v1 enhanced) 227-byte block preceding ID3v1."""
    out: list[Finding] = []
    if len(tag227) != 227 or tag227[:4] != b"TAG+":
        return out
    for name, sl in (("Extended title", tag227[4:64]), ("Extended artist", tag227[64:124]),
                     ("Extended album", tag227[124:184]), ("Extended genre", tag227[186:216])):
        val = _clean_field(sl)
        if val:
            out.append(text_finding("ID3v1 tag", f"ID3v1+ {name.lower()}", val))
    if not out:
        out.append(Finding(group="ID3v1 tag", name="ID3v1+ enhanced tag", detail="present",
                           action=REMOVED, severity=MEDIUM))
    return out


def apev2_at_end(data: bytes, end: int, floor: int = 0) -> tuple[int, list[Finding]] | None:
    """Detect an APEv2 tag ending at *end*. Returns (start, findings) or None."""
    if end - 32 < floor or end > len(data) or data[end - 32:end - 24] != b"APETAGEX":
        return None
    footer = data[end - 32:end]
    version, size, count, flags = struct.unpack_from("<IIII", footer, 8)
    if version not in (1000, 2000) or size < 32 or count > 10000:
        return None
    has_header = bool(flags & 0x80000000)
    header_len = 32 if has_header else 0
    start = end - size - header_len
    if start < floor or start < 0:
        return None
    if has_header and data[start:start + 8] != b"APETAGEX":
        return None
    items_start = start + header_len
    items_end = end - 32
    if items_end < items_start:
        return None
    findings: list[Finding] = []
    pos = items_start
    try:
        for _ in range(count):
            if pos + 8 > items_end:
                break
            vsize, iflags = struct.unpack_from("<II", data, pos)
            pos += 8
            nul = data.find(b"\x00", pos, items_end)
            if nul < 0:
                break
            key = data[pos:nul].decode("ascii", "replace")
            pos = nul + 1
            if pos + vsize > items_end:
                break
            value = data[pos:pos + vsize]
            pos += vsize
            item_type = (iflags >> 1) & 0x3
            k = key.lower()
            if k.startswith("cover art"):
                findings.append(Finding(group="Artwork", name=f"APE cover art · {key}",
                                        detail=human_bytes(len(value)), action=REMOVED, severity=HIGH))
            elif item_type == 0:
                if k.startswith("lyrics"):
                    text = value.decode("utf-8", "replace")
                    findings.append(text_finding("Lyrics", f"APE {key}", text, detail_limit=180))
                else:
                    name = _APE_ITEM_NAMES.get(k, f"APE {key}")
                    findings.append(text_finding("APE tag", name, value.decode("utf-8", "replace")))
            elif item_type == 2:
                findings.append(text_finding("APE tag", f"APE {key}", value.decode("utf-8", "replace")))
            else:
                findings.append(Finding(group="APE tag", name=f"APE binary item · {key}",
                                        detail=human_bytes(len(value)), action=REMOVED, severity=MEDIUM))
    except Exception:
        pass
    if not findings:
        findings.append(Finding(group="APE tag", name="APEv2 tag", detail="present (no readable items)",
                                action=REMOVED, severity=MEDIUM))
    return start, findings


def lyrics3v2_at_end(data: bytes, end: int, floor: int = 0) -> tuple[int, list[Finding]] | None:
    if end - 15 < floor or end > len(data) or data[end - 9:end] != b"LYRICS200":
        return None
    digits = data[end - 15:end - 9]
    if not digits.isdigit():
        return None
    size = int(digits)
    start = end - 15 - size
    if start < floor or start < 0 or data[start:start + 11] != b"LYRICSBEGIN":
        return None
    raw = data[start:end]
    findings = _lyrics3_fields(raw[11:end - start - 15])
    return start, findings


def lyrics3v1_at_end(data: bytes, end: int, floor: int = 0) -> tuple[int, list[Finding]] | None:
    if end - 9 < floor or end > len(data) or data[end - 9:end] != b"LYRICSEND":
        return None
    lo = max(floor, end - 5200 - 11)
    idx = data.rfind(b"LYRICSBEGIN", lo, end)
    if idx < 0:
        return None
    raw = data[idx + 11:end - 9]
    text = raw.decode("latin-1", "replace").strip("\x00 \r\n")
    findings = [text_finding("Lyrics", "Lyrics3 v1 lyrics", text, detail_limit=180)] if text else [
        Finding(group="Lyrics", name="Lyrics3 v1 tag", detail="present", action=REMOVED, severity=MEDIUM)
    ]
    return idx, findings


def _lyrics3_fields(fields: bytes) -> list[Finding]:
    out: list[Finding] = []
    pos = 0
    n = len(fields)
    names = {"LYR": "Lyrics3 lyrics", "INF": "Lyrics3 additional info", "AUT": "Lyrics3 author",
             "EAL": "Lyrics3 extended album", "EAR": "Lyrics3 extended artist",
             "ETT": "Lyrics3 extended title", "IMG": "Lyrics3 image links", "IND": "Lyrics3 indications"}
    count = 0
    while pos + 8 <= n and count < 64:
        fid = fields[pos:pos + 3].decode("latin-1", "replace")
        size_b = fields[pos + 3:pos + 8]
        if not size_b.isdigit():
            break
        size = int(size_b)
        data_b = fields[pos + 8:pos + 8 + size]
        pos += 8 + size
        count += 1
        text = data_b.replace(b"\r\n", b" / ").decode("latin-1", "replace")
        out.append(text_finding("Lyrics" if fid == "LYR" else "Lyrics3 tag", names.get(fid, f"Lyrics3 field {fid}"), text))
    if not out:
        text = fields.decode("latin-1", "replace").strip()
        out.append(text_finding("Lyrics", "Lyrics3 v2 lyrics", text or "present", detail_limit=180))
    return out


def parse_trailing_tags(data: bytes, floor: int = 0) -> tuple[int, list[Finding]]:
    """Find recognised trailing tags ending at EOF.

    Returns (audio_end, findings). Tags are peeled from the end in loop, so
    combinations such as audio + APEv2 + Lyrics3 + ID3v1 are all removed.
    """
    end = len(data)
    findings: list[Finding] = []
    while end > floor:
        matched = False
        # ID3v1 (+ optional TAG+ enhanced block)
        if end - 128 >= floor and data[end - 128:end - 125] == b"TAG":
            start = end - 128
            tag128 = data[start:end]
            findings.extend(id3v1_findings(tag128))
            if start - 227 >= floor and data[start - 227:start - 223] == b"TAG+":
                start -= 227
                findings.extend(id3v1_ext_findings(data[start:start + 227]))
            end = start
            matched = True
            continue
        ape = apev2_at_end(data, end, floor)
        if ape is not None:
            end, fs = ape
            findings.extend(fs)
            continue
        l3v2 = lyrics3v2_at_end(data, end, floor)
        if l3v2 is not None:
            end, fs = l3v2
            findings.extend(fs)
            continue
        l3v1 = lyrics3v1_at_end(data, end, floor)
        if l3v1 is not None:
            end, fs = l3v1
            findings.extend(fs)
            continue
        tag = trailing_id3v2_tag(data, end)
        if tag is not None and tag.offset >= floor:
            findings.extend(id3v2_findings(tag))
            end = tag.offset
            matched = True
            continue
        break
    return end, findings

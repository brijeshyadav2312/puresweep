"""GIF inspector and lossless cleaner.

LZW image data, palettes, graphic control extensions and animation loop
extensions are copied byte for byte. Comments, XMP, plain-text blocks, vendor
application extensions and trailing bytes are dropped. The ICC application
extension can be kept when colour-profile preservation is enabled.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..errors import InvalidMedia
from ..findings import text_finding, xmp_findings
from ..heuristics import clean_text, human_bytes, scan_ai
from ..models import Finding, Inspection, HIGH, KEPT, LOW, MEDIUM, PROTECTED, REMOVED, finding

GIF_FORMAT = "GIF"
GIF_MIME = "image/gif"
GIF_KEY = "gif"

_LOOP_APPS = (b"NETSCAPE2.0", b"ANIMEXTS1.0")
_ICC_APP = b"ICCRGBG1012"


@dataclass
class GifBlock:
    kind: str  # "image" | "gce" | "app" | "comment" | "plaintext" | "other"
    label: str
    start: int
    end: int
    app_id: str = ""
    data: bytes = b""


def _read_subblocks(data: bytes, pos: int, limit: int) -> tuple[bytes, int]:
    """Read GIF data sub-blocks starting at *pos*. Returns (payload, next_pos)."""
    out = bytearray()
    n = len(data)
    while True:
        if pos >= limit or pos >= n:
            raise InvalidMedia("Malformed GIF: unterminated data sub-blocks.")
        size = data[pos]
        pos += 1
        if size == 0:
            return bytes(out), pos
        if pos + size > limit or pos + size > n:
            raise InvalidMedia("Malformed GIF: sub-block exceeds file length.")
        out.extend(data[pos:pos + size])
        pos += size


def parse_gif(data: bytes) -> tuple[list[GifBlock], int, list[Finding]]:
    n = len(data)
    if n < 13 or data[:6] not in (b"GIF87a", b"GIF89a"):
        raise InvalidMedia("Not a GIF file (bad signature).")
    packed = data[10]
    pos = 13
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 0x07) + 1))
    if pos > n:
        raise InvalidMedia("Malformed GIF: truncated global colour table.")
    width = int.from_bytes(data[6:8], "little")
    height = int.from_bytes(data[8:10], "little")
    if width == 0 or height == 0:
        raise InvalidMedia("Malformed GIF: zero logical screen size.")
    blocks: list[GifBlock] = []
    early_findings: list[Finding] = []
    images = 0
    trailer_end: int | None = None
    while pos < n:
        b = data[pos]
        if b == 0x3B:
            trailer_end = pos + 1
            break
        if b == 0x2C:  # image descriptor
            start = pos
            if pos + 10 > n:
                raise InvalidMedia("Malformed GIF: truncated image descriptor.")
            ipacked = data[pos + 9]
            pos += 10
            if ipacked & 0x80:
                pos += 3 * (1 << ((ipacked & 0x07) + 1))
            if pos >= n:
                raise InvalidMedia("Malformed GIF: truncated local colour table.")
            pos += 1  # LZW minimum code size
            _, pos = _read_subblocks(data, pos, n)
            blocks.append(GifBlock("image", "image", start, pos))
            images += 1
        elif b == 0x21:  # extension
            start = pos
            if pos + 2 > n:
                raise InvalidMedia("Malformed GIF: truncated extension.")
            label = data[pos + 1]
            pos += 2
            if label == 0xF9:  # graphic control
                if pos >= n:
                    raise InvalidMedia("Malformed GIF: truncated graphic control extension.")
                size = data[pos]
                if size != 4 or pos + 1 + size > n:
                    raise InvalidMedia("Malformed GIF: bad graphic control extension.")
                pos += 1 + size
                if pos >= n or data[pos] != 0:
                    raise InvalidMedia("Malformed GIF: unterminated graphic control extension.")
                pos += 1
                blocks.append(GifBlock("gce", "graphic control", start, pos))
            elif label == 0xFF:  # application extension
                if pos >= n:
                    raise InvalidMedia("Malformed GIF: truncated application extension.")
                size = data[pos]
                if size != 11 or pos + 1 + 11 > n:
                    raise InvalidMedia("Malformed GIF: bad application extension header.")
                ident = data[pos + 1:pos + 12]
                pos += 12
                payload, pos = _read_subblocks(data, pos, n)
                blocks.append(GifBlock("app", ident.decode("latin-1"), start, pos,
                                       app_id=ident.decode("latin-1"), data=payload))
            elif label == 0xFE:  # comment
                payload, pos = _read_subblocks(data, pos, n)
                blocks.append(GifBlock("comment", "comment", start, pos, data=payload))
            elif label == 0x01:  # plain text
                if pos >= n:
                    raise InvalidMedia("Malformed GIF: truncated plain text extension.")
                size = data[pos]
                if size != 12 or pos + 1 + 12 > n:
                    raise InvalidMedia("Malformed GIF: bad plain text header.")
                pos += 13
                payload, pos = _read_subblocks(data, pos, n)
                blocks.append(GifBlock("plaintext", "plain text", start, pos, data=payload))
            else:
                # Unknown extension: read generic sub-blocks and drop it.
                payload, pos = _read_subblocks(data, pos, n)
                blocks.append(GifBlock("other", f"extension 0x{label:02X}", start, pos, data=payload))
        elif b == 0x00:
            raise InvalidMedia("Malformed GIF: stray zero byte where a block was expected.")
        else:
            raise InvalidMedia(f"Malformed GIF: unknown block introducer 0x{b:02X}.")
    if trailer_end is None:
        raise InvalidMedia("Malformed GIF: missing trailer.")
    if images == 0:
        raise InvalidMedia("Malformed GIF: no image blocks.")
    return blocks, trailer_end, early_findings


def _body_text(raw: bytes) -> str:
    raw = raw.split(b"\x00", 1)[0] if raw[:1] in (b"\x00",) else raw
    return clean_text(raw[:2000].decode("utf-8", "replace"), 180)


def inspect_gif(data: bytes, *, keep_color_profile: bool = True,
                keep_orientation: bool = True) -> Inspection:
    blocks, trailer_end, findings = parse_gif(data)
    icc_blocks = [b for b in blocks if b.kind == "app" and b.app_id == "ICCRGBG1012"]
    for b in blocks:
        if b.kind == "gce" or b.kind == "image":
            continue
        if b.kind == "comment":
            findings.append(text_finding("Comment", "GIF comment", _body_text(b.data), severity=HIGH))
        elif b.kind == "plaintext":
            findings.append(text_finding("GIF text", "Plain-text rendering block", _body_text(b.data)))
        elif b.kind == "app":
            ident = b.app_id
            if ident in ("NETSCAPE2.0", "ANIMEXTS1.0"):
                continue
            if ident == "ICCRGBG1012":
                continue
            if "XMP" in ident.upper():
                # The marker is "<?xpacket end="w"?>" (19 bytes); stop exactly
                # there so the 258-byte XMP trailer (or a writer's missing
                # padding) is never decoded as XMP text.
                raw = b.data
                cut = raw.find(b"<?xpacket end=")
                text = raw[:cut + 19] if cut >= 0 else raw[:65536]
                findings.extend(xmp_findings(text, "XMP"))
                continue
            if ident.startswith("XMP"):
                findings.extend(xmp_findings(b.data[:65536], "XMP"))
                continue
            text = _body_text(b.data)
            findings.append(text_finding(
                "GIF application", f"Application extension '{ident.strip()}'",
                text or human_bytes(len(b.data)),
            ))
        else:
            findings.append(text_finding("GIF block", b.label, _body_text(b.data) or human_bytes(len(b.data))))
    if icc_blocks:
        detail = f"{len(icc_blocks)} ICC profile block(s), {human_bytes(sum(len(b.data) for b in icc_blocks))}"
        if keep_color_profile:
            findings.append(finding("Colour", "ICC colour profile", detail + " — kept so colours render identically",
                                    action=KEPT, severity=PROTECTED))
        else:
            findings.append(finding("Colour", "ICC colour profile", detail + " — stripped on request; colours may shift",
                                    action=REMOVED, severity=HIGH))
    trailing = data[trailer_end:]
    if trailing:
        findings.append(text_finding("Trailer", "Data after GIF trailer", _body_text(trailing), severity=HIGH))
    return Inspection.from_findings(
        fmt=GIF_FORMAT, format_key=GIF_KEY, kind="image", mime=GIF_MIME,
        findings=findings,
        notes=["Image blocks (LZW data), graphic control and animation loop extensions are copied byte for byte."],
    )


def clean_gif(data: bytes, *, keep_color_profile: bool = True,
              keep_orientation: bool = True) -> bytes:
    blocks, trailer_end, _ = parse_gif(data)
    packed = data[10]
    prefix_end = 13 + (3 * (1 << ((packed & 0x07) + 1)) if packed & 0x80 else 0)
    out = bytearray(data[:prefix_end])
    for b in blocks:
        if b.kind in ("image", "gce"):
            out.extend(data[b.start:b.end])
        elif b.kind == "app":
            if b.app_id in ("NETSCAPE2.0", "ANIMEXTS1.0"):
                out.extend(data[b.start:b.end])
            elif b.app_id == "ICCRGBG1012" and keep_color_profile:
                out.extend(data[b.start:b.end])
        # comments, plain text, XMP, vendor extensions are dropped
    out.append(0x3B)
    return bytes(out)

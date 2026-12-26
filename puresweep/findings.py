"""Reusable Finding builders shared by several container inspectors."""

from __future__ import annotations

import re

from .heuristics import clean_text, scan_ai, split_xmp_fields, xmp_entries
from .models import Finding, HIGH, MEDIUM, REMOVED


def _decode(packet: bytes | str) -> str:
    if isinstance(packet, str):
        return packet
    try:
        return packet.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # Only treat data as UTF-16 when it really looks like it: a BOM, or the
    # NUL-heavy pattern of BOM-less UTF-16 text.  Blindly attempting UTF-16
    # "succeeds" on almost any even-length binary and garbles ASCII XMP.
    if packet[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return packet.decode("utf-16")
        except UnicodeDecodeError:
            pass
    if len(packet) >= 4 and packet.count(b"\x00") > len(packet) // 4:
        for enc in ("utf-16-be", "utf-16-le"):
            try:
                return packet.decode(enc)
            except UnicodeDecodeError:
                continue
    return packet.decode("utf-8", "replace")


def xmp_findings(packet: bytes | str, group: str = "XMP") -> list[Finding]:
    """Turn an XMP packet into readable findings, flagging AI/provenance fields."""
    text = _decode(packet)
    entries = split_xmp_fields(xmp_entries(text))
    out: list[Finding] = []
    seen_ai: set[str] = set()
    for name, value in entries[:48]:
        labels = scan_ai(f"{name} {value}")
        is_ai = bool(labels)
        out.append(Finding(
            group="AI metadata" if is_ai else group,
            name=f"AI signal · {name}" if is_ai else name,
            detail=clean_text(value, 180),
            action=REMOVED,
            severity=HIGH if is_ai or _looks_personal(name) else MEDIUM,
            ai_signal=is_ai,
            ai_labels=labels,
        ))
        seen_ai.update(labels)
    # Catch AI clues that appear in XMP syntax we did not parse (nested lists etc.).
    for label in scan_ai(text):
        if label not in seen_ai:
            frag = _snippet_around_pattern(text, label)
            out.append(Finding(
                group="AI metadata",
                name="AI signal · XMP packet",
                detail=frag or "generative-AI / provenance wording found in XMP",
                action=REMOVED,
                severity=HIGH,
                ai_signal=True,
                ai_labels=[label],
            ))
            seen_ai.add(label)
    if not entries:
        # Keep the packet visible even if it is unusual XMP.
        labels = scan_ai(text)
        out.append(Finding(
            group="AI metadata" if labels else group,
            name="XMP packet",
            detail=clean_text(text, 160) or "XMP metadata packet",
            action=REMOVED,
            severity=HIGH if labels else MEDIUM,
            ai_signal=bool(labels),
            ai_labels=labels,
        ))
    elif len(entries) > 48:
        out.append(Finding(
            group=group,
            name="Additional XMP fields",
            detail=f"{len(entries) - 48} more fields in the same XMP packet",
            action=REMOVED,
            severity=MEDIUM,
        ))
    return out


def _looks_personal(name: str) -> bool:
    return bool(re.search(
        r"location|gps|lat|lon|city|country|creator|author|artist|owner|copyright|rights|"
        r"credit|source|serial|owner|email|url|link|history|documentid|instanceid|original",
        name, re.I,
    ))


def _snippet_around_pattern(text: str, label: str, limit: int = 150) -> str:
    keys = {
        "IPTC AI source type": r"trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia|compositeSynthetic|DigitalSourceType|AISystem",
        "AI prompt / workflow": r"prompt|workflow|ComfyUI|Stable Diffusion|steps:",
        "generative-AI tool reference": r"Midjourney|DALL|Firefly|Gemini|Imagen|Flux|Suno|Udio|SynthID|C2PA|generative|AI-generated",
    }.get(label)
    if not keys:
        return ""
    m = re.search(keys, text, re.I)
    if not m:
        return ""
    start = max(0, m.start() - 28)
    s = re.sub(r"<[^>]+>", " ", text[start:m.start() + 150])
    s = re.sub(r"\s+", " ", s).strip()
    return clean_text(s, limit)


def text_finding(
    group: str,
    name: str,
    text: str,
    *,
    detail_limit: int = 180,
    severity: str = MEDIUM,
    group_ai: str = "AI metadata",
    force_ai: bool = False,
) -> Finding:
    """A finding backed by free text; AI wording is promoted automatically."""
    labels = scan_ai(f"{name} {text}")
    is_ai = bool(labels) or force_ai
    if is_ai and not labels:
        labels = ["AI / provenance marker"]
    return Finding(
        group=group_ai if is_ai else group,
        name=f"AI signal · {name}" if is_ai else name,
        detail=clean_text(text, detail_limit),
        action=REMOVED,
        severity=HIGH if is_ai else severity,
        ai_signal=is_ai,
        ai_labels=labels,
    )

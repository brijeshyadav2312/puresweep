"""Heuristics for recognising AI provenance fields, prompts and generator names.

This module never decides whether something *is* AI-generated. It only flags
human-readable metadata clues so the inspector can show them clearly before
they are stripped. Container-level removals are whitelist-based, so metadata is
removed even when none of these patterns match.
"""

from __future__ import annotations

import html
import re
from typing import Iterable

_AI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "IPTC AI source type",
        re.compile(
            r"trainedalgorithmicmedia|compositewithtrainedalgorithmicmedia|"
            r"compositesynthetic|digitalsourcetype|ai[\s_-]*system[\s_-]*used|"
            r"ai[\s_-]*prompt[\s_-]*(?:information|writer)",
            re.I,
        ),
    ),
    (
        "AI prompt / workflow",
        re.compile(
            r"(?:^|[^a-z])(?:negative[\s_-]*prompt|prompt|workflow|comfyui|stable[\s_-]*diffusion|"
            r"automatic1111|a1111|invokeai|fooocus|novelai|dreamstudio|kohya|dreambooth|lora)(?:[^a-z]|$)|"
            r"steps:\s*\d+,\s*cfg\s*scale|sampler:\s*\w+",
            re.I,
        ),
    ),
    (
        "generative-AI tool reference",
        re.compile(
            r"\b(?:midjourney|dall[\s_-]*e|adobe\s+firefly|firefly|gemini|imagen|nano\s+banana|"
            r"flux(?:\.1|\.2)?|leonardo\.ai|runway|sora|veo|kling|synthid|content\s+credentials|c2pa|"
            r"suno|udio|elevenlabs|musicgen|audiocraft|stable\s+audio|chatgpt|gpt-4o|generative\s+fill|"
            r"generative\s+ai|ai[\s_-]*generated|generated\s+(?:by|with|using)\s+(?:ai|a\.i\.))\b",
            re.I,
        ),
    ),
]

_TRAILING_XMP_CLOSE = re.compile(
    r"</rdf:RDF>\s*(?:<\?xpacket end=.(?:w|r).?\?>)?\s*$", re.S
)


def unique(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def scan_ai(text: str | None) -> list[str]:
    """Return labels for any AI/provenance clues found in *text*."""
    if not text:
        return []
    hits: list[str] = []
    for label, pattern in _AI_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    return unique(hits)


def clean_text(value: object, limit: int = 180) -> str:
    """Turn arbitrary metadata into one tidy, bounded line for display."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        try:
            s = value.decode("utf-8")
        except UnicodeDecodeError:
            s = value.decode("latin-1", "replace")
    elif isinstance(value, (list, tuple)):
        s = ", ".join(clean_text(v, limit) for v in value)
    else:
        s = str(value)
    s = html.unescape(s)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    return s


def as_text(value: bytes) -> str:
    """Best-effort decode for metadata payloads; NULs become spaces."""
    if not value:
        return ""
    for enc in ("utf-8", "utf-16-le", "latin-1"):
        try:
            s = value.decode(enc)
            if enc == "utf-16-le" and "\x00" in s.replace("\ufeff", ""):
                continue
            return s.replace("\x00", " ")
        except (UnicodeDecodeError, UnicodeError):
            continue
    return value.decode("latin-1", "replace").replace("\x00", " ")


def human_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


def xmp_entries(xmp_text: str) -> list[tuple[str, str]]:
    """Pull readable (name, value) pairs out of an XMP packet without a DOM.

    XMP is RDF/XML in several syntaxes. We collect attributes and simple element
    text, plus rdf:li items, which covers what generators and editors write.
    Values are de-duplicated in document order.
    """
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, value: str) -> None:
        name = name.strip()
        value = clean_text(value, 220)
        if not name or not value:
            return
        key = (name, value)
        if key not in seen:
            seen.add(key)
            pairs.append(key)

    # Attributes: prefix:Name="value" or Name='value'
    for m in re.finditer(
        r"([A-Za-z_][\w.-]*):([A-Za-z_][\w.-]*)\s*=\s*(\"([^\"]*)\"|'([^']*)')",
        xmp_text,
        re.S,
    ):
        prefix, local = m.group(1), m.group(2)
        value = m.group(4) if m.group(4) is not None else m.group(5)
        if prefix.lower() in {"xmlns", "xml", "rdf", "x"}:
            if prefix.lower() == "rdf" and local in {"about", "parseType", "resource", "nodeID"}:
                continue
            if prefix.lower() != "rdf":
                continue
        add(f"{prefix}:{local}", value)

    # Simple elements: <prefix:Name ...>text</prefix:Name>
    for m in re.finditer(
        r"<([A-Za-z_][\w.-]*):([A-Za-z_][\w.-]*)(?:\s[^>]*)?>([^<]{1,4000})</\1:\2>",
        xmp_text,
        re.S,
    ):
        add(f"{m.group(1)}:{m.group(2)}", m.group(3))

    # rdf:li items (prompts, histories, creators are often lists).
    for m in re.finditer(r"<rdf:li(?:\s[^>]*)?>([^<]{1,4000})</rdf:li>", xmp_text, re.S):
        add("rdf:li", m.group(1))

    return pairs


def split_xmp_fields(pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Drop noisy boilerplate XMP system fields and keep useful ones."""
    skip = {
        "xmlns",
        "x:xmptk",
        "x:xmptkver",
        "rdf:about",
        "xmp:metadataDate",
        "xmp:modifyDate",
        "xmpmm:history",
        "stEvt:action",
        "stEvt:when",
        "stEvt:softwareAgent",
        "stEvt:instanceID",
        "stEvt:parameters",
        "photoshop:colorMode",
        "photoshop:iccProfile",
        "photoshop:legacyIPTCDigest",
    }
    out: list[tuple[str, str]] = []
    for name, value in pairs:
        low = name.lower()
        if low in skip or low.startswith("xmlns"):
            continue
        if len(value) < 1:
            continue
        out.append((name, value))
    return out

"""PureSweep local HTTP API + static frontend (FastAPI).

Everything runs in memory on the local machine; uploads are never persisted.
The server binds to loopback by default and serves the single-page UI from
``static/`` plus a small JSON API:

* ``GET  /api/health``    – liveness and version
* ``GET  /api/formats``   – supported formats and limits
* ``POST /api/inspect``   – inspect one uploaded file (no modification)
* ``POST /api/clean``     – clean one uploaded file and return the bytes
* ``POST /api/clean-zip`` – clean several uploaded files, return a ZIP + report
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __app_name__, __version__
from .engine import clean_bytes, inspect_bytes
from .errors import FileTooLarge, InvalidMedia, PureSweepError, UnsupportedFormat, UnsupportedVariant
from .formats import SUPPORTED_FORMATS
from .models import Inspection

ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT / "static"

DEFAULT_MAX_BYTES = 512 * 1024 * 1024  # 512 MiB per file
DEFAULT_MAX_FILES = 64                 # per ZIP batch
DEFAULT_MAX_TOTAL_BYTES = 1024 * 1024 * 1024  # 1 GiB per batch
READ_CHUNK = 1024 * 1024

_EXPOSED_HEADERS = [
    "Content-Disposition",
    "X-PureSweep-Format",
    "X-PureSweep-Removed",
    "X-PureSweep-AI-Signals",
    "X-PureSweep-Kept",
    "X-PureSweep-Bytes-Before",
    "X-PureSweep-Bytes-After",
    "X-PureSweep-Post-Remaining",
    "X-PureSweep-Verified",
    "X-PureSweep-Sha256",
    "X-PureSweep-Sha256-Before",
    "X-PureSweep-Summary",
    "X-PureSweep-Output-Filename",
    "X-PureSweep-Files",
]


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


def _max_bytes() -> int:
    return _env_int("PURESWEEP_MAX_BYTES", DEFAULT_MAX_BYTES)


def _max_files() -> int:
    return _env_int("PURESWEEP_MAX_FILES", DEFAULT_MAX_FILES)


def _max_total_bytes() -> int:
    return _env_int("PURESWEEP_MAX_TOTAL_BYTES", DEFAULT_MAX_TOTAL_BYTES)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _human_bytes(n: int) -> str:
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{n} B"


def _parse_flag(value: Any, default: bool = True) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "on", "yes", "keep"):
        return True
    if text in ("0", "false", "off", "no", "strip", "drop"):
        return False
    raise InvalidMedia(f"Invalid option value {value!r}; use true or false.")


def safe_filename(name: str | None, fallback: str = "upload.bin") -> str:
    """Reduce a client-supplied filename to a harmless base name."""
    raw = (name or "").replace("\\", "/").split("/")[-1]
    raw = "".join(ch for ch in raw if ch >= " " and ch != "\x7f" and ch not in '<>:"|?*')
    raw = raw.strip().strip(".").strip()
    if not raw or raw in (".", ".."):
        raw = fallback
    if len(raw) > 160:
        stem, ext = os.path.splitext(raw)
        raw = stem[: 160 - min(len(ext), 20)] + ext[:20]
    return raw


def cleaned_filename(name: str) -> str:
    stem, ext = os.path.splitext(name)
    if not stem:
        stem, ext = name, ""
    if stem.lower().endswith(".clean"):
        return stem + ext
    return f"{stem}.clean{ext}"


def _disposition(filename: str) -> str:
    ascii_name = filename.encode("ascii", "ignore").decode("ascii")
    ascii_name = re.sub(r'["\\\r\n;]', "_", ascii_name).strip() or "download"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename, safe='')}"


def _summary_text(removed: int, ai: int, kept: int, before: int, after: int, post_remaining: int) -> str:
    parts = [f"Removed {removed} metadata item{'s' if removed != 1 else ''}"]
    if ai:
        parts.append(f"including {ai} AI/provenance signal{'s' if ai != 1 else ''}")
    parts.append(f"kept {kept} technical item{'s' if kept != 1 else ''}")
    parts.append(f"{_human_bytes(before)} -> {_human_bytes(after)}")
    parts.append(f"{post_remaining} removable items remain")
    return "; ".join(parts) + "."


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def _read_upload(file: UploadFile, limit: int, *, what: str = "file") -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise FileTooLarge(
                f"{what} exceeds the {_human_bytes(limit)} limit for this server "
                "(set PURESWEEP_MAX_BYTES to allow larger files)."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _options_payload(keep_color: bool, keep_orientation: bool) -> dict[str, bool]:
    return {"keep_color_profile": keep_color, "keep_orientation": keep_orientation}


def _inspection_or_error(data: bytes, keep_color: bool, keep_orientation: bool) -> Inspection:
    return inspect_bytes(data, keep_color_profile=keep_color, keep_orientation=keep_orientation)


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

def create_app() -> FastAPI:
    app = FastAPI(
        title=f"{__app_name__} API",
        version=__version__,
        description="Local-first, lossless metadata sanitizer for images and audio.",
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )

    # --- error handling -----------------------------------------------------

    @app.exception_handler(PureSweepError)
    async def _puresweep_error(_: Request, exc: PureSweepError) -> JSONResponse:
        if isinstance(exc, FileTooLarge):
            status = 413
            kind = "too_large"
        elif isinstance(exc, UnsupportedFormat):
            status = 415
            kind = "unsupported_format"
        elif isinstance(exc, UnsupportedVariant):
            status = 422
            kind = "unsupported_variant"
        elif isinstance(exc, InvalidMedia):
            status = 422
            kind = "invalid_media"
        else:
            status = 400
            kind = "error"
        message = str(exc) or kind.replace("_", " ").capitalize()
        headers = {"Cache-Control": "no-store"}
        if isinstance(exc, UnsupportedVariant) and not message.lower().startswith("malformed"):
            # UnsupportedVariant is still a recognised container; message is user-facing.
            pass
        return JSONResponse(status_code=status, content={"error": message, "error_type": kind}, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        loc = ".".join(str(p) for p in first.get("loc", ()) if p not in ("body", "query", "path"))
        msg = first.get("msg", "Invalid request.")
        text = f"Invalid request: {loc + ': ' if loc else ''}{msg}"
        return JSONResponse(status_code=400, content={"error": text, "error_type": "bad_request"})

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == 404:
            return JSONResponse(status_code=404, content={"error": "Not found.", "error_type": "not_found"})
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": str(exc.detail or "Request failed."), "error_type": "http_error"},
        )

    # --- security headers ---------------------------------------------------

    @app.middleware("http")
    async def _headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("Access-Control-Expose-Headers", ", ".join(_EXPOSED_HEADERS))
        csp = (
            "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
        response.headers.setdefault("Content-Security-Policy", csp)
        return response

    # --- API ----------------------------------------------------------------

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "name": __app_name__,
            "version": __version__,
            "engine": "native",
            "max_bytes": _max_bytes(),
            "max_files": _max_files(),
            "formats": len(SUPPORTED_FORMATS),
        }

    @app.get("/api/formats")
    async def formats() -> dict[str, Any]:
        return {
            "formats": SUPPORTED_FORMATS,
            "options": [
                {"key": "keep_color_profile", "label": "Keep colour profile (ICC)", "default": True},
                {"key": "keep_orientation", "label": "Keep EXIF orientation", "default": True},
            ],
            "limits": {
                "max_bytes_per_file": _max_bytes(),
                "max_files_per_zip": _max_files(),
                "max_total_bytes_per_zip": _max_total_bytes(),
            },
            "removed": [
                "EXIF (camera, lens, serial numbers, author, software, descriptions, timestamps)",
                "GPS and location fields, IPTC location and AI source type",
                "XMP packets, C2PA / JUMBF provenance manifests and Content Credentials",
                "AI generator/workflow fields (prompt, workflow, software, generator, parameters)",
                "Comments, lyrics, titles, tags, artist/album/author, vendor strings",
                "Thumbnails, embedded artwork, vendor application data, padding and trailers",
            ],
            "kept_by_default": [
                "Compressed image pixels and encoded audio/video payloads (bit-exact, no re-encoding)",
                "ICC colour profiles and minimal EXIF orientation",
            ],
            "never_removed_here": [
                "Pixel watermarks, audio watermarks and synthesis fingerprints (e.g. SynthID)",
                "Data added outside file metadata (screenshots, platform-side records)",
            ],
        }

    @app.post("/api/inspect")
    async def inspect(
        file: UploadFile = File(...),
        keep_color_profile: str = Form("true"),
        keep_orientation: str = Form("true"),
    ) -> dict[str, Any]:
        keep_color = _parse_flag(keep_color_profile)
        keep_orientation = _parse_flag(keep_orientation)
        name = safe_filename(file.filename)
        data = await _read_upload(file, _max_bytes(), what=f"'{name}'")
        inspection = _inspection_or_error(data, keep_color, keep_orientation)
        return {
            "filename": name,
            "bytes": len(data),
            "sha256": _sha256(data),
            "options": _options_payload(keep_color, keep_orientation),
            "inspection": inspection.to_dict(),
        }

    @app.post("/api/clean")
    async def clean(
        file: UploadFile = File(...),
        keep_color_profile: str = Form("true"),
        keep_orientation: str = Form("true"),
    ) -> Response:
        keep_color = _parse_flag(keep_color_profile)
        keep_orientation = _parse_flag(keep_orientation)
        name = safe_filename(file.filename)
        data = await _read_upload(file, _max_bytes(), what=f"'{name}'")
        result = clean_bytes(
            data, keep_color_profile=keep_color, keep_orientation=keep_orientation,
        )
        pre, post = result.inspection, result.post
        out_name = cleaned_filename(name)
        headers = {
            "Content-Disposition": _disposition(out_name),
            "Content-Length": str(len(result.data)),
            "X-PureSweep-Format": result.format_key,
            "X-PureSweep-Removed": str(pre.metadata_count),
            "X-PureSweep-AI-Signals": str(pre.ai_count),
            "X-PureSweep-Kept": str(post.kept_count),
            "X-PureSweep-Bytes-Before": str(len(data)),
            "X-PureSweep-Bytes-After": str(len(result.data)),
            "X-PureSweep-Post-Remaining": str(post.metadata_count),
            "X-PureSweep-Verified": "true" if post.metadata_count == 0 else "false",
            "X-PureSweep-Sha256": _sha256(result.data),
            "X-PureSweep-Sha256-Before": _sha256(data),
            "X-PureSweep-Summary": _summary_text(
                pre.metadata_count, pre.ai_count, post.kept_count,
                len(data), len(result.data), post.metadata_count,
            ),
            "X-PureSweep-Output-Filename": out_name.encode("ascii", "ignore").decode() or "cleaned.bin",
        }
        return Response(
            content=result.data,
            media_type=pre.mime or "application/octet-stream",
            headers=headers,
        )

    @app.post("/api/clean-zip")
    async def clean_zip(
        files: list[UploadFile] = File(...),
        keep_color_profile: str = Form("true"),
        keep_orientation: str = Form("true"),
    ) -> Response:
        keep_color = _parse_flag(keep_color_profile)
        keep_orientation = _parse_flag(keep_orientation)
        if not files:
            raise InvalidMedia("No files were uploaded.")
        if len(files) > _max_files():
            raise FileTooLarge(
                f"Too many files in one batch ({len(files)}); the limit is {_max_files()} "
                "(set PURESWEEP_MAX_FILES to raise it)."
            )
        total_limit = _max_total_bytes()
        total_read = 0
        entries: list[dict[str, Any]] = []
        for upload in files:
            name = safe_filename(upload.filename)
            remaining = total_limit - total_read
            if remaining <= 0:
                raise FileTooLarge(
                    f"The batch exceeds the {_human_bytes(total_limit)} total limit "
                    "(set PURESWEEP_MAX_TOTAL_BYTES to raise it)."
                )
            data = await _read_upload(upload, min(_max_bytes(), remaining), what=f"'{name}'")
            total_read += len(data)
            try:
                result = clean_bytes(
                    data, keep_color_profile=keep_color, keep_orientation=keep_orientation,
                )
            except PureSweepError as exc:
                message = str(exc) or type(exc).__name__
                kind = (
                    "too_large" if isinstance(exc, FileTooLarge)
                    else "unsupported_format" if isinstance(exc, UnsupportedFormat)
                    else "unsupported_variant" if isinstance(exc, UnsupportedVariant)
                    else "invalid_media" if isinstance(exc, InvalidMedia) else "error"
                )
                status = (
                    413 if isinstance(exc, FileTooLarge)
                    else 415 if isinstance(exc, UnsupportedFormat)
                    else 422
                )
                return JSONResponse(
                    status_code=status,
                    content={
                        "error": f"{name}: {message}",
                        "error_type": kind,
                        "failed_file": name,
                    },
                    headers={"Cache-Control": "no-store"},
                )
            entries.append({"input": name, "output": cleaned_filename(name), "data": data, "result": result})

        used: set[str] = set()
        manifest: list[dict[str, Any]] = []
        buf = io.BytesIO()
        stamp = datetime.now(timezone.utc)
        totals = {"removed": 0, "ai": 0, "kept": 0, "before": 0, "after": 0, "post_remaining": 0}
        with zipfile.ZipFile(buf, "w") as zf:
            for entry in entries:
                out_name = entry["output"]
                if out_name.lower() in used:
                    stem, ext = os.path.splitext(out_name)
                    n = 2
                    while f"{stem}-{n}{ext}".lower() in used:
                        n += 1
                    out_name = f"{stem}-{n}{ext}"
                used.add(out_name.lower())
                res = entry["result"]
                pre, post = res.inspection, res.post
                zi = zipfile.ZipInfo(_zip_member_name(out_name), date_time=time.localtime()[:6])
                zi.compress_type = zipfile.ZIP_STORED
                zi.external_attr = 0o600 << 16
                zf.writestr(zi, res.data)
                sha_before = _sha256(entry["data"])
                sha_after = _sha256(res.data)
                totals["removed"] += pre.metadata_count
                totals["ai"] += pre.ai_count
                totals["kept"] += post.kept_count
                totals["before"] += len(entry["data"])
                totals["after"] += len(res.data)
                totals["post_remaining"] += post.metadata_count
                manifest.append({
                    "input": entry["input"],
                    "output": out_name,
                    "format": pre.format,
                    "format_key": res.format_key,
                    "kind": pre.kind,
                    "mime": pre.mime,
                    "bytes_before": len(entry["data"]),
                    "bytes_after": len(res.data),
                    "sha256_before": sha_before,
                    "sha256_after": sha_after,
                    "removed": pre.metadata_count,
                    "ai_signals": pre.ai_count,
                    "kept": post.kept_count,
                    "post_remaining": post.metadata_count,
                    "already_clean": pre.already_clean,
                    "summary": _summary_text(
                        pre.metadata_count, pre.ai_count, post.kept_count,
                        len(entry["data"]), len(res.data), post.metadata_count,
                    ),
                    "inspection": pre.to_dict(),
                    "post_inspection": post.to_dict(),
                })
            report = {
                "tool": __app_name__,
                "version": __version__,
                "generated_at": stamp.isoformat().replace("+00:00", "Z"),
                "engine": "native",
                "options": _options_payload(keep_color, keep_orientation),
                "verified": totals["post_remaining"] == 0,
                "totals": {
                    "files": len(entries),
                    "removed": totals["removed"],
                    "ai_signals": totals["ai"],
                    "kept": totals["kept"],
                    "bytes_before": totals["before"],
                    "bytes_after": totals["after"],
                    "post_remaining": totals["post_remaining"],
                },
                "files": manifest,
                "limitations": [
                    "Metadata removal cannot strip pixel/audio watermarks or model fingerprints such as SynthID.",
                    "Removing provenance tags does not make AI-generated content undetectable and may conflict with "
                    "platform rules or disclosure laws; use responsibly.",
                ],
            }
            zi = zipfile.ZipInfo("puresweep-report.json", date_time=time.localtime()[:6])
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o600 << 16
            zf.writestr(zi, json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8"))
        archive = buf.getvalue()
        zip_name = f"puresweep-clean-{stamp.strftime('%Y%m%d-%H%M%S')}.zip"
        headers = {
            "Content-Disposition": _disposition(zip_name),
            "Content-Length": str(len(archive)),
            "X-PureSweep-Files": str(len(entries)),
            "X-PureSweep-Removed": str(totals["removed"]),
            "X-PureSweep-AI-Signals": str(totals["ai"]),
            "X-PureSweep-Kept": str(totals["kept"]),
            "X-PureSweep-Bytes-Before": str(totals["before"]),
            "X-PureSweep-Bytes-After": str(totals["after"]),
            "X-PureSweep-Post-Remaining": str(totals["post_remaining"]),
            "X-PureSweep-Verified": "true" if totals["post_remaining"] == 0 else "false",
            "X-PureSweep-Sha256": _sha256(archive),
            "X-PureSweep-Summary": _summary_text(
                totals["removed"], totals["ai"], totals["kept"],
                totals["before"], totals["after"], totals["post_remaining"],
            ),
            "X-PureSweep-Output-Filename": zip_name,
        }
        return Response(content=archive, media_type="application/zip", headers=headers)

    # --- static frontend ----------------------------------------------------

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        async def index() -> FileResponse:
            return FileResponse(
                STATIC_DIR / "index.html",
                media_type="text/html; charset=utf-8",
                headers={"Cache-Control": "no-cache"},
            )

        @app.get("/favicon.ico", include_in_schema=False)
        async def favicon() -> Response:
            svg = STATIC_DIR / "favicon.svg"
            if svg.is_file():
                return FileResponse(svg, media_type="image/svg+xml")
            return Response(status_code=404)

    return app


def _zip_member_name(name: str) -> str:
    """ZIP member names use forward slashes and never contain drive/path parts."""
    clean = name.replace("\\", "/").lstrip("/")
    clean = "/".join(part for part in clean.split("/") if part not in ("", ".", ".."))
    return clean or "file.bin"


app = create_app()

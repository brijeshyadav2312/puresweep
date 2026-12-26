"""Command line interface for PureSweep.

    python -m puresweep serve   [--host 127.0.0.1] [--port 8765] [--no-browser]
    python -m puresweep inspect <files...> [--json] [--strip-color] [--strip-orientation] [-r]
    python -m puresweep clean   <files...> [-o DIR | --in-place] [--json] [--strip-color] [--strip-orientation] [-r]
    python -m puresweep formats [--json]
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import socket
import sys
import threading
import webbrowser
from pathlib import Path

from . import __app_name__, __version__
from .engine import atomic_write, clean_bytes, inspect_bytes
from .errors import PureSweepError
from .formats import SUPPORTED_FORMATS
from .models import Inspection

WILDCARDS = set("*?[")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _safe_print(text: str = "") -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        enc = sys.stdout.encoding or "ascii"
        print(text.encode(enc, "replace").decode(enc, "replace"))


def _json_print(obj: object) -> None:
    # ASCII-escaped JSON is always valid regardless of console encoding.
    print(json.dumps(obj, indent=2, ensure_ascii=True))


def _human_bytes(n: int) -> str:
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{n} B"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _expand_paths(paths: list[str], recursive: bool) -> tuple[list[Path], list[str]]:
    """Resolve files, directories and (PowerShell-friendly) wildcard patterns."""
    found: list[Path] = []
    errors: list[str] = []
    seen: set[str] = set()

    def add(p: Path) -> None:
        key = str(p.resolve()).lower() if os.name == "nt" else str(p.resolve())
        if key not in seen:
            seen.add(key)
            found.append(p)

    for raw in paths:
        if any(ch in raw for ch in WILDCARDS) and not os.path.exists(raw):
            matches = sorted(glob.glob(raw, recursive=recursive))
            if not matches:
                errors.append(f"{raw}: no files match this pattern")
            for m in matches:
                mp = Path(m)
                if mp.is_dir():
                    if recursive:
                        for p in sorted(mp.rglob("*")):
                            if p.is_file():
                                add(p)
                    else:
                        errors.append(f"{raw}: matched a directory (use --recursive to include folders)")
                elif mp.is_file():
                    add(mp)
            continue
        p = Path(raw)
        if not p.exists():
            errors.append(f"{raw}: no such file or directory")
        elif p.is_dir():
            if recursive:
                for child in sorted(p.rglob("*")):
                    if child.is_file():
                        add(child)
            else:
                errors.append(f"{raw}: is a directory (use --recursive to include folders)")
        else:
            add(p)
    return found, errors


def _cleaned_name(name: str) -> str:
    stem, ext = os.path.splitext(name)
    if not stem:
        stem, ext = name, ""
    if stem.lower().endswith(".clean"):
        return stem + ext
    return f"{stem}.clean{ext}"


def _target_path(src: Path, out_dir: Path | None, in_place: bool, used: set[str]) -> Path:
    if in_place:
        return src
    if out_dir is not None:
        target = out_dir / _cleaned_name(src.name)
    else:
        target = src.with_name(_cleaned_name(src.name))
        if target.resolve() == src.resolve():
            stem, ext = os.path.splitext(src.name)
            target = src.with_name(f"{stem}-2{ext}")
    # Avoid collisions inside a single run (e.g. two folders with a same-named file).
    base = target
    n = 2
    while str(target).lower() in used:
        stem, ext = os.path.splitext(str(base))
        target = Path(f"{stem}-{n}{ext}")
        n += 1
    used.add(str(target).lower())
    return target


def _format_finding_line(f) -> str:
    tag = "REMOVE" if f.action == "removed" else "KEEP  "
    flags = []
    if getattr(f, "ai_signal", False) and f.action == "removed":
        flags.append("AI")
    if f.severity == "high" and f.action == "removed":
        flags.append("HIGH")
    flag = f" [{'/'.join(flags)}]" if flags else ""
    detail = f" - {f.detail}" if f.detail else ""
    return f"    {tag}{flag} {f.group} / {f.name}{detail}"


def _print_inspection(name: str, size: int, insp: Inspection, *, kind: str = "") -> None:
    state = "ready" if insp.supported else "unsupported"
    label = insp.format if insp.format else "Unknown"
    kind_text = f" {insp.kind}" if insp.kind and insp.kind != "file" else ""
    _safe_print(f"{name}  ({_human_bytes(size)}, {label}{kind_text}) - {state}")
    if not insp.supported:
        _safe_print(f"    ERROR: {insp.error or 'Unsupported file.'}")
        return
    if insp.ai_count:
        _safe_print(f"    AI / provenance signals: {insp.ai_count} detected")
    if not insp.findings:
        _safe_print("    No removable metadata found - already clean.")
    for f in insp.findings:
        _safe_print(_format_finding_line(f))
    _safe_print(
        f"    {insp.metadata_count} metadata item(s) to remove, {insp.kept_count} technical item(s) kept."
    )
    for note in insp.notes:
        _safe_print(f"    note: {note}")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_inspect(args: argparse.Namespace) -> int:
    keep_color = not args.strip_color
    keep_orientation = not args.strip_orientation
    files, path_errors = _expand_paths(args.paths, args.recursive)
    report: dict[str, object] = {
        "tool": __app_name__,
        "version": __version__,
        "command": "inspect",
        "options": {"keep_color_profile": keep_color, "keep_orientation": keep_orientation},
        "files": [],
    }
    entries: list[dict[str, object]] = report["files"]  # type: ignore[assignment]
    failed = False
    for err in path_errors:
        failed = True
        if args.json:
            entries.append({"path": err.split(":", 1)[0], "ok": False, "error": err})
        else:
            _safe_print(f"ERROR: {err}")
    for path in files:
        try:
            data = path.read_bytes()
        except OSError as exc:
            failed = True
            msg = f"Cannot read file: {exc}"
            if args.json:
                entries.append({"path": str(path), "ok": False, "error": msg})
            else:
                _safe_print(f"{path}: ERROR: {msg}")
            continue
        try:
            insp = inspect_bytes(data, keep_color_profile=keep_color, keep_orientation=keep_orientation)
        except PureSweepError as exc:  # defensive: inspect_bytes reports instead of raising
            failed = True
            if args.json:
                entries.append({"path": str(path), "ok": False, "error": str(exc)})
            else:
                _safe_print(f"{path}: ERROR: {exc}")
            continue
        if not insp.supported:
            failed = True
        if args.json:
            entries.append({
                "path": str(path),
                "name": path.name,
                "size": len(data),
                "sha256": _sha256(data),
                "ok": insp.supported,
                "inspection": insp.to_dict(),
            })
        else:
            if entries:
                _safe_print()
            _print_inspection(path.name, len(data), insp)
    if args.json:
        _json_print(report)
    elif len(files) > 1 and not failed:
        _safe_print(f"\nInspected {len(files)} file(s).")
    return 1 if failed else 0


def cmd_clean(args: argparse.Namespace) -> int:
    keep_color = not args.strip_color
    keep_orientation = not args.strip_orientation
    in_place = bool(args.in_place)
    out_dir = Path(args.out) if args.out else None
    if in_place and out_dir is not None:
        _safe_print("ERROR: --in-place and --out cannot be combined.")
        return 2
    if out_dir is not None and out_dir.exists() and not out_dir.is_dir():
        _safe_print(f"ERROR: --out path is not a directory: {out_dir}")
        return 2
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
    files, path_errors = _expand_paths(args.paths, args.recursive)
    report: dict[str, object] = {
        "tool": __app_name__,
        "version": __version__,
        "command": "clean",
        "options": {
            "keep_color_profile": keep_color,
            "keep_orientation": keep_orientation,
            "in_place": in_place,
            "out_dir": str(out_dir) if out_dir is not None else None,
        },
        "files": [],
    }
    entries: list[dict[str, object]] = report["files"]  # type: ignore[assignment]
    failed = False
    used: set[str] = set()
    for err in path_errors:
        failed = True
        if args.json:
            entries.append({"input": err.split(":", 1)[0], "ok": False, "error": err})
        else:
            _safe_print(f"ERROR: {err}")
    for src in files:
        try:
            data = src.read_bytes()
            result = clean_bytes(data, keep_color_profile=keep_color, keep_orientation=keep_orientation)
            target = _target_path(src, out_dir, in_place, used)
            atomic_write(target, result.data)
        except PureSweepError as exc:
            failed = True
            if args.json:
                entries.append({
                    "input": str(src), "output": None, "ok": False,
                    "error": str(exc), "error_type": type(exc).__name__,
                })
            else:
                _safe_print(f"{src}: ERROR: {exc}")
            continue
        except OSError as exc:
            failed = True
            if args.json:
                entries.append({
                    "input": str(src), "output": None, "ok": False,
                    "error": f"File error: {exc}", "error_type": "os_error",
                })
            else:
                _safe_print(f"{src}: ERROR: file error: {exc}")
            continue
        pre, post = result.inspection, result.post
        saved = len(data) - len(result.data)
        pct = (saved / len(data) * 100.0) if data else 0.0
        if args.json:
            entries.append({
                "input": str(src),
                "output": str(target),
                "ok": True,
                "format": pre.format_key,
                "bytes_before": len(data),
                "bytes_after": len(result.data),
                "bytes_saved": saved,
                "sha256_before": _sha256(data),
                "sha256_after": _sha256(result.data),
                "removed": pre.metadata_count,
                "ai_signals": pre.ai_count,
                "kept": post.kept_count,
                "post_remaining": post.metadata_count,
                "verified": post.metadata_count == 0,
                "summary": (
                    f"Removed {pre.metadata_count} metadata item(s) ({pre.ai_count} AI/provenance); "
                    f"kept {post.kept_count} technical item(s); {post.metadata_count} removable items remain."
                ),
                "inspection": pre.to_dict(),
                "post_inspection": post.to_dict(),
            })
        else:
            _safe_print(
                f"{src} -> {target}  ({_human_bytes(len(data))} -> {_human_bytes(len(result.data))}, "
                f"saved {_human_bytes(saved)}, {pct:.1f}%)"
            )
            _safe_print(
                f"    Removed {pre.metadata_count} metadata item(s), including {pre.ai_count} AI/provenance "
                f"signal(s); kept {post.kept_count} technical item(s); verified {post.metadata_count} "
                "removable items remain."
            )
            if pre.ai_count:
                labels = sorted({lab for f in pre.removed if f.ai_signal for lab in (f.ai_labels or [])})
                if labels:
                    _safe_print(f"    AI labels: {', '.join(labels)}")
            _safe_print(f"    sha256: {_sha256(result.data)}")
    if args.json:
        _json_print(report)
    elif files:
        ok = len(entries) - sum(1 for e in entries if not e.get("ok"))
        _safe_print(f"\nCleaned {ok} of {len(files)} file(s).")
    return 1 if failed else 0


def cmd_formats(args: argparse.Namespace) -> int:
    if args.json:
        _json_print({"tool": __app_name__, "version": __version__, "formats": SUPPORTED_FORMATS})
        return 0
    _safe_print(f"{__app_name__} {__version__} - supported formats (native, lossless, no re-encoding):")
    for f in SUPPORTED_FORMATS:
        exts = " ".join(f["extensions"])  # type: ignore[arg-type]
        _safe_print(f"  {str(f['name']):22s} {str(f['kind']):6s} {exts}")
    _safe_print("")
    _safe_print("Kept by default: ICC colour profiles, minimal EXIF orientation, all compressed media payloads.")
    _safe_print("Never removed: pixel/audio watermarks or model fingerprints (e.g. SynthID).")
    return 0


def _port_free(host: str, port: int) -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        _safe_print("ERROR: uvicorn is not installed. Run: python -m pip install -r requirements.txt")
        return 2
    from .server import create_app

    host = args.host
    port = int(args.port)
    if not _port_free(host, port):
        if args.port_explicit:
            _safe_print(f"ERROR: {host}:{port} is already in use. Pick another port with --port.")
            return 2
        chosen = None
        for candidate in range(port + 1, port + 41):
            if _port_free(host, candidate):
                chosen = candidate
                break
        if chosen is None:
            _safe_print(f"ERROR: no free port found near {port}. Pick another port with --port.")
            return 2
        _safe_print(f"Port {port} is busy; using {chosen} instead.")
        port = chosen
    shown_host = f"[{host}]" if ":" in host else host
    url = f"http://{shown_host}:{port}/"
    _safe_print(f"{__app_name__} {__version__} - local-first lossless metadata remover")
    _safe_print(f"Open {url} in your browser. Press Ctrl+C to stop.")
    if host not in ("127.0.0.1", "localhost", "::1"):
        _safe_print(
            f"WARNING: binding to {host} exposes the UI to your network; anyone who can reach this "
            "address can upload files to this process. Use 127.0.0.1 unless you really need remote access."
        )
    app = create_app()
    if not args.no_browser and host in ("127.0.0.1", "localhost"):
        timer = threading.Timer(1.0, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()
    try:
        uvicorn.run(app, host=host, port=port, log_level="warning", access_log=False)
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        _safe_print(f"ERROR: could not start server: {exc}")
        return 1
    return 0


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="puresweep",
        description="PureSweep - lossless metadata remover for images and audio (runs locally).",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="command")

    def add_options(p: argparse.ArgumentParser) -> None:
        p.add_argument("--strip-color", action="store_true",
                       help="also remove ICC colour profiles (default: keep them so colours render the same)")
        p.add_argument("--strip-orientation", action="store_true",
                       help="also remove the minimal EXIF orientation tag (default: keep it so photos stay upright)")
        p.add_argument("-r", "--recursive", action="store_true",
                       help="descend into directories given as inputs")

    p_serve = sub.add_parser("serve", help="start the local web UI and API")
    p_serve.add_argument("--host", default="127.0.0.1", help="interface to bind (default: 127.0.0.1 local only)")
    p_serve.add_argument("--port", type=int, default=None, help="port (default: 8765, next free port if busy)")
    p_serve.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    p_serve.set_defaults(func=cmd_serve)

    p_inspect = sub.add_parser("inspect", help="report metadata in files without changing them")
    p_inspect.add_argument("paths", nargs="+", help="files, wildcard patterns (quoted on Windows), or folders with -r")
    p_inspect.add_argument("--json", action="store_true", help="print machine-readable JSON")
    add_options(p_inspect)
    p_inspect.set_defaults(func=cmd_inspect)

    p_clean = sub.add_parser("clean", help="remove metadata losslessly and write cleaned copies")
    p_clean.add_argument("paths", nargs="+", help="files, wildcard patterns (quoted on Windows), or folders with -r")
    p_clean.add_argument("-o", "--out", metavar="DIR",
                         help="write cleaned files into DIR (default: next to each source as <name>.clean.<ext>)")
    p_clean.add_argument("--in-place", action="store_true",
                         help="replace source files atomically (use with care; no backup is kept)")
    p_clean.add_argument("--json", action="store_true", help="print machine-readable JSON")
    add_options(p_clean)
    p_clean.set_defaults(func=cmd_clean)

    p_formats = sub.add_parser("formats", help="list supported formats and what is kept")
    p_formats.add_argument("--json", action="store_true", help="print machine-readable JSON")
    p_formats.set_defaults(func=cmd_formats)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    if args.command == "serve":
        args.port_explicit = args.port is not None
        if args.port is None:
            args.port = 8765
        if not (1 <= int(args.port) <= 65535):
            _safe_print("ERROR: --port must be between 1 and 65535.")
            return 2
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        _safe_print("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())

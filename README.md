# PureSweep

Lossless metadata removal for images and audio files—running entirely in memory on your local machine.

PureSweep provides both a **CLI** and a **local FastAPI web UI** to inspect, strip, and verify metadata (EXIF, XMP, ID3, color profiles, orientation tags, and AI provenance signals) without re-encoding or persisting uploaded files.

## Supported Formats

| Kind | Formats |
| --- | --- |
| **Images** | JPEG (`.jpg`, `.jpeg`, `.jpe`), PNG / APNG (`.png`, `.apng`), WebP (`.webp`), GIF (`.gif`) |
| **Audio** | MP3, AAC (ADTS), FLAC, Ogg Vorbis / Opus, WAV, AIFF |
| **Media** | MP4 / M4A |

## Features

- **In-memory processing:** Uploads are never written to disk by the local server.
- **Inspect before cleaning:** View detected metadata findings and AI provenance signals without modifying files.
- **Single & batch cleaning:** Clean individual files or download a ZIP bundle with a processing report.
- **Post-clean verification:** Response headers expose SHA-256 hashes (before/after), removed items, kept items, and verification status.
- **CLI & Web UI:** Use `python -m puresweep` from the terminal or launch the built-in single-page interface.
- **Optional flags:** Control whether color profiles (`--strip-color`) and orientation metadata (`--strip-orientation`) are stripped.

## Usage

### Local Web UI

On Windows, run `run.bat` or start the server directly:

```bash
python -m puresweep serve --host 127.0.0.1 --port 8765
```

Pass `--no-browser` if you do not want the browser to open automatically.

### CLI Commands

```bash
# List supported formats
python -m puresweep formats

# Inspect files (supports recursive -r and --json)
python -m puresweep inspect <files...>

# Clean files to an output directory
python -m puresweep clean <files...> -o cleaned/

# Clean files in place (atomic write)
python -m puresweep clean <files...> --in-place
```

## Local API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Liveness check and version |
| `GET` | `/api/formats` | Supported formats and upload limits |
| `POST` | `/api/inspect` | Inspect one uploaded file without modifying it |
| `POST` | `/api/clean` | Clean one uploaded file and return the cleaned bytes |
| `POST` | `/api/clean-zip` | Clean multiple files and return a ZIP archive with a report |

## Project Structure

```text
puresweep/
├── cli.py          # Command-line interface
├── server.py       # FastAPI local API and static UI host
├── engine.py       # Inspection, cleaning, and atomic write engine
├── exif.py         # EXIF parsing helpers
├── id3.py          # ID3 tag helpers
├── heuristics.py   # Metadata and signal detection heuristics
└── formats/        # Native format handlers (JPEG, PNG, WebP, GIF, MP3, FLAC, WAV, etc.)
static/             # Single-page web UI (HTML, CSS, JS)
tests/              # Test fixtures and test suite
```

## License

MIT

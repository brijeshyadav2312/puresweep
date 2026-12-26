"""Regenerate the small audio/video fixtures in tests/fixtures using FFmpeg.

The committed fixtures are intentionally tiny (about one second of a sine
tone). Run this script only when you want to rebuild them:

    python scripts/make_fixtures.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "fixtures"


def ffmpeg(*args: str) -> None:
    exe = shutil.which("ffmpeg")
    if not exe:
        raise SystemExit("ffmpeg was not found on PATH; install FFmpeg to regenerate fixtures.")
    cmd = [exe, "-hide_banner", "-loglevel", "error", "-y", *args]
    subprocess.run(cmd, check=True)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    tone = "sine=frequency=440:sample_rate=44100:duration=1.0"
    sine48 = "sine=frequency=440:sample_rate=48000:duration=1.0"
    meta = [
        "-metadata", "title=Probe Song",
        "-metadata", "artist=Probe Artist",
        "-metadata", "comment=secret comment",
    ]

    ffmpeg("-f", "lavfi", "-i", tone, "-c:a", "libmp3lame", "-b:a", "64k",
           "-id3v2_version", "3", *meta, "-metadata", "lyrics=la la", str(OUT / "base.mp3"))
    ffmpeg("-f", "lavfi", "-i", tone, "-c:a", "flac", "-compression_level", "5",
           *meta, str(OUT / "base.flac"))
    ffmpeg("-f", "lavfi", "-i", tone, "-c:a", "libvorbis", "-q:a", "3",
           *meta, str(OUT / "base.ogg"))
    ffmpeg("-f", "lavfi", "-i", sine48, "-c:a", "libopus", "-b:a", "48k",
           *meta, str(OUT / "base.opus"))
    ffmpeg("-f", "lavfi", "-i", tone, "-c:a", "aac", "-b:a", "48k",
           *meta, "-metadata", "location=+40.7128-074.0060/", str(OUT / "base.m4a"))
    ffmpeg("-f", "lavfi", "-i", tone, "-c:a", "aac", "-b:a", "48k",
           *meta, "-movflags", "+faststart", str(OUT / "base_fast.m4a"))
    ffmpeg("-f", "lavfi", "-i", "testsrc=size=64x48:rate=10:duration=1",
           "-f", "lavfi", "-i", tone,
           "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "ultrafast",
           "-c:a", "aac", "-b:a", "48k", "-shortest", "-movflags", "+faststart",
           *meta, "-metadata", "location=+40.7128-074.0060/", str(OUT / "base.mp4"))
    ffmpeg("-f", "lavfi", "-i", tone, "-c:a", "pcm_s16le", *meta, str(OUT / "base.wav"))
    ffmpeg("-f", "lavfi", "-i", tone, "-c:a", "pcm_s16be", *meta, str(OUT / "base.aiff"))
    ffmpeg("-f", "lavfi", "-i", tone, "-c:a", "aac", "-b:a", "48k", "-f", "adts",
           "-metadata", "title=Probe Song", str(OUT / "base.aac"))

    for path in sorted(OUT.iterdir()):
        print(f"{path.name:16s} {path.stat().st_size:>8d} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())

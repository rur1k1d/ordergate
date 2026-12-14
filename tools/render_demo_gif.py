"""Render assets/demo.gif from the actual output of demo.py.

Development-only requirements: Playwright with a Chromium browser and FFmpeg.
These are not runtime dependencies of the lab or its pytest suite.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
HTML_PATH = ROOT / "assets" / "demo-animation.html"
GIF_PATH = ROOT / "assets" / "demo.gif"
WIDTH = 960
HEIGHT = 540
FPS = 12
DURATION_SECONDS = 12


def main() -> None:
    if shutil.which("ffmpeg") is None:
        raise SystemExit("FFmpeg is required to encode the GIF.")
    output = subprocess.run(
        [sys.executable, str(ROOT / "demo.py")],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    GIF_PATH.parent.mkdir(parents=True, exist_ok=True)

    try:
        with sync_playwright() as playwright, tempfile.TemporaryDirectory(
            prefix="llm-erp-gif-"
        ) as temporary_dir:
            browser = playwright.chromium.launch()
            page = browser.new_page(
                viewport={"width": WIDTH, "height": HEIGHT},
                device_scale_factor=1,
                reduced_motion="reduce",
            )
            page.goto(HTML_PATH.as_uri(), wait_until="load")
            page.evaluate("stdout => window.setDemoOutput(stdout)", output)
            frames = Path(temporary_dir)
            for frame_number in range(FPS * DURATION_SECONDS):
                page.evaluate("time => window.renderAt(time)", frame_number / FPS)
                page.screenshot(
                    path=str(frames / f"frame-{frame_number:04d}.png"),
                    animations="disabled",
                )
            browser.close()

            ffmpeg_command = [
                "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
                "-framerate", str(FPS),
                "-i", str(frames / "frame-%04d.png"),
                "-filter_complex",
                "fps=12,scale=960:540:flags=lanczos,split[s0][s1];"
                "[s0]palettegen=max_colors=128[p];"
                "[s1][p]paletteuse=dither=bayer:bayer_scale=3",
                "-loop", "0", str(GIF_PATH),
            ]
            subprocess.run(ffmpeg_command, check=True)
    except Exception as exc:
        if "Executable doesn't exist" in str(exc) or "browserType.launch" in str(exc):
            raise SystemExit(
                "Playwright Chromium is required. Install it with: "
                "python -m playwright install chromium"
            ) from exc
        raise

    print(f"Rendered: {GIF_PATH}")
    print(f"Dimensions: {WIDTH}x{HEIGHT}; duration: {DURATION_SECONDS}s; {FPS} fps; silent loop")


if __name__ == "__main__":
    main()

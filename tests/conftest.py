"""Point the proof core at the pinned solver tools (LEVIN_TOOLS_DIR) when one is installed."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if "LEVIN_TOOLS_DIR" not in os.environ and not (ROOT / ".tools" / "bin" / "cake_lpr").exists():
    fallback = Path("/home/user/chutes-levin-poc/tools")
    if (fallback / "bin" / "cake_lpr").exists():
        os.environ["LEVIN_TOOLS_DIR"] = str(fallback)

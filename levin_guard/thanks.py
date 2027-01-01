"""One kind note, once: after `check` or the demo finishes in a developer's own terminal, ask for
a GitHub star, because Levin Guard is small and still growing.

Never in CI, never when the output is not a terminal (an agent or a script is reading it),
never twice on one machine, and never with LEVIN_GUARD_NO_STAR set. Nothing is sent anywhere:
the only trace is an empty file in the user's config folder that says the note was shown.
"""

import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import TextIO

REPO = "https://github.com/Mattboss10/levin-guard"
NOTE = (
    "Levin Guard is a small project that is still growing. If it helped you, a star on GitHub\n"
    f"helps others find it: {REPO}  (shown once; LEVIN_GUARD_NO_STAR=1 turns it off)"
)


def marker(env: Mapping[str, str] = os.environ) -> Path:
    """The empty file that says the note was shown: $XDG_CONFIG_HOME, else ~/.config."""
    base = env.get("XDG_CONFIG_HOME") or str(Path(env.get("HOME") or Path.home()) / ".config")
    return Path(base) / "levin-guard" / "asked-for-a-star"


def maybe_ask(stream: TextIO | None = None, env: Mapping[str, str] = os.environ) -> bool:
    """Print the note if this is a person's terminal and it was never shown here; True if it
    was printed. If the marker cannot be written, say nothing: better never than every time."""
    out = sys.stderr if stream is None else stream
    if env.get("LEVIN_GUARD_NO_STAR") or env.get("CI"):
        return False
    try:
        if not out.isatty():
            return False
    except (AttributeError, ValueError):  # a closed or unusual stream
        return False
    path = marker(env)
    if path.exists():
        return False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    except OSError:
        return False
    print(f"\n{NOTE}", file=out)
    return True

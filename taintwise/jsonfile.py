"""Reading the JSON files that agents write."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional, Tuple


def read_json(path: Path) -> Tuple[Optional[object], Optional[str]]:
    """Return (data, None), or (None, error) when the file is missing or not valid JSON."""
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except (OSError, ValueError) as exc:
        return None, "%s: invalid JSON (%s)" % (path.name, exc)


def load_json(path: Path) -> Optional[object]:
    """The parsed file, or None when it is missing or not valid JSON."""
    return read_json(path)[0]

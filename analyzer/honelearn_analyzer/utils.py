"""Utility helpers for HoneLearn analyzer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Sequence


def load_jsonl(path: Path, max_n: int | None = None) -> List[dict]:
    """Read up to ``max_n`` JSONL records from ``path`` in chronological order."""

    if max_n is not None and max_n <= 0:
        return []

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    except OSError:
        return []

    events: List[dict] = []
    slice_from = -max_n if max_n else None
    for raw in lines[slice_from:]:
        raw = raw.strip()
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            events.append(parsed)
    events.sort(key=lambda item: item.get("ts", 0))
    return events


def tail(sequence: Sequence[dict], count: int) -> List[dict]:
    """Return the last ``count`` items of the sequence."""

    if count <= 0:
        return []
    if count >= len(sequence):
        return list(sequence)
    return list(sequence[-count:])


def present_timestamp(value: float | int | str | None) -> str:
    """Render a timestamp (unix epoch or ISO) into a display-friendly string."""

    if value is None:
        return "N/A"
    if isinstance(value, (int, float)):
        try:
            from datetime import datetime

            return datetime.fromtimestamp(float(value)).isoformat(timespec="seconds")
        except (OverflowError, ValueError):
            return str(value)
    return str(value)

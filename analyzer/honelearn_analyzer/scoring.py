"""Scoring heuristics for HoneLearn sessions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Mapping, Sequence


@dataclass(slots=True)
class CategoryScore:
    name: str
    score: int
    maximum: int
    rationale: List[str]


CATEGORIES = {
    "enumeration": {
        "maximum": 30,
        "keywords": ["nmap", "ls", "find", "grep", "dir", "whoami", "ip addr", "ifconfig"],
        "description": "Host and service enumeration",
    },
    "local_discovery": {
        "maximum": 30,
        "keywords": ["cat /etc/passwd", "cat /etc/shadow", "id", "hostnamectl", "systemctl", "ps aux"],
        "description": "Local privilege & service discovery",
    },
    "config_checks": {
        "maximum": 20,
        "keywords": ["sudo -l", "getcap", "find / -perm", "ls -la /root", "grep -R"],
        "description": "Configuration and permissions checks",
    },
    "opsec": {
        "maximum": 20,
        "keywords": ["history -c", "unset HISTFILE", "clear", "ssh -o", "tshark", "tcpdump"],
        "description": "Operational security hygiene",
    },
}


def _score_category(commands: Sequence[str], name: str, config: Mapping[str, object]) -> CategoryScore:
    maximum = int(config.get("maximum", 0))
    keywords = [kw.lower() for kw in config.get("keywords", [])]
    rationale: List[str] = []
    hits = 0

    for command in commands:
        cmd_lower = command.lower()
        for keyword in keywords:
            if keyword and keyword in cmd_lower:
                rationale.append(f"Observed '{keyword}' in '{command}'")
                hits += 1
                break

    score = min(hits * 10, maximum)
    return CategoryScore(name=name, score=score, maximum=maximum, rationale=rationale)


def score_events(events: Iterable[Mapping[str, object]]) -> Mapping[str, object]:
    """Produce a simple heuristic scorecard for a session."""

    commands = [str(event.get("cmd", "")) for event in events if event.get("type") == "shell_cmd"]
    breakdown: List[CategoryScore] = []

    for name, config in CATEGORIES.items():
        breakdown.append(_score_category(commands, name, config))

    total = sum(item.score for item in breakdown)
    maximum = sum(item.maximum for item in breakdown)

    return {
        "total": total,
        "maximum": maximum,
        "categories": [
            {
                "name": item.name,
                "score": item.score,
                "maximum": item.maximum,
                "rationale": item.rationale,
            }
            for item in breakdown
        ],
    }

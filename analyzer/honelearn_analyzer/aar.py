"""After-Action Report generator for HoneLearn."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Mapping

from .sanitize import sanitize_text


@dataclass(slots=True)
class AlertRule:
    keyword: str
    message: str
    severity: str
    detect_delay_s: int


ALERT_RULES: List[AlertRule] = [
    AlertRule(keyword="nmap", message="Network scan detected", severity="medium", detect_delay_s=90),
    AlertRule(keyword="sudo", message="Privilege escalation attempt", severity="high", detect_delay_s=60),
    AlertRule(keyword="rm -rf", message="Potential destructive filesystem access", severity="high", detect_delay_s=30),
    AlertRule(keyword="curl http", message="Suspicious external download", severity="medium", detect_delay_s=120),
    AlertRule(keyword="wget http", message="Suspicious external download", severity="medium", detect_delay_s=120),
]


def generate_aar(events: Iterable[Mapping[str, object]]) -> List[dict]:
    """Generate a deterministic After-Action Report for demo purposes."""

    report: List[dict] = []
    for event in events:
        if event.get("type") != "shell_cmd":
            continue

        cmd = sanitize_text(str(event.get("cmd", "")))
        ts = float(event.get("ts", 0))
        detection = _apply_rules(cmd.lower())

        if detection is None:
            entry = {
                "ts": ts,
                "summary": cmd,
                "alert": None,
                "severity": "info",
                "detected_at": None,
                "time_to_detect_s": None,
            }
        else:
            detected_ts = ts + detection.detect_delay_s
            entry = {
                "ts": ts,
                "summary": cmd,
                "alert": detection.message,
                "severity": detection.severity,
                "detected_at": detected_ts,
                "time_to_detect_s": detection.detect_delay_s,
            }
        report.append(entry)

    report.sort(key=lambda item: item["ts"])
    return report


def _apply_rules(command: str) -> AlertRule | None:
    for rule in ALERT_RULES:
        if rule.keyword in command:
            return rule
    return None

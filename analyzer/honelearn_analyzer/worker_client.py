"""Client for the Cloudflare Worker AI gateway."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Iterable

import httpx

from .sanitize import sanitize_events


@dataclass(slots=True)
class WorkerConfig:
    url: str
    token: str
    request_timeout: float = 10.0
    max_events: int = 100


class WorkerClient:
    def __init__(self, config: WorkerConfig) -> None:
        self._config = config
        self._client = httpx.AsyncClient(timeout=config.request_timeout)

    async def close(self) -> None:
        await self._client.aclose()

    async def analyze(self, session_id: str, events: Iterable[dict[str, Any]]) -> dict[str, Any]:
        payload = build_payload(session_id, events, self._config.max_events)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._config.token}",
        }
        response = await self._client.post(self._config.url, headers=headers, json=payload)
        response.raise_for_status()
        data = response.json()
        return validate_response(data)


def build_payload(session_id: str, events: Iterable[dict[str, Any]], max_events: int) -> dict[str, Any]:
    events_list = list(events)
    if max_events > 0:
        events_list = events_list[-max_events:]
    sanitized = sanitize_events(events_list)
    command_summaries = [
        {
            "ts": event.get("ts"),
            "cmd": event.get("cmd"),
            "cwd": event.get("cwd"),
            "type": event.get("type"),
        }
        for event in sanitized
    ]
    return {
        "session_id": session_id,
        "events": command_summaries,
    }


RESPONSE_SCHEMA = {
    "summary",
    "positives",
    "gaps",
    "suggested_next_steps",
    "learning_resources",
}


def validate_response(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Worker returned non-dict response")

    missing = RESPONSE_SCHEMA - set(data)
    if missing:
        raise ValueError(f"Worker response missing keys: {sorted(missing)}")

    result: dict[str, Any] = {}
    for key in RESPONSE_SCHEMA:
        value = data.get(key)
        if key == "summary" and not isinstance(value, str):
            raise ValueError("summary must be a string")
        elif key != "summary" and not isinstance(value, list):
            raise ValueError(f"{key} must be a list")
        result[key] = value

    result["source"] = data.get("source", "worker")
    result["notes"] = data.get("notes", [])
    return result


def load_worker_config() -> WorkerConfig | None:
    url = os.getenv("CLOUDFLARE_WORKER_URL", "").strip()
    token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    if not url or not token:
        return None
    try:
        max_events = int(os.getenv("WORKER_MAX_EVENTS", "100"))
    except ValueError:
        max_events = 100
    try:
        timeout = float(os.getenv("WORKER_TIMEOUT", "10"))
    except ValueError:
        timeout = 10.0
    return WorkerConfig(url=url, token=token, max_events=max_events, request_timeout=timeout)

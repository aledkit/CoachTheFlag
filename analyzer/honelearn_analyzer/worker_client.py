"""Client for the Cloudflare AI Gateway (Google AI Studio via Workers AI)."""

from __future__ import annotations

from asyncio.log import logger
import json
import os
from dataclasses import dataclass
from typing import Any, Iterable

import httpx
from pydantic import BaseModel, Field, ValidationError, ConfigDict

from .sanitize import sanitize_events

SYSTEM_PROMPT = (
    "You are HoneLearn's security instructor. Manufacture JSON feedback only. "
    "Keys: summary (string), positives (array of short strings), gaps (array), "
    "suggested_next_steps (array), learning_resources (array), notes (array). "
    "Each array must contain between 1 and 5 concise items. Avoid code snippets."
)


class WorkerFeedback(BaseModel):
    summary: str
    positives: list[str]
    gaps: list[str]
    suggested_next_steps: list[str]
    learning_resources: list[str]
    notes: list[str] = Field(default_factory=list)

    model_config = ConfigDict(extra="ignore")


RESPONSE_SCHEMA = WorkerFeedback.model_json_schema()


@dataclass(slots=True)
class WorkerConfig:
    url: str
    token: str
    request_timeout: float = 12.0
    max_events: int = 120
    max_output_tokens: int = 800
    temperature: float = 0.2


class WorkerClient:
    def __init__(self, config: WorkerConfig) -> None:
        self._config = config
        self._client = httpx.AsyncClient(timeout=config.request_timeout)

    async def close(self) -> None:
        await self._client.aclose()

    async def analyze(self, session_id: str, events: Iterable[dict[str, Any]]) -> dict[str, Any]:
        payload = build_payload(session_id, events, self._config)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._config.token}",
        }
        logger.debug("LLM payload: %s", json.dumps(payload, ensure_ascii=False))
        try:
            response = await self._client.post(self._config.url, headers=headers, json=payload)
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            body = exc.response.text
            raise RuntimeError(f"Gateway HTTP {exc.response.status_code}: {body}") from exc
        except httpx.RequestError as exc:
            raise RuntimeError(f"Gateway request failed: {exc}") from exc
        return parse_response(response.json())


def build_payload(session_id: str, events: Iterable[dict[str, Any]], config: WorkerConfig) -> dict[str, Any]:
    events_list = list(events)
    if config.max_events > 0:
        events_list = events_list[-config.max_events :]

    sanitized = sanitize_events(events_list)
    command_lines = []
    for event in sanitized:
        if event.get("type") != "shell_cmd":
            continue
        ts = event.get("ts", "?")
        cmd = event.get("cmd", "")
        cwd = event.get("cwd", "")
        command_lines.append(f"- ts={ts} cwd={cwd} cmd={cmd}")

    if not command_lines:
        command_lines.append("- (no shell commands captured yet)")

    prompt = (
        f"{SYSTEM_PROMPT}\n\n"
        f"Session: {session_id}\n"
        "Sanitized shell events:\n"
        + "\n".join(command_lines)
    )

    return {
  "contents": [{ "parts": [{ "text": prompt }]}],
  "generationConfig": {
    "responseMimeType": "application/json",
    "responseSchema": {
      "type": "object",
      "properties": {
        "summary": { "type": "string" },
        "positives": {
          "type": "array",
          "items": { "type": "string" }
        },
        "gaps": {
          "type": "array",
          "items": { "type": "string" }
        },
        "suggested_next_steps": {
          "type": "array",
          "items": { "type": "string" }
        },
        "learning_resources": {
          "type": "array",
          "items": { "type": "string" }
        }
      },
      "required": ["summary", "positives", "gaps", "suggested_next_steps", "learning_resources"]
    }
  }
}




def parse_response(raw: Any) -> dict[str, Any]:
    payload: Any = raw
    if isinstance(payload, dict) and "success" in payload and "result" in payload:
        if not payload.get("success", False):
            raise ValueError("Gateway indicated failure")
        payload = payload.get("result")

    if isinstance(payload, dict) and "response" in payload:
        payload = payload.get("response")

    if isinstance(payload, dict) and "result" in payload:
        payload = payload.get("result")

    if isinstance(payload, dict):
        try:
            return validate_response(payload)
        except ValueError:
            pass

    candidates: list[Any] | None = None
    if isinstance(payload, dict) and "candidates" in payload:
        candidates = payload.get("candidates")
    elif isinstance(payload, dict) and "content" in payload:
        candidates = [payload]
    elif isinstance(payload, list):
        candidates = payload

    if not candidates:
        raise ValueError("No candidates in model response")

    text_parts: list[str] = []
    first = candidates[0]
    if isinstance(first, dict):
        content = first.get("content") if isinstance(first.get("content"), dict) else None
        if content:
            parts = content.get("parts", [])
            for part in parts:
                if isinstance(part, dict) and "text" in part:
                    text_parts.append(str(part["text"]))
        if not text_parts and "text" in first:
            text_parts.append(str(first.get("text")))
        if not text_parts and "output_text" in first:
            text_parts.append(str(first.get("output_text")))

    text = "".join(text_parts).strip()
    if not text:
        raise ValueError("Model response missing text content")

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Model returned non-JSON text") from exc

    return validate_response(parsed)


def validate_response(data: Any) -> dict[str, Any]:
    try:
        feedback = WorkerFeedback.model_validate(data)
    except ValidationError as exc:
        raise ValueError("Worker response validation failed") from exc
    result = feedback.model_dump()
    result.setdefault("notes", [])
    result["source"] = data.get("source", "worker")
    return result


def load_worker_config() -> WorkerConfig | None:
    url = os.getenv("CLOUDFLARE_WORKER_URL", "").strip()
    token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    if not url or not token:
        return None
    try:
        max_events = int(os.getenv("WORKER_MAX_EVENTS", "120"))
    except ValueError:
        max_events = 120
    try:
        timeout = float(os.getenv("WORKER_TIMEOUT", "12"))
    except ValueError:
        timeout = 12.0
    try:
        temperature = float(os.getenv("WORKER_TEMPERATURE", "0.2"))
    except ValueError:
        temperature = 0.2
    try:
        max_tokens = int(os.getenv("WORKER_MAX_OUTPUT_TOKENS", "800"))
    except ValueError:
        max_tokens = 800
    return WorkerConfig(
        url=url,
        token=token,
        max_events=max_events,
        request_timeout=timeout,
        temperature=temperature,
        max_output_tokens=max_tokens,
    )

"""FastAPI entry-point for the HoneLearn analyzer service."""

from __future__ import annotations

import os
from dataclasses import dataclass
import logging
from pathlib import Path
from typing import Any, Iterable

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .aar import generate_aar
from .sanitize import sanitize_events, sanitize_text
from .worker_client import WorkerClient, load_worker_config
from .scoring import score_events
from .utils import load_jsonl, present_timestamp


load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"


@dataclass(slots=True)
class AnalyzerConfig:
    shared_logs_root: Path
    shared_logs_path: Path
    use_cloudflare: bool
    max_timeline_events: int
    worker_config: object | None


WORKER_CONFIG = load_worker_config()
ENABLE_WORKER = False

CONFIG = AnalyzerConfig(
    shared_logs_root=Path(os.getenv("SHARED_LOGS_ROOT", "/shared_logs")),
    shared_logs_path=Path(os.getenv("SHARED_LOGS_PATH", "/shared_logs/session.jsonl")),
    use_cloudflare=os.getenv("USE_CLOUDFLARE", "0") == "1",
    max_timeline_events=int(os.getenv("MAX_TIMELINE_EVENTS", "200")),
    worker_config=WORKER_CONFIG,
)

if CONFIG.use_cloudflare and WORKER_CONFIG is None:
    logging.warning("USE_CLOUDFLARE=1 but worker config missing; falling back to mock analysis.")
elif CONFIG.use_cloudflare:
    ENABLE_WORKER = True

app = FastAPI(title="HoneLearn Analyzer", version="0.1.0")

WORKER_CLIENT: WorkerClient | None = None


@app.on_event("startup")
async def startup_worker() -> None:
    global WORKER_CLIENT
    if ENABLE_WORKER and CONFIG.worker_config is not None:
        WORKER_CLIENT = WorkerClient(CONFIG.worker_config)


@app.on_event("shutdown")
async def shutdown_worker() -> None:
    global WORKER_CLIENT
    if WORKER_CLIENT is not None:
        await WORKER_CLIENT.close()
        WORKER_CLIENT = None

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# Shared helpers -----------------------------------------------------------------

def resolve_session_log(session_id: str) -> Path:
    """Return the log path for ``session_id`` (fallback to shared file)."""

    candidate = CONFIG.shared_logs_root / f"{session_id}.jsonl"
    if candidate.exists():
        return candidate
    return CONFIG.shared_logs_path


def load_session_events(session_id: str) -> list[dict]:
    """Load and sanitise recent events for ``session_id``."""

    events = load_jsonl(resolve_session_log(session_id), CONFIG.max_timeline_events)
    return sanitize_events(events)


def build_timeline(events: Iterable[dict]) -> list[dict]:
    timeline: list[dict] = []
    for event in events:
        event_type = event.get("type", "event")
        if event_type == "shell_cmd":
            summary = event.get("cmd", "")
            detail = event.get("cwd", "")
        else:
            summary = event.get("message") or event.get("summary") or event_type
            detail = event.get("details", "")
        timeline.append(
            {
                "ts": present_timestamp(event.get("ts")),
                "type": event_type,
                "summary": sanitize_text(str(summary)),
                "detail": sanitize_text(str(detail)) if detail else "",
            }
        )
    return timeline


def _any_keywords(commands: Iterable[str], keywords: Iterable[str]) -> bool:
    lowered = [cmd.lower() for cmd in commands]
    for keyword in keywords:
        keyword_lower = keyword.lower()
        if any(keyword_lower in cmd for cmd in lowered):
            return True
    return False


def build_mock_analysis(events: Iterable[dict]) -> dict:
    shell_cmds = [str(evt.get("cmd", "")) for evt in events if evt.get("type") == "shell_cmd"]

    if not shell_cmds:
        return {
            "summary": "No shell activity recorded yet. Open the challenge console and try enumerating the host.",
            "positives": ["Session initialised"],
            "gaps": ["Run discovery commands like `whoami`, `ls`, or `ip addr` to collect context."],
            "suggested_next_steps": [
                "Perform basic host reconnaissance to understand the environment.",
                "List available services and potential data stores for sensitive information.",
                "Review challenge description and notes to plan the next action.",
            ],
            "learning_resources": [
                "HoneLearn handbook: Getting started with Linux enumeration",
                "OverTheWire Bandit walkthrough (levels 0-5)",
                "Red Team Ops: Command logging best practices",
            ],
            "notes": [],
            "source": "mock",
        }

    positives: list[str] = []
    gaps: list[str] = []

    if _any_keywords(shell_cmds, ["nmap", "ss -tulpn", "netstat -tulnp"]):
        positives.append("Nice job mapping services; that speeds up target identification.")
    else:
        gaps.append("Consider running `nmap` or `ss -tulpn` to enumerate network services.")

    if _any_keywords(shell_cmds, ["whoami", "id"]):
        positives.append("Captured the current user context; keep tracking privileges.")
    else:
        gaps.append("Record the active user context with `whoami` or `id` to inform escalation paths.")

    if _any_keywords(shell_cmds, ["grep", "find"]):
        positives.append("Used filtering/searching commands to narrow down key files.")
    else:
        gaps.append("Leverage `find` or `grep` to home in on the flag and supporting clues.")

    if _any_keywords(shell_cmds, ["sudo -l"]):
        positives.append("Checked sudo configuration; that often reveals escalation vectors.")
    else:
        gaps.append("Review sudo rights with `sudo -l` to spot potential privilege escalation angles.")

    if _any_keywords(shell_cmds, ["sudo /usr/local/bin/backup.sh", "backup.sh"]):
        positives.append("Used the backup helper to pivot privileges for escalation.")
    else:
        gaps.append("Try invoking `/usr/local/bin/backup.sh` with sudo to validate potential escalation paths.")

    if _any_keywords(shell_cmds, ["curl", "wget", "http://127.0.0.1:8080"]):
        positives.append("Investigated the internal reporting service with HTTP tooling.")
    else:
        gaps.append("Probe the internal service on 127.0.0.1:8080 with `curl` and the documented token header.")
    suggested_next_steps = [
        "Pivot from recon to exploitation by probing interesting services discovered so far.",
        "Capture notes for each discovery so the After-Action Report clearly narrates your approach.",
        "Assess detection risk and repeat high-impact actions with OPSEC safeguards (e.g. clear history).",
    ]

    learning_resources = [
        "HackTricks: Linux Privilege Escalation checklist",
        "HoneLearn lab write-up: From recon to flag retrieval",
        "MITRE ATT&CK overview for discovery techniques",
    ]

    summary = "Shell activity captured; review positives and gaps below for guided next steps."

    return {
        "summary": summary,
        "positives": positives or ["Reconnaissance commands executed."],
        "gaps": gaps,
        "suggested_next_steps": suggested_next_steps,
        "learning_resources": learning_resources,
        "notes": [],
        "source": "mock",
    }


def build_aar_view(events: Iterable[dict]) -> list[dict]:
    aar_entries: list[dict] = []
    for entry in generate_aar(events):
        aar_entries.append(
            {
                "ts": present_timestamp(entry.get("ts")),
                "summary": entry.get("summary", ""),
                "alert": entry.get("alert"),
                "severity": entry.get("severity", "info"),
                "detected_at": present_timestamp(entry.get("detected_at")),
                "time_to_detect_s": entry.get("time_to_detect_s"),
            }
        )
    return aar_entries


# Routes -------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, session_id: str = "demo-session") -> HTMLResponse:
    events = load_session_events(session_id)
    context = {
        "request": request,
        "session_id": session_id,
        "timeline_events": build_timeline(events),
        "analysis": None,
        "analysis_source": "worker" if ENABLE_WORKER else "mock",
        "score": score_events(events),
        "aar": [],
    }
    return templates.TemplateResponse("dashboard.html", context)


@app.get("/session/{session_id}")
async def session_view(request: Request, session_id: str) -> Any:
    events = load_session_events(session_id)
    timeline = build_timeline(events)
    if request.headers.get("HX-Request", "false").lower() == "true":
        return templates.TemplateResponse(
            "_timeline.html",
            {"request": request, "session_id": session_id, "events": timeline},
        )
    return JSONResponse({"session_id": session_id, "events": timeline})


@app.post("/analyze/{session_id}", response_class=HTMLResponse)
async def analyze_session(request: Request, session_id: str) -> HTMLResponse:
    events = load_session_events(session_id)
    score = score_events(events)

    if ENABLE_WORKER and WORKER_CLIENT is not None:
        try:
            analysis = await WORKER_CLIENT.analyze(session_id, events)
            analysis.setdefault("source", "worker")
            analysis.setdefault("notes", [])
        except Exception as exc:
            logging.warning("Worker analysis failed: %s", exc, exc_info=True)
            analysis = build_mock_analysis(events)
            analysis.setdefault("notes", []).append("Fell back to local mock analysis due to worker error.")
            analysis["source"] = "worker-fallback"
    else:
        analysis = build_mock_analysis(events)

    context = {
        "request": request,
        "session_id": session_id,
        "analysis": analysis,
        "score": score,
    }
    return templates.TemplateResponse("_analysis.html", context)


@app.post("/aar/{session_id}", response_class=HTMLResponse)
async def aar_view(request: Request, session_id: str) -> HTMLResponse:
    events = load_session_events(session_id)
    aar_entries = build_aar_view(events)
    context = {
        "request": request,
        "session_id": session_id,
        "aar": aar_entries,
    }
    return templates.TemplateResponse("_aar.html", context)


@app.get("/health")
async def healthcheck() -> dict[str, str]:
    return {"status": "ok"}






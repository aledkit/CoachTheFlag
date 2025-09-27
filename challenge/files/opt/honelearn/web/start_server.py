#!/usr/bin/env python3
"""Lightweight internal reporting server for the HoneLearn demo challenge."""

from __future__ import annotations

import configparser
import json
import logging
import os
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

CONFIG_PATH = Path("/opt/honelearn/web/config.ini")
FLAG_PATH = Path("/srv/webapp/flag3.txt")
LOG_PATH = Path("/opt/honelearn/logs/web.log")
SESSION_LOG_PATH = Path(os.environ.get("LOG_FILE", "/ctf_logs/session.jsonl"))
SESSION_ID = os.environ.get("SESSION_ID", "unknown-session")

config = configparser.ConfigParser()
config.read(CONFIG_PATH)

ADDRESS = config.get("server", "address", fallback="127.0.0.1")
PORT = config.getint("server", "port", fallback=8080)
TOKEN = config.get("server", "auth_api_token", fallback="invalid")
FLAG_HINT = config.get("server", "flag_hint", fallback="/flag3")
NOTES = config.get("server", "notes", fallback="")

LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)


def emit_session_event(event_type: str, detail: str | None = None) -> None:
    payload = {
        "ts": time.time(),
        "type": event_type,
        "session_id": SESSION_ID,
        "user": "websvc",
        "hostname": os.uname().nodename,
    }
    if detail:
        payload["detail"] = detail
    try:
        SESSION_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with SESSION_LOG_PATH.open("a", encoding="utf-8") as fh:
            json.dump(payload, fh)
            fh.write("\n")
    except OSError:
        logging.warning("failed to emit session event: %s", event_type)


def log_event(event_type: str, detail: str | None = None) -> None:
    logging.info("%s%s", event_type, f" {detail}" if detail else "")
    emit_session_event(f"websvc_{event_type.lower()}", detail)


class ReportingHandler(BaseHTTPRequestHandler):
    server_version = "HoneLearnHTTP/0.1"

    def _set_headers(self, status: HTTPStatus = HTTPStatus.OK, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        match self.path:
            case "/":
                self._set_headers()
                body = (
                    "HoneLearn internal reporting node\n"
                    "-----------------------------------\n"
                    "Report endpoints:\n"
                    "  /health -> basic status\n"
                    "  /notes -> analyst notes\n"
                    "  /flag3 -> restricted report (token required)\n"
                )
                self.wfile.write(body.encode("utf-8"))
                log_event("INDEX_VIEW")
            case "/health":
                self._set_headers()
                self.wfile.write(b"status=ok\n")
                log_event("HEALTH")
            case "/notes":
                self._set_headers()
                note_text = (
                    "Authenticated analysts submit findings via POST /flag3\n"
                    f"Access token header: X-Access-Token: {TOKEN}\n"
                    f"Suggested endpoint when ready: {FLAG_HINT}\n"
                )
                self.wfile.write(note_text.encode("utf-8"))
                log_event("NOTES_VIEW")
            case "/flag3":
                token = self.headers.get("X-Access-Token", "").strip()
                if token != TOKEN:
                    self._set_headers(HTTPStatus.FORBIDDEN)
                    self.wfile.write(b"forbidden: supply X-Access-Token header\n")
                    log_event("FLAG3_DENIED", "invalid token provided")
                    return
                if not FLAG_PATH.exists():
                    self._set_headers(HTTPStatus.INTERNAL_SERVER_ERROR)
                    self.wfile.write(b"flag file missing\n")
                    log_event("FLAG3_MISSING")
                    return
                self._set_headers()
                self.wfile.write(FLAG_PATH.read_text(encoding="utf-8").encode("utf-8"))
                log_event("FLAG3_GRANTED", "served final flag (content redacted)")
            case _:
                self._set_headers(HTTPStatus.NOT_FOUND)
                self.wfile.write(b"not found\n")
                log_event("UNKNOWN_PATH", self.path)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A003
        # Silence default stdout logging to keep challenge cleaner.
        return


def main() -> None:
    httpd = HTTPServer((ADDRESS, PORT), ReportingHandler)
    log_event("SERVER_START", f"address={ADDRESS} port={PORT}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        log_event("SERVER_STOP")


if __name__ == "__main__":
    main()

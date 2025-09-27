#!/usr/bin/env bash
set -Eeuo pipefail

LOG_DIR="${SHARED_LOGS_DIR:-/ctf_logs}"
LOG_FILE="${LOG_DIR}/session.jsonl"
CTF_USER="${CTF_USER:-ctfplayer}"
WEBSVC_USER="websvc"
SESSION_ID="${SESSION_ID:-}"

if [[ -z "$SESSION_ID" ]]; then
  SESSION_ID="$(python3 - <<'EOF'
import uuid
print(uuid.uuid4())
EOF
)"
fi
SESSION_ID="$(printf '%s' "$SESSION_ID" | tr -d '\r\n')"
export SESSION_ID
export LOG_FILE

mkdir -p "$LOG_DIR"
: >"$LOG_FILE"
if id "$CTF_USER" &>/dev/null; then
  chown -R "$CTF_USER":"$CTF_USER" "$LOG_DIR"
  chown "$CTF_USER":"$CTF_USER" "$LOG_FILE"
fi
chmod 775 "$LOG_DIR"
chmod 664 "$LOG_FILE"

append_logger() {
  local rc_path="$1"
  local root_autosu=""
  if [[ "$rc_path" == "/root/.bashrc" ]]; then
    root_autosu='if [[ $EUID -eq 0 && $- == *i* && -z ${HONELEARN_ROOT_SHELL_OVERRIDE:-} ]]; then
  export HONELEARN_ROOT_SHELL_OVERRIDE=1
  exec su -l ctfplayer
fi
'
  fi
  if [[ -f "$rc_path" ]] && ! grep -Fq 'HoneLearn command logger' "$rc_path"; then
    {
      printf '%s' "$root_autosu"
      cat <<'RC'

# HoneLearn command logger
if [ -z "${HONELEARN_LOGGER_SOURCED:-}" ] && [ -f /opt/honelearn/logger_rc.sh ]; then
  . /opt/honelearn/logger_rc.sh
fi
RC
    } >>"$rc_path"
  fi
}

append_logger "/home/${CTF_USER}/.bashrc"
append_logger "/root/.bashrc"

cat <<'PROFILE' >/etc/profile.d/honelearn.sh
if [ -z "${HONELEARN_LOGGER_SOURCED:-}" ] && [ -f /opt/honelearn/logger_rc.sh ]; then
  . /opt/honelearn/logger_rc.sh
fi
PROFILE
chmod 644 /etc/profile.d/honelearn.sh

log_event() {
  local event_type="$1"
  local message="${2:-}"
  local detail="${3:-}"
  python3 - "$event_type" "$message" "$detail" <<'PY'
import json
import os
import socket
import sys
import time
from pathlib import Path

event_type = sys.argv[1]
message = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
detail = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None

log_file = Path(os.environ.get("LOG_FILE", "/ctf_logs/session.jsonl"))
log_file.parent.mkdir(parents=True, exist_ok=True)

event = {
    "ts": time.time(),
    "type": event_type,
    "session_id": os.environ.get("SESSION_ID", "unknown"),
    "user": "system",
    "hostname": socket.gethostname(),
}
if message:
    event["message"] = message
if detail:
    event["detail"] = detail

with log_file.open("a", encoding="utf-8") as fh:
    json.dump(event, fh)
    fh.write("\n")
PY
}

start_services() {
  if id "$WEBSVC_USER" &>/dev/null && [[ -x /opt/honelearn/web/start_server.py ]]; then
    sudo --preserve-env=LOG_FILE,SESSION_ID -u "$WEBSVC_USER" python3 /opt/honelearn/web/start_server.py &
    SERVICE_PID=$!
    log_event "service_start" "web reporting service" "pid=$SERVICE_PID"
  else
    SERVICE_PID=0
  fi
}

cleanup() {
  local status=$?
  if [[ ${SERVICE_PID:-0} -gt 0 ]]; then
    kill "$SERVICE_PID" 2>/dev/null || true
  fi
  log_event "session_end" "Challenge container stopping" "$status"
}

SERVICE_PID=0
trap cleanup EXIT
trap '[[ ${SERVICE_PID:-0} -gt 0 ]] && kill "${SERVICE_PID}" 2>/dev/null || true' TERM INT

log_event "session_start" "Challenge container initialised"
log_event "logger_ready" "Interactive shells will auto-load HoneLearn logger"
start_services

sleep infinity &
SLEEP_PID=$!
wait "$SLEEP_PID"

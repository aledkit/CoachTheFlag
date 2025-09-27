#!/usr/bin/env bash

set -o history
shopt -s histappend
export HISTCONTROL="ignoredups:erasedups"
export HISTSIZE="${HISTSIZE:-10000}"
export HISTFILESIZE="${HISTFILESIZE:-20000}"
export HISTFILE="${HISTFILE:-$HOME/.bash_history}"

if [[ -z "${LOG_FILE:-}" ]]; then
  export LOG_FILE="/ctf_logs/session.jsonl"
fi
if [[ -z "${SESSION_ID:-}" ]]; then
  export SESSION_ID="unknown-session"
fi
if [[ -z "${LOG_USER:-}" ]]; then
  export LOG_USER="$(whoami)"
fi

export HONELEARN_LOGGER_SOURCED=1
HONELEARN_OLD_PROMPT_COMMAND="${PROMPT_COMMAND:-}"
HONELEARN_LAST_CMD=""

declare -F honelearn__record >/dev/null 2>&1 && unset -f honelearn__record

honelearn__record() {
  local status=$?
  local cmd
  cmd="$(history 1 2>/dev/null | sed 's/^ *[0-9]\+ *//')"

  if [[ -n "$cmd" && "$cmd" != "$HONELEARN_LAST_CMD" ]]; then
    python3 - "$cmd" "$status" <<'PY'
import json
import os
import sys
import time
from pathlib import Path

cmd = sys.argv[1]
exit_code = int(sys.argv[2])
log_file = Path(os.environ.get("LOG_FILE", "/ctf_logs/session.jsonl"))
log_file.parent.mkdir(parents=True, exist_ok=True)

event = {
    "ts": time.time(),
    "type": "shell_cmd",
    "session_id": os.environ.get("SESSION_ID", "unknown"),
    "user": os.environ.get("LOG_USER", "unknown"),
    "cwd": os.getcwd(),
    "cmd": cmd,
    "exit": exit_code,
}
with log_file.open("a", encoding="utf-8") as fh:
    json.dump(event, fh)
    fh.write("\n")
PY
    HONELEARN_LAST_CMD="$cmd"
  fi

  if [[ -n "$HONELEARN_OLD_PROMPT_COMMAND" ]]; then
    eval "$HONELEARN_OLD_PROMPT_COMMAND"
  fi
  return $status
}

PROMPT_COMMAND=honelearn__record

echo 'HoneLearn logger active. Commands are being recorded.'

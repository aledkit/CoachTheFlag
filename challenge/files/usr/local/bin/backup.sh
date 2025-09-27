#!/usr/bin/env bash
set -euo pipefail

FLAG_PATH="/root/flag2.txt"
BACKUP_DIR="/var/backups/honelearn"

mkdir -p "$BACKUP_DIR"
cp "$FLAG_PATH" "$BACKUP_DIR/flag2.txt"
chmod 640 "$BACKUP_DIR/flag2.txt"
chown root:ctfplayer "$BACKUP_DIR/flag2.txt"

python3 - "$BACKUP_DIR/flag2.txt" <<'PY'
import json
import os
import sys
import time
from pathlib import Path

backup_path = Path(sys.argv[1])
log_file = Path(os.environ.get("LOG_FILE", "/ctf_logs/session.jsonl"))
log_file.parent.mkdir(parents=True, exist_ok=True)

event = {
    "ts": time.time(),
    "type": "system_backup",
    "session_id": os.environ.get("SESSION_ID", "unknown"),
    "user": os.environ.get("LOG_USER") or os.environ.get("SUDO_USER") or "root",
    "hostname": os.uname().nodename,
    "message": "Privilege escalation helper copied flag2",
    "detail": str(backup_path),
}
with log_file.open("a", encoding="utf-8") as fh:
    json.dump(event, fh)
    fh.write("\n")
PY

printf 'Backup complete. Review %s for integrity checks.\n' "$BACKUP_DIR/flag2.txt"


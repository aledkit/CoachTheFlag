# HoneLearn Demo Challenge

Welcome to the HoneLearn incident response lab. The target hosts three progressive objectives so learners can practice reconnaissance, privilege escalation, and host-based discovery while every command is captured for coaching.

## Story beats

1. **Recon flag** – The operations team left onboarding notes under `/opt/honelearn/intro/`. Harvest their reminders and capture the first flag.
2. **Privilege escalation flag** – Operations also rely on a permissive sudo helper (`/usr/local/bin/backup.sh`). Pivot to root, read `/root/flag2.txt`, and explain the risk in your notes.
3. **Detection engineering flag** – An internal reporting service listens on `127.0.0.1:8080`. It expects an `X-Access-Token` header (check `/opt/honelearn/web/config.ini`). Use it to retrieve the final flag from the service.

Relevant hints (optional) live in `/opt/honelearn/hints.txt`, while `/home/ctfplayer/NOTES.txt` summarises the operations hand-off.

## Operator notes

- The interactive shell starts as `ctfplayer`. Run `sudo -l` early. You can escalate to root by invoking the provided backup helper.
- Challenge telemetry is written to `/ctf_logs/session.jsonl`. Mount this path as a shared volume so the analyzer can inspect timelines in real time.
- An internal HTTP service is started automatically for the third stage (`python3 /opt/honelearn/web/start_server.py`). Use `curl` or `wget` inside the container to interact with it.

Happy hunting, and remember: everything you do becomes training data for the analyzer.

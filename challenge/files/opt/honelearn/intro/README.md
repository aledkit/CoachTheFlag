# HoneLearn Field Briefing

Welcome to the incident response lab. Start here, capture the first flag, and follow the breadcrumbs.

- `flag1.txt` — verify you have baseline access.
- `README.md` (this file) — outlines the objectives and safety notes.
- `hints.md` — optional nudges if you get stuck.

Next steps:
1. Map the host (`whoami`, `ls`, `/opt/honelearn/`).
2. Investigate the backup helper in `/usr/local/bin/backup.sh` and escalate.
3. Interact with the internal reporting service (`127.0.0.1:8080`) using the token in `config.ini`.

Every command is logged; assume blue team visibility.

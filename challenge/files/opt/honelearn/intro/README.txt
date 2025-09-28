# HoneLearn Field Briefing

Welcome to the incident response lab. Start here, capture the first flag, and follow the breadcrumbs.

- `flag1.txt`  verify you have baseline access.
- `README.txt` (this file)  outlines the objectives and safety notes.
- `hints.txt`  optional nudges if you get stuck.

Next steps:
1. Map the host (`whoami`, `ls`, `/opt/honelearn/`).
2. Investigate the backup helper in `/usr/local/bin/backup.sh` and use it to surface the second flag in `/var/backups/honelearn/`.

Every command is logged; assume blue team visibility.

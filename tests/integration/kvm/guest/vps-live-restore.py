#!/usr/bin/env python3
"""GUEST ONLY (#69): `on|off`, Docker's live-restore in /etc/docker/daemon.json.

`on` keeps every other setting and records the file as it found it; `off` puts
that file back (or removes it, when there was none). Both may be repeated."""
import json
import pathlib
import sys

CONFIG = pathlib.Path("/etc/docker/daemon.json")
SAVED = pathlib.Path("/etc/mfw-vps/docker-daemon.json.saved")


def main(mode):
    if mode == "on":
        if not SAVED.exists():
            SAVED.parent.mkdir(parents=True, exist_ok=True)
            SAVED.write_text(CONFIG.read_text() if CONFIG.exists() else "")
        config = json.loads(SAVED.read_text() or "{}")
        config["live-restore"] = True
        CONFIG.parent.mkdir(parents=True, exist_ok=True)
        CONFIG.write_text(json.dumps(config) + "\n")
    elif mode == "off":
        if SAVED.exists():
            original = SAVED.read_text()
            if original:
                CONFIG.write_text(original)
            else:
                CONFIG.unlink(missing_ok=True)
            SAVED.unlink()
    else:
        sys.exit("usage: vps-live-restore.py on|off")


if __name__ == "__main__":
    main(sys.argv[1])

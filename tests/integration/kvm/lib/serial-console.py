#!/usr/bin/env python3
"""Run one script as root on a guest console behind a QEMU chardev socket
(the serial port ttyS0, or the virtio console hvc0).

Usage: serial-console.py SOCKET PASSWORD_FILE GUEST_SCRIPT TIMEOUT_SECONDS

SOCKET is QEMU's chardev (MANYFW_VM_SERIAL_SOCKET=1 or
MANYFW_VM_HVC_SOCKET=1). Logs in on the
getty, runs `bash GUEST_SCRIPT`, logs out, prints what the console showed with
the password removed, and exits with the script's status. Secrets the script
needs stay in guest files: nothing but the login password is typed.

Unverified until a KVM run: the getty on the console, and root logging in
there once it has a password.
"""
import pathlib
import re
import socket
import sys
import time

PROMPT = "MFWCONSOLE> "


class Console:
    def __init__(self, path, timeout):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.connect(path)
        self.socket.settimeout(0.5)
        self.deadline = time.monotonic() + timeout
        self.seen = ""
        self.position = 0

    def send(self, text):
        self.socket.sendall(text.encode() + b"\r")

    def expect(self, pattern, wait=None):
        """The match of `pattern` in unread output, or None after `wait` s."""
        until = self.deadline if wait is None else min(self.deadline, time.monotonic() + wait)
        while time.monotonic() < until:
            match = re.compile(pattern).search(self.seen, self.position)
            if match:
                self.position = match.end()
                return match
            try:
                data = self.socket.recv(4096)
            except socket.timeout:
                continue
            if not data:
                break
            self.seen += data.decode("utf-8", errors="replace")
        return None

    def require(self, pattern, what):
        match = self.expect(pattern)
        if match is None:
            raise RuntimeError(f"the serial console showed no {what}")
        return match


def run(console, password, script):
    for _ in range(30):
        console.send("")
        match = console.expect(r"login: |[#$] $", wait=2)
        if match:
            break
    else:
        raise RuntimeError("the serial console showed neither a login prompt nor a shell")
    if match.group(0) == "login: ":
        console.send("root")
        console.require(r"Password:", "password prompt")
        console.send(password)
        console.require(r"[#$] ", "shell after login")
    console.send(f"stty -echo; export PS1='{PROMPT}'")
    console.require(re.escape(PROMPT), "prompt of the harness")
    console.send(f"bash {script}; echo \"__MFW_EXIT:$?__\"")
    status = int(console.require(r"__MFW_EXIT:(\d+)__", "end of the script").group(1))
    console.send("stty echo; exit")
    return status


def main(argv):
    if len(argv) != 4:
        raise SystemExit("usage: serial-console.py SOCKET PASSWORD_FILE SCRIPT TIMEOUT")
    path, password_file, script, timeout = argv
    if not re.fullmatch(r"[A-Za-z0-9/._-]+", script):
        raise SystemExit("the guest script path holds unexpected characters")
    password = pathlib.Path(password_file).read_text(encoding="utf-8").strip()
    console = Console(path, float(timeout))
    try:
        status = run(console, password, script)
    finally:
        sys.stdout.write(console.seen.replace(password, "<redacted>"))
    raise SystemExit(status)


if __name__ == "__main__":
    main(sys.argv[1:])

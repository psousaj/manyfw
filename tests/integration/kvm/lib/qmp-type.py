#!/usr/bin/env python3
"""Type on the disposable guest's keyboard through QMP (virtual terminal tty1).

Usage: qmp-type.py SOCKET                    types the text read from stdin
       qmp-type.py SOCKET --screendump FILE  writes the VGA screen as PPM

The text comes from stdin so that a password never appears in an argument
list. Keys are those of a US layout: letters, digits, space, newline and
`- _ / .`; anything else is refused before a key is sent.

Unverified until a KVM run: the q35 guest's PS/2 keyboard and VGA console.
"""
import json
import socket
import sys
import time

PLAIN = {" ": "spc", "\n": "ret", "-": "minus", "/": "slash", ".": "dot"}
SHIFTED = {"_": "minus"}


def keys(character):
    if "a" <= character <= "z" or "0" <= character <= "9":
        return [character]
    if "A" <= character <= "Z":
        return ["shift", character.lower()]
    if character in PLAIN:
        return [PLAIN[character]]
    if character in SHIFTED:
        return ["shift", SHIFTED[character]]
    raise ValueError(f"no key for character {character!r}")


class Qmp:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(30)
        self.socket.connect(path)
        self.stream = self.socket.makefile("rwb", buffering=0)
        if "QMP" not in json.loads(self.stream.readline()):
            raise RuntimeError("QEMU endpoint did not return a QMP greeting")
        self.execute("qmp_capabilities")

    def execute(self, command, **arguments):
        request = {"execute": command}
        if arguments:
            request["arguments"] = arguments
        self.stream.write(json.dumps(request).encode() + b"\r\n")
        while True:
            line = self.stream.readline()
            if not line:
                raise RuntimeError("QMP closed the connection")
            reply = json.loads(line)
            if "event" in reply:
                continue
            if "return" not in reply:
                raise RuntimeError(f"QMP {command} failed: {reply}")
            return reply["return"]


def main(argv):
    if len(argv) == 1:
        strokes = [keys(character) for character in sys.stdin.read()]
        qmp = Qmp(argv[0])
        for stroke in strokes:
            qmp.execute("send-key", keys=[{"type": "qcode", "data": key} for key in stroke],
                        **{"hold-time": 20})
            # Longer than the hold time, so that keys never overlap.
            time.sleep(0.06)
    elif len(argv) == 3 and argv[1] == "--screendump":
        Qmp(argv[0]).execute("screendump", filename=argv[2])
    else:
        raise SystemExit("usage: qmp-type.py SOCKET [--screendump FILE]")


if __name__ == "__main__":
    main(sys.argv[1:])

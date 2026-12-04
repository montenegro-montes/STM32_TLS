#!/usr/bin/env python3
"""Capture one mode-21 raw CSV from a serial port without external packages.

Start this program, then press RESET on the board. The output file is never
overwritten; a timeout leaves the partial raw capture for diagnosis.
"""
import argparse
import os
from pathlib import Path
import select
import sys
import termios
import time
import tty


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", help="for example /dev/cu.usbmodem1103")
    parser.add_argument("output", type=Path)
    parser.add_argument("--timeout", type=float, default=180,
                        help="seconds to wait for the complete CSV (default: 180)")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        tty.setraw(fd)
        attrs = termios.tcgetattr(fd)
        attrs[4] = attrs[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIFLUSH)
        print("Puerto abierto a 115200. Pulsa RESET en la placa.", file=sys.stderr, flush=True)
        deadline = time.monotonic() + args.timeout
        tail = b""
        with args.output.open("xb") as output:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([fd], [], [], min(1, max(0, deadline-time.monotonic())))
                if not ready:
                    continue
                chunk = os.read(fd, 4096)
                if not chunk:
                    continue
                output.write(chunk)
                output.flush()
                tail = (tail + chunk)[-128:]
                if b"# done rows=651\r\n" in tail or b"# done rows=651\n" in tail:
                    print(f"CSV guardado: {args.output}", file=sys.stderr)
                    return 0
        print(f"Tiempo agotado; captura parcial conservada: {args.output}", file=sys.stderr)
        return 1
    finally:
        os.close(fd)


if __name__ == "__main__":
    raise SystemExit(main())

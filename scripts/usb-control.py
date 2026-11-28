#!/usr/bin/env python3
"""Small, bounded-deadline USB control client for CardReaver."""
import argparse
import re
import sys
import time

try:
    import serial
except ImportError:  # keep argument validation usable without the venv
    serial = None

COMMAND = re.compile(r"^(?:PING|STATE|KEY (?:ENTER|BACK|.)|WAIT [1-9]|WAIT 1[0-5])$")


def validate(command):
    if not COMMAND.fullmatch(command) or command.startswith("KEY ") and len(command) == 5 and not 33 <= ord(command[-1]) <= 126:
        raise ValueError(f"invalid command: {command!r} (use PING, STATE, KEY X, KEY ENTER, or KEY BACK)")


class Session:
    """One open USB link. Keep this object across commands to avoid reconnects."""

    def __init__(self, port, baud=38400, timeout=1.5):
        if serial is None:
            raise RuntimeError("pyserial is required; run with CardReaver/.pio-venv/bin/python")
        self.timeout = timeout
        # Construct closed and set control lines before opening to avoid reset pulses.
        # A short read timeout keeps WAIT polling responsive while bounding each read.
        self.link = serial.Serial(port=None, baudrate=baud, timeout=0.05,
                                  write_timeout=timeout, exclusive=True)
        self.link.dtr = False
        self.link.rts = False
        self.link.port = port
        self.link.open()
        self._pending = bytearray()
        self._closed = False
        self._accepted_reply = False

    def close(self):
        if not self._closed:
            self._closed = True
            self.link.close()

    def _line(self, deadline):
        while time.monotonic() < deadline:
            try:
                chunk = self.link.read(1)
            except (OSError, getattr(serial, "SerialException", OSError)) as exc:
                raise RuntimeError(f"USB disconnected: {exc}") from exc
            if not chunk:
                continue
            self._pending.extend(chunk)
            if len(self._pending) > 4096:
                self._pending.clear()
                continue
            if chunk == b"\n":
                line = self._pending.decode("ascii", "replace").strip()
                self._pending.clear()
                return line
        return None

    @staticmethod
    def _emit(emit, line):
        if emit is not None:
            emit(line)

    def exchange(self, commands, timeout=1.5, emit=None):
        """Send commands, emitting complete log/reply lines through ``emit``.

        Errors and timeouts never cause a command to be resent. WAIT consumes
        unsolicited log lines while preserving any partial line between phases.
        """
        if self._closed:
            raise RuntimeError("USB session is closed")
        for command in commands:
            validate(command)
            if command.startswith("WAIT "):
                deadline = time.monotonic() + int(command[5:])
                while time.monotonic() < deadline:
                    line = self._line(deadline)
                    if line is None:
                        continue
                    if line.startswith("CRCTL ERR"):
                        self._emit(emit, line)
                        raise RuntimeError(f"device error during {command!r}: {line}")
                    if line.startswith("CRCTL OK"):
                        self._emit(emit, line)
                        continue
                    if line.startswith("[CardReaver]"):
                        self._emit(emit, line)
                        if line.startswith("[CardReaver] boot;"):
                            raise RuntimeError("device reboot detected during wait")
                continue

            # Do not flush the input queue: it may contain a partial log line.
            try:
                self.link.write((command + "\n").encode("ascii"))
            except (OSError, getattr(serial, "SerialException", OSError)) as exc:
                raise RuntimeError(f"USB disconnected while sending {command!r}: {exc}") from exc
            expected = "PONG" if command == "PING" else "STATE" if command == "STATE" else "KEY"
            deadline = time.monotonic() + timeout
            reply = None
            while time.monotonic() < deadline:
                line = self._line(deadline)
                if line is None:
                    continue
                if line.startswith("[CardReaver]"):
                    self._emit(emit, line)
                    if line.startswith("[CardReaver] boot;"):
                        if command == "PING" and not self._accepted_reply:
                            continue
                        raise RuntimeError("device reboot detected during command")
                    continue
                if line.startswith("CRCTL ERR"):
                    self._emit(emit, line)
                    raise RuntimeError(f"device rejected {command!r}: {line}")
                if expected == "PONG" and line == "CRCTL OK PONG":
                    reply = line
                elif expected == "KEY" and line == "CRCTL OK KEY":
                    reply = line
                elif expected == "STATE" and line.startswith("CRCTL OK STATE "):
                    reply = line
                if reply is not None:
                    self._accepted_reply = True
                    self._emit(emit, reply)
                    break
            if reply is None:
                raise RuntimeError(f"no CRCTL reply for {command!r}")


def exchange(port, baud, commands, timeout, show_logs=False):
    """Compatibility wrapper used by the existing CLI."""
    def emit(line):
        if line.startswith("CRCTL") or show_logs:
            print(line)

    session = Session(port, baud, timeout)
    try:
        session.exchange(commands, timeout=timeout, emit=emit)
    finally:
        session.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default=None, help="explicit serial device (required)")
    parser.add_argument("--baud", type=int, default=38400)
    parser.add_argument("--timeout", type=float, default=1.5, help="per-command deadline in seconds")
    parser.add_argument("--show-logs", action="store_true", help="print unsolicited [CardReaver] lines")
    parser.add_argument("commands", nargs="+", metavar="COMMAND")
    args = parser.parse_args(argv)
    if not args.port:
        parser.error("--port is required; refusing to guess a serial device")
    if args.baud <= 0 or args.timeout <= 0:
        parser.error("--baud and --timeout must be positive")
    try:
        for command in args.commands:
            validate(command)
        exchange(args.port, args.baud, args.commands, args.timeout, args.show_logs)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"usb-control: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

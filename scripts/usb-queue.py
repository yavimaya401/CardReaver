#!/usr/bin/env python3
"""Private filesystem queue for bounded CardReaver CRCTL requests."""
import argparse
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / ".usb-queue"
ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_REQUESTS, MAX_BYTES, MAX_COMMANDS = 128, 16_384, 8
MAX_RESULTS, MAX_OUTPUT = 256, 16_384
MAINTENANCE_HEAD_BYTES, MAINTENANCE_TAIL_BYTES = 4_300, 4_300
OUTPUT_OMITTED = "[... output omitted; showing initial and final lines ...]"
MAX_BUDGET = 25.0
FIRMWARE_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_MAC = "d8:85:ac:a4:39:a0"
FLASH_APPROVAL_MAX_AGE = 600
FLASH_APP_OFFSET = 0x10000
MAX_APPROVAL_BYTES = 1024
MAX_FIRMWARE_BYTES = 0x330000


def _directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise RuntimeError(f"not a real directory: {path.name}")
    if info.st_mode & 0o077:
        raise RuntimeError(f"directory permissions must be 0700: {path.name}")


def setup(root=ROOT):
    root = Path(root)
    _directory(root)
    for name in ("inbox", "working", "results", "approvals"):
        _directory(root / name)
    return root


def _control():
    path = Path(__file__).with_name("usb-control.py")
    spec = importlib.util.spec_from_file_location("cardreaver_usb_control", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("usb-control.py is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _count_regular(directory):
    count = 0
    with os.scandir(directory) as entries:
        for entry in entries:
            try:
                if entry.is_file(follow_symlinks=False):
                    count += 1
            except OSError:
                continue
    return count


def _validate_request(path, control):
    if not ID_RE.fullmatch(path.stem) or path.suffix != ".json":
        raise ValueError("invalid request filename")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise ValueError("request must be a bounded regular file")
        chunks = bytearray()
        while len(chunks) <= MAX_BYTES:
            chunk = os.read(fd, min(4096, MAX_BYTES + 1 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > MAX_BYTES:
            raise ValueError("request too large")
    finally:
        os.close(fd)
    request = json.loads(chunks)
    if not isinstance(request, dict) or request.get("id") != path.stem:
        raise ValueError("invalid request fields or ID")
    if "op" in request:
        if "commands" in request or "timeout" in request or set(request) - {"id", "op", "sha256"}:
            raise ValueError("invalid maintenance request fields")
        op = request.get("op")
        if op in ("probe", "reset") and set(request) == {"id", "op"}:
            return {"op": op, "sha256": None}
        digest = request.get("sha256")
        if (op == "flash-app" and set(request) == {"id", "op", "sha256"}
                and isinstance(digest, str) and FIRMWARE_SHA_RE.fullmatch(digest)):
            return {"op": op, "sha256": digest}
        raise ValueError("invalid maintenance operation or digest")
    if set(request) - {"id", "commands", "timeout"}:
        raise ValueError("invalid request fields or ID")
    commands = request.get("commands")
    if not isinstance(commands, list) or not 1 <= len(commands) <= MAX_COMMANDS:
        raise ValueError("commands must contain 1–8 entries")
    timeout = request.get("timeout", 3)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 5:
        raise ValueError("timeout must be between 0.1 and 5 seconds")
    budget = 0.0
    for command in commands:
        if not isinstance(command, str) or len(command) > 64:
            raise ValueError("invalid command")
        control.validate(command)
        budget += int(command[5:]) if command.startswith("WAIT ") else float(timeout)
    if budget > MAX_BUDGET:
        raise ValueError("command sequence exceeds 25-second budget")
    return {"commands": commands, "timeout": float(timeout)}


def _approve_flash(request_id, requested_sha256, emit, project=None, now=None):
    """Consume one private, request-bound approval record before flash transport."""
    project = Path(project) if project is not None else Path(__file__).resolve().parents[1]
    now = int(time.time()) if now is None else int(now)
    firmware = project / ".usb-release" / "firmware.bin"
    fd = None
    dir_fd = None
    try:
        directory = firmware.parent
        directory_info = directory.lstat()
        if not stat.S_ISDIR(directory_info.st_mode) or stat.S_ISLNK(directory_info.st_mode):
            raise RuntimeError(".usb-release must be a real directory")
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        dir_fd = os.open(directory, dir_flags)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(firmware.name, flags, dir_fd=dir_fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FIRMWARE_BYTES:
            raise RuntimeError("firmware.bin must be a bounded regular file")
        digest = hashlib.sha256()
        remaining = MAX_FIRMWARE_BYTES + 1
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
        if remaining == 0:
            raise RuntimeError("firmware.bin exceeds the maximum app image size")
        actual = digest.hexdigest()
    except (OSError, RuntimeError) as exc:
        emit(f"flash approval denied: cannot read {firmware}: {exc}")
        return False
    finally:
        if fd is not None:
            os.close(fd)
        if dir_fd is not None:
            os.close(dir_fd)
    if actual != requested_sha256:
        emit(f"flash approval denied: requested SHA256 {requested_sha256} does not match "
             f"{firmware} SHA256 {actual}")
        return False
    approvals = project / ".usb-queue" / "approvals"
    approval_fd = None
    directory_fd = None
    try:
        directory_info = approvals.lstat()
        if (not stat.S_ISDIR(directory_info.st_mode) or stat.S_ISLNK(directory_info.st_mode)
                or stat.S_IMODE(directory_info.st_mode) != 0o700
                or directory_info.st_uid != os.getuid()):
            raise ValueError("approval directory must be a private, owned directory")
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory_fd = os.open(approvals, dir_flags)
        approval_fd = os.open(request_id + ".json", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                              | getattr(os, "O_NONBLOCK", 0), dir_fd=directory_fd)
        info = os.fstat(approval_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_size > MAX_APPROVAL_BYTES
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise ValueError("approval must be an owned 0600 single-link regular file")
        raw = bytearray()
        while len(raw) <= MAX_APPROVAL_BYTES:
            chunk = os.read(approval_fd, min(2048, MAX_APPROVAL_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > MAX_APPROVAL_BYTES:
            raise ValueError("approval record is too large")
        record = json.loads(raw)
        expected_fields = {"id", "sha256", "mac", "offset", "expires_at"}
        if (not isinstance(record, dict) or set(record) != expected_fields
                or record.get("id") != request_id or record.get("sha256") != actual
                or record.get("mac") != EXPECTED_MAC or type(record.get("offset")) is not int
                or record["offset"] != FLASH_APP_OFFSET
                or isinstance(record.get("expires_at"), bool)
                or not isinstance(record.get("expires_at"), int)
                or record["expires_at"] < now or record["expires_at"] > now + FLASH_APPROVAL_MAX_AGE):
            raise ValueError("approval record does not match this request or is expired")
        current = os.stat(request_id + ".json", dir_fd=directory_fd, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("approval record changed while being read")
        # Consume before handing control to the transport; retries need a new human approval.
        os.unlink(request_id + ".json", dir_fd=directory_fd)
    except (OSError, ValueError, TypeError) as exc:
        emit(f"flash approval denied: {exc}")
        return False
    finally:
        if approval_fd is not None:
            os.close(approval_fd)
        if directory_fd is not None:
            os.close(directory_fd)
    emit(f"flash approved for SHA256 {actual}, MAC {EXPECTED_MAC}, app slot 0x10000")
    return True


def _atomic_result(directory, request_id, value):
    encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(encoded) > MAX_OUTPUT:
        encoded = json.dumps({"id": request_id, "ok": False, "lines": [],
                              "error": "response exceeded output limit"},
                             separators=(",", ":")).encode("ascii")
    tmp = directory / ("." + request_id + "." + uuid.uuid4().hex + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, directory / (request_id + ".json"))
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def process_one(queue_root=ROOT, connect=None, maintenance=None):
    """Claim and process at most one job. `connect()` returns a reusable Session.

    The daemon owns that Session and should discard it if exchange raises. A job
    is never replayed after claim, because it may have partially executed.
    """
    root = setup(queue_root)
    inbox, working, results = root / "inbox", root / "working", root / "results"
    if _count_regular(results) >= MAX_RESULTS or _count_regular(inbox) >= MAX_REQUESTS:
        return False
    names = sorted(entry.name for entry in os.scandir(inbox)
                   if ID_RE.fullmatch(entry.name[:-5]) and entry.name.endswith(".json"))
    names = [name for name in names if not (results / name).exists()
             and not (working / name).exists()]
    if not names:
        return False
    name = names[0]
    request_id = name[:-5]
    source, claimed = inbox / name, working / name
    try:
        # Hard-link claim is exclusive (unlike POSIX rename, it cannot replace an
        # orphaned claim); unlink inbox only after the claim exists.
        os.link(source, claimed, follow_symlinks=False)
        source.unlink()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.EEXIST):
            return False
        raise
    outcome = {"id": request_id, "ok": False, "lines": []}
    used_session = False
    maintenance_head, maintenance_tail = [], []
    head_bytes = tail_bytes = 0
    maintenance_omitted = False
    try:
        control = _control()
        def emit(line):
            text = str(line)[:2048]
            if maintenance is not None:
                nonlocal head_bytes, tail_bytes, maintenance_omitted
                # Bound the JSON representation itself, since escaping can
                # expand arbitrary tool output well beyond its UTF-8 length.
                encoded_size = len(json.dumps(text, ensure_ascii=True).encode("ascii")) + 1
                while encoded_size > 2048 and text:
                    text = text[:len(text) // 2]
                    encoded_size = len(json.dumps(text, ensure_ascii=True).encode("ascii")) + 1
                if head_bytes + encoded_size <= MAINTENANCE_HEAD_BYTES and not maintenance_omitted:
                    maintenance_head.append(text)
                    head_bytes += encoded_size
                else:
                    maintenance_omitted = True
                    maintenance_tail.append((text, encoded_size))
                    tail_bytes += encoded_size
                    while tail_bytes > MAINTENANCE_TAIL_BYTES and maintenance_tail:
                        _, removed = maintenance_tail.pop(0)
                        tail_bytes -= removed
                tail = [item for item, _ in maintenance_tail]
                outcome["lines"] = (maintenance_head + ([OUTPUT_OMITTED] if maintenance_omitted else [])
                                    + tail)
            else:
                used = sum(len(item.encode("utf-8", "replace")) + 1 for item in outcome["lines"])
                if used < MAX_OUTPUT:
                    outcome["lines"].append(text[:min(2048, MAX_OUTPUT - used)])
        parsed = _validate_request(claimed, control)
        if "op" in parsed:
            op, digest = parsed["op"], parsed["sha256"]
            if maintenance is None:
                raise RuntimeError("maintenance mode is disabled")
            if op == "flash-app" and not _approve_flash(request_id, digest, emit):
                raise RuntimeError("flash approval declined or unavailable")
            maintenance.execute(op, digest if op == "flash-app" else None, emit)
        else:
            commands, timeout = parsed["commands"], parsed["timeout"]
            if connect is None:
                raise RuntimeError("USB connection is unavailable")
            session = connect()
            used_session = True
            session.exchange(commands, timeout=timeout, emit=emit)
        outcome["ok"] = True
    except Exception as exc:
        outcome["error"] = str(exc)[:512]
        if used_session:
            invalidate = getattr(connect, "invalidate", None)
            if invalidate is not None:
                invalidate()
    _atomic_result(results, request_id, outcome)
    try:
        claimed.unlink()
    except FileNotFoundError:
        pass
    return True


def _select_port(requested):
    candidates = sorted(Path("/dev").glob("cu.usbmodem*"))
    if requested:
        path = Path(requested)
        if path.parent != Path("/dev") or not path.name.startswith("cu.usbmodem"):
            raise RuntimeError("port must be a /dev/cu.usbmodem* device")
        if not path.exists():
            raise RuntimeError(f"serial port is not present: {path}")
        return str(path)
    if len(candidates) != 1:
        raise RuntimeError(f"expected one /dev/cu.usbmodem* device, found {len(candidates)}; pass --port")
    return str(candidates[0])


def _select_maintenance_port(requested=None):
    """Find only the physically proven Cardputer identity, never a unique guess."""
    try:
        from serial.tools import list_ports
    except ImportError as exc:
        raise RuntimeError("pyserial is required to identify the maintenance target") from exc
    matches = []
    for item in list_ports.comports():
        serial_number = (getattr(item, "serial_number", "") or "").replace("-", ":").lower()
        if (getattr(item, "vid", None) == 0x303A and getattr(item, "pid", None) == 0x1001
                and serial_number == EXPECTED_MAC):
            matches.append(item.device)
    if len(matches) != 1:
        raise RuntimeError(f"expected the CardReaver USB identity {EXPECTED_MAC}, found {len(matches)}")
    port = matches[0]
    if requested and str(Path(requested)) != port:
        raise RuntimeError(f"requested port {requested} is not the identified maintenance target {port}")
    if not port.startswith("/dev/cu.usbmodem"):
        raise RuntimeError(f"identified maintenance device has unexpected port name: {port}")
    return port


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", help="Cardputer /dev/cu.usbmodem* device; default requires exactly one")
    parser.add_argument("--maintenance", action="store_true", help="enable authenticated maintenance operations")
    args = parser.parse_args(argv)
    root = setup()
    lock_fd = os.open(root / "worker.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("another CardReaver USB queue worker is running", file=sys.stderr)
        os.close(lock_fd)
        return 2

    control = _control()
    session = None
    active_port = None
    def current_session():
        nonlocal session, active_port
        if session is not None:
            return session
        active_port = (_select_maintenance_port(args.port) if args.maintenance
                       else _select_port(args.port))
        session = control.Session(active_port, baud=38400, timeout=3)
        try:
            session.exchange(["PING"], timeout=3, emit=lambda line: print(line, flush=True))
        except Exception:
            session.close()
            session = None
            raise
        print(f"CardReaver USB ready on {active_port} at 38400 baud", flush=True)
        return session

    def invalidate_session():
        nonlocal session
        if session is not None:
            try:
                session.close()
            finally:
                session = None
    current_session.invalidate = invalidate_session

    maintenance = None
    if args.maintenance:
        path = Path(__file__).with_name("usb-maintenance.py")
        spec = importlib.util.spec_from_file_location("cardreaver_usb_maintenance", path)
        if spec is None or spec.loader is None:
            raise RuntimeError("usb-maintenance.py is unavailable")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        def close_app():
            invalidate_session()

        def open_app(emit):
            nonlocal session, active_port
            deadline = time.monotonic() + 10
            last_error = "device is not present"
            while time.monotonic() < deadline:
                try:
                    port = _select_maintenance_port(args.port)
                    candidate = control.Session(port, baud=38400, timeout=3)
                    try:
                        # Keep PING and STATE separate: an initial boot log is
                        # accepted by the PING phase and emitted to the request.
                        candidate.exchange(["PING"], timeout=3, emit=emit)
                        candidate.exchange(["STATE"], timeout=3, emit=emit)
                    except Exception:
                        candidate.close()
                        raise
                    session, active_port = candidate, port
                    return candidate
                except Exception as exc:
                    last_error = str(exc)[:240]
                    time.sleep(0.25)
            raise RuntimeError(f"CardReaver app did not reconnect and handshake: {last_error}")

        maintenance = module.Maintenance(
            project=Path(__file__).resolve().parents[1], expected_mac=EXPECTED_MAC,
            select_port=lambda: _select_maintenance_port(args.port),
            close_app=close_app, open_app=open_app)

    status_path = root / "status.json"
    try:
        # Establish the link once at startup so the one-time Terminal command
        # reports real readiness before Work begins submitting requests.
        try:
            current_session()
        except Exception as exc:
            print(f"USB not ready yet: {str(exc)[:240]}", file=sys.stderr, flush=True)
        while True:
            try:
                worked = process_one(root, current_session, maintenance)
            except Exception as exc:
                worked = False
                print(f"queue error: {str(exc)[:240]}", file=sys.stderr, flush=True)
            # Failures invalidate the link inside process_one; the next request
            # opens a fresh connection and is never a replay of the claimed job.
            status = {"pid": os.getpid(), "ready": session is not None,
                      "port": active_port, "maintenance": bool(args.maintenance)}
            if args.maintenance:
                status["approval_mode"] = "workspace-v1"
            payload = json.dumps(status, separators=(",", ":")).encode()
            tmp = root / (".status." + uuid.uuid4().hex + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, status_path)
            time.sleep(0.1 if worked else 0.5)
    except KeyboardInterrupt:
        return 0
    finally:
        if session is not None:
            session.close()
        try:
            status_path.unlink()
        except FileNotFoundError:
            pass
        os.close(lock_fd)


if __name__ == "__main__":
    raise SystemExit(main())

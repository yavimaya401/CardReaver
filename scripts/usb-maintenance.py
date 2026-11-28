#!/usr/bin/env python3
"""Bounded, fixed-input CardReaver ROM maintenance transport."""
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

APP_OFFSET = 0x10000
PARTITIONS_OFFSET = 0x8000
BOOT_APP0_OFFSET = 0xE000
APP_SLOT_SIZE = 0x330000
FLASH_SIZE = 8 * 1024 * 1024
BAUD = 38400
COMMAND_TIMEOUT = 45
OUTPUT_LIMIT = 16_384
REFERENCE_IMAGES = {
    "partitions.bin": (3072, "1d9cca96de0fe07ad7fc0648b9878ddecd9ce565e38b589ad20fea698ed4c80c"),
    "boot_app0.bin": (8192, "f94c5d786a7a8fab06ac5d10e33bf37711a6697636dc037559ea19cc410a17f0"),
}
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class Maintenance:
    """Execute only probe, reset, or app-only flash against one pinned target.

    select_port() must return the already-verified native USB physical identity.
    close_app() releases the CRCTL session. open_app(emit) must reacquire the
    application and emit its verified CRCTL STATE/startup records.
    """

    def __init__(self, project, expected_mac, select_port, close_app, open_app):
        self.project = Path(project).resolve()
        self.expected_mac = self._normal_mac(expected_mac)
        self.select_port = select_port
        self.close_app = close_app
        self.open_app = open_app
        self.esptool = self.project / ".pio-core/packages/tool-esptoolpy/esptool.py"
        self.python = self.project / ".pio-venv/bin/python"
        self.release = self.project / ".usb-release"
        self._validate_project()

    @staticmethod
    def _normal_mac(value):
        if not isinstance(value, str) or not MAC_RE.fullmatch(value):
            raise ValueError("expected_mac must be a six-byte MAC address")
        return value.lower()

    def _validate_project(self):
        if not self.project.is_dir():
            raise RuntimeError("CardReaver project directory is unavailable")
        if not self.python.is_file() or not self.esptool.is_file():
            raise RuntimeError("pinned project Python or esptool.py is unavailable")
        if not self.release.is_dir() or self.release.is_symlink():
            raise RuntimeError("fixed .usb-release directory is unavailable or unsafe")

    def _image(self, name):
        release_info = self.release.lstat()
        if not stat.S_ISDIR(release_info.st_mode) or self.release.is_symlink():
            raise RuntimeError("fixed .usb-release directory became unsafe")
        path = self.release / name
        try:
            info = path.lstat()
        except OSError as exc:
            raise RuntimeError(f"fixed release image {name} is unavailable: {exc}") from exc
        if not path.is_file() or path.is_symlink():
            raise RuntimeError(f"fixed release image {name} must be a regular file")
        if info.st_size <= 0 or info.st_size > FLASH_SIZE:
            raise RuntimeError(f"fixed release image {name} has invalid size {info.st_size}")
        return path

    def _snapshot(self, path, directory):
        """Copy bounded regular image bytes into a private immutable-for-run file."""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        expected = path.lstat()
        if not stat.S_ISREG(expected.st_mode) or path.is_symlink():
            raise RuntimeError(f"release image is not a regular file: {path.name}")
        fd = os.open(path, flags)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_ino != expected.st_ino
                    or before.st_dev != expected.st_dev):
                raise RuntimeError(f"release image changed before snapshot: {path.name}")
            if before.st_size <= 0 or before.st_size > FLASH_SIZE:
                raise RuntimeError(f"release image has invalid size: {path.name}")
            with os.fdopen(fd, "rb", closefd=False) as src:
                data = src.read(FLASH_SIZE + 1)
            after = os.fstat(fd)
            if (len(data) != before.st_size or before.st_size != after.st_size
                    or before.st_mtime_ns != after.st_mtime_ns or before.st_ino != after.st_ino):
                raise RuntimeError(f"release image changed while being snapshotted: {path.name}")
        finally:
            os.close(fd)
        target = Path(directory) / path.name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as dst:
            dst.write(data)
            dst.flush()
            os.fsync(dst.fileno())
        return target, data

    @staticmethod
    def _emit(emit, line):
        if emit is not None:
            emit(line)

    def _run(self, port, emit, *args, timeout=COMMAND_TIMEOUT, before="no_reset", after="no_reset"):
        # Re-resolve through the caller's physical-identity pin for every open.
        port = self.select_port()
        if not isinstance(port, str) or not port.startswith("/dev/") or "\x00" in port:
            raise RuntimeError("select_port did not return an exact native /dev port")
        argv = [str(self.python), str(self.esptool), "--chip", "esp32s3",
                "--port", port, "--baud", str(BAUD), "--before", before,
                "--after", after, *map(str, args)]
        self._emit(emit, "esptool: " + " ".join(argv))
        try:
            result = subprocess.run(argv, cwd="/", stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=timeout, check=False, shell=False,
                                    env={"PATH": os.environ.get("PATH", ""),
                                         "PYTHONIOENCODING": "utf-8",
                                         "HOME": "/nonexistent",
                                         "ESPTOOL_CFGFILE": "/dev/null"})
        except subprocess.TimeoutExpired as exc:
            output = self._decode(exc.stdout or b"")
            self._emit_output(emit, output)
            raise RuntimeError(f"esptool command timed out after {timeout}s; no retry; "
                               "no retry; transport is left in its current state") from exc
        output = self._decode(result.stdout)
        self._emit_output(emit, output)
        if result.returncode:
            raise RuntimeError(f"esptool exited {result.returncode}; no retry; "
                               f"transport left in current state; no retry\n{output[-2000:]}")
        return output

    @staticmethod
    def _decode(output):
        if isinstance(output, str):
            return output[-OUTPUT_LIMIT:]
        return output.decode("utf-8", "replace")[-OUTPUT_LIMIT:]

    def _emit_output(self, emit, output):
        lines = output.splitlines()
        if len(lines) > 80:
            lines = lines[:40] + ["[output truncated: middle omitted]"] + lines[-39:]
        for line in lines:
            self._emit(emit, line[:2048])

    def _identify_rom(self, port, emit, initial=False):
        before = "usb_reset" if initial else "no_reset"
        output = self._run(port, emit, "read_mac", before=before)
        match = re.search(r"^MAC:\s*((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})\s*$",
                          output, re.MULTILINE)
        if not match:
            raise RuntimeError("esptool did not report a ROM MAC; refusing target")
        actual = match.group(1).lower()
        if actual != self.expected_mac:
            raise RuntimeError(f"ROM MAC mismatch: expected {self.expected_mac}, got {actual}")
        output = self._run(port, emit, "flash_id")
        match = re.search(r"^Detected flash size:\s*(\S+)\s*$", output, re.MULTILINE)
        if not match or match.group(1) != "8MB":
            found = match.group(1) if match else "unknown"
            raise RuntimeError(f"ROM flash capacity must be 8MB; detected {found}")

    def _verify_reference(self, port, emit, name, offset, path):
        expected_size, expected_hash = REFERENCE_IMAGES[name]
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if len(data) != expected_size or digest != expected_hash:
            raise RuntimeError(f"audited {name} reference mismatch: size={len(data)} sha256={digest}")
        self._run(port, emit, "verify_flash", hex(offset), str(path), timeout=90)

    def _hard_reset(self, port, emit):
        # No data flash command is issued; esptool's only operation is reset.
        self._run(port, emit, "read_mac", timeout=30, after="hard_reset")

    def _image_info_local(self, image, emit):
        argv = [str(self.python), str(self.esptool), "image_info", str(image)]
        self._emit(emit, "esptool: " + " ".join(argv))
        try:
            result = subprocess.run(argv, cwd="/", stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=30, check=False, shell=False,
                                    env={"PATH": os.environ.get("PATH", ""),
                                         "PYTHONIOENCODING": "utf-8",
                                         "HOME": "/nonexistent",
                                         "ESPTOOL_CFGFILE": "/dev/null"})
        except subprocess.TimeoutExpired as exc:
            self._emit_output(emit, self._decode(exc.stdout or b""))
            raise RuntimeError("offline image_info timed out; no device command was issued") from exc
        output = self._decode(result.stdout)
        self._emit_output(emit, output)
        if result.returncode:
            raise RuntimeError(f"offline image_info failed ({result.returncode}); no device command was issued\n{output[-2000:]}")
        if not re.search(r"^Checksum: .*\(valid\)$", output, re.MULTILINE):
            raise RuntimeError("firmware image checksum validation failed; no device command was issued")
        if not re.search(r"^Validation Hash: .*\(valid\)$", output, re.MULTILINE):
            raise RuntimeError("firmware image validation hash missing or invalid; no device command was issued")
        return output

    def execute(self, operation, approved_sha256, emit):
        if operation not in ("probe", "reset", "flash-app"):
            raise ValueError("operation must be probe, reset, or flash-app")
        if operation == "flash-app":
            if not isinstance(approved_sha256, str) or not SHA_RE.fullmatch(approved_sha256):
                raise ValueError("flash-app requires a 64-character approved SHA-256")
        elif approved_sha256 is not None:
            raise ValueError("approved_sha256 is only valid for flash-app")

        app_context = None
        prepared = None
        if operation == "flash-app":
            # Validate and snapshot every immutable input while the app still runs.
            app_context = tempfile.TemporaryDirectory(prefix="cardreaver-maint-")
            try:
                app_copy, app_bytes = self._snapshot(self._image("firmware.bin"), app_context.name)
                parts_copy, _ = self._snapshot(self._image("partitions.bin"), app_context.name)
                boot_copy, _ = self._snapshot(self._image("boot_app0.bin"), app_context.name)
                digest = hashlib.sha256(app_bytes).hexdigest()
                if digest.lower() != approved_sha256.lower():
                    raise RuntimeError(f"firmware SHA-256 mismatch: approved {approved_sha256.lower()}, "
                                       f"fixed release has {digest}; no device command was issued")
                if len(app_bytes) > APP_SLOT_SIZE:
                    raise RuntimeError(f"firmware image ({len(app_bytes)} bytes) exceeds app0 slot "
                                       f"({APP_SLOT_SIZE} bytes); no device command was issued")
                if len(app_bytes) < 16 or app_bytes[0] != 0xE9:
                    raise RuntimeError("firmware image lacks a complete ESP image header; no device command was issued")
                if app_bytes[3] >> 4 != 3:
                    raise RuntimeError("firmware image header does not declare 8MB flash; no device command was issued")
                if int.from_bytes(app_bytes[12:14], "little") != 9:
                    raise RuntimeError("firmware image header is not for ESP32-S3 (chip ID 9); no device command was issued")
                self._image_info_local(app_copy, emit)
                for name, path in (("partitions.bin", parts_copy), ("boot_app0.bin", boot_copy)):
                    expected_size, expected_hash = REFERENCE_IMAGES[name]
                    actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
                    if path.stat().st_size != expected_size or actual_hash != expected_hash:
                        raise RuntimeError(f"audited {name} reference mismatch: size={path.stat().st_size} "
                                           f"sha256={actual_hash}; no device command was issued")
                prepared = (app_copy, app_bytes, digest, parts_copy, boot_copy)
            except Exception:
                app_context.cleanup()
                raise

        try:
            self._emit(emit, f"maintenance stage: {operation}; baud={BAUD}; no replay")
            self.close_app()
            port = self.select_port()
            if not isinstance(port, str) or not port.startswith("/dev/") or "\x00" in port:
                raise RuntimeError("select_port did not return an exact native /dev port")
            self._identify_rom(port, emit, initial=True)

            if operation == "probe":
                with tempfile.TemporaryDirectory(prefix="cardreaver-probe-") as temp_dir:
                    parts, _ = self._snapshot(self._image("partitions.bin"), temp_dir)
                    boot, _ = self._snapshot(self._image("boot_app0.bin"), temp_dir)
                    self._verify_reference(port, emit, "partitions.bin", PARTITIONS_OFFSET, parts)
                    self._verify_reference(port, emit, "boot_app0.bin", BOOT_APP0_OFFSET, boot)
                self._hard_reset(port, emit)
                return self.open_app(emit)

            if operation == "reset":
                self._hard_reset(port, emit)
                return self.open_app(emit)

            app_copy, app_bytes, digest, parts_copy, boot_copy = prepared
            self._verify_reference(port, emit, "partitions.bin", PARTITIONS_OFFSET, parts_copy)
            self._verify_reference(port, emit, "boot_app0.bin", BOOT_APP0_OFFSET, boot_copy)
            self._emit(emit, f"maintenance stage: write app only at 0x{APP_OFFSET:05x}; "
                             f"length={len(app_bytes)} sha256={digest}")
            self._run(port, emit, "write_flash", "-z", "--flash_mode", "dio", "--flash_freq", "40m",
                      "--flash_size", "8MB", hex(APP_OFFSET), str(app_copy), timeout=240)
            self._run(port, emit, "verify_flash", hex(APP_OFFSET), str(app_copy), timeout=120)
            self._hard_reset(port, emit)
            return self.open_app(emit)
        finally:
            if app_context is not None:
                app_context.cleanup()
